// Package envelopev2 implements the Envelope v2 signed-and-encrypted envelope
// (canonical TLV framing + Ed25519 + HKDF-SHA256 + AES-256-GCM).
//
// This package is intentionally independent from the legacy pkg/envelope v1
// (magic "NVJS2").  It has no skip_verify, no plaintext fallback, and no
// compatibility path.
package envelopev2

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

// ---- constants ----

const (
	// Magic is the independent v2 outer magic.  It is distinct from the
	// legacy "NJS2"/"NVJS2" magics.
	Magic = "EV2\x00"

	// FormatVersion is the only wire format version this package emits and
	// accepts.  Field order is fixed by this value.
	FormatVersion = 2

	// SuiteID identifies the fixed cipher suite.  The algorithm id fields are
	// signed data only; they never participate in algorithm negotiation.
	SuiteID   = "ED25519_X25519_HKDFSHA256_AES256GCM"
	SigAlgID  = "ED25519"
	KDFAlgID  = "HKDF_SHA256"
	AEADAlgID = "AES256GCM"

	SaltLen  = 16
	NonceLen = 12
	TagLen   = 16
	KeyLen   = 32

	// framing: magic(4) + format_version(u32) + body_len(u32) + signature(64)
	framingPrefixLen = 4 + 4 + 4
	SigLen           = ed25519.SignatureSize // 64

	// MaxBodyLen bounds the authenticated body before any allocation happens.
	// The receiver rejects larger declared lengths while still reading the
	// fixed framing only.
	MaxBodyLen = 64 << 20 // 64 MiB
)

// Domain separation prefixes.  The signature domain and the AAD domain are
// deliberately distinct so an Ed25519 signature can never be replayed as an
// AEAD binding and vice versa.
const (
	DomainSign = "goapp.envelope.v2.signature"
	DomainAAD  = "goapp.envelope.v2.aad"
)

var (
	ErrBadMagic   = errors.New("envelope/v2: bad magic")
	ErrBadVersion = errors.New("envelope/v2: bad format version")
	ErrTooShort   = errors.New("envelope/v2: truncated envelope")
	ErrTooLarge   = errors.New("envelope/v2: body exceeds limit")
	ErrTrailing   = errors.New("envelope/v2: trailing bytes")
	ErrCanonical  = errors.New("envelope/v2: non-canonical body")
	ErrSignature  = errors.New("envelope/v2: signature verification failed")
	ErrAllowlist  = errors.New("envelope/v2: key not allowed")
	ErrRevoked    = errors.New("envelope/v2: key revoked")
	ErrKeyResolve = errors.New("envelope/v2: key resolve failed")
	ErrReplay     = errors.New("envelope/v2: replay rejected")
	ErrStale      = errors.New("envelope/v2: outside validity window")
	ErrAEAD       = errors.New("envelope/v2: aead open failed")
	ErrBadPayload = errors.New("envelope/v2: invalid payload kind")
	ErrRand       = errors.New("envelope/v2: random source failed")
	ErrNonce      = errors.New("envelope/v2: nonce already used")
)

// ---- interfaces (injection seams) ----

// KeyState is the lifecycle state of an encryption epoch key.
type KeyState uint8

const (
	KeyActive      KeyState = iota // active: may encrypt and decrypt
	KeyDecryptOnly                 // decrypt-only: may decrypt, never seal
	KeyRevoked                     // revoked: reject
)

// KeyResolver resolves the AES-256-GCM key for (key_kid, key_epoch) and
// reports its lifecycle state.  T02 owns the production keystore; this seam
// lets tests drive state and failures.
type KeyResolver interface {
	// State reports the lifecycle state for (key_kid, key_epoch) without
	// returning key material; it is used during TRUST/ALLOWLIST, before any
	// replay reservation.
	State(ctx context.Context, keyKID []byte, keyEpoch uint64) (KeyState, error)
	// Resolve returns the encryption key for (key_kid, key_epoch) only after
	// the caller has passed trust and replay checks.
	Resolve(ctx context.Context, keyKID []byte, keyEpoch uint64) ([]byte, error)
}

// ReplayStore reserves a (key_kid, gcm_nonce) pair exactly once, after
// authentication and trust checks.  Persistent atomic storage is T03; the
// interface is the seam the runtime injects.
type ReplayStore interface {
	Reserve(ctx context.Context, keyKID, nonce []byte) error
}

// Clock supplies the current time for the validity window checks.
type Clock func() time.Time

// Rand supplies random bytes for salt/nonce.  A nil Rand means the
// cryptographic reader.
type Rand func([]byte) error

// ---- Context / header ----

// Context is the set of server-supplied binding metadata that must be signed
// into the envelope.  All fields are mandatory; there are no optional fields.
type Context struct {
	SigningKID   []byte
	KeyKID       []byte
	KeyEpoch     uint64
	BuildID      string
	ServerID     string
	ComponentID  string
	ArtifactID   string
	SessionID    string
	DeviceIDHash []byte
	IssuedAt     uint64 // unix seconds
	NotAfter     uint64 // unix seconds
	Seq          uint64
	PayloadKind  string
	EngineID     string
	VMOpcodes    uint32
	CapsDigest   []byte
}

// header is the parsed, canonicalized metadata plus the per-message salt and
// GCM nonce.  It is only constructed after signature verification.
type header struct {
	ctx   Context
	salt  [SaltLen]byte
	nonce [NonceLen]byte
}

// VerifiedPayload is the authenticated plaintext plus the header that bound
// it.  T04 (runtime) uses the metadata to make execution decisions.
type VerifiedPayload struct {
	Plaintext []byte
	Header    Context
}

// ---- sealing ----

// Sealer holds the server-side signing and encryption key material.  It is
// deliberately not a key store: the signing key and encryption root key are
// supplied explicitly and never exposed.
type Sealer struct {
	signKey ed25519.PrivateKey
	encKey  [KeyLen]byte
	rand    Rand

	mu        sync.Mutex
	nonceSeen map[string]struct{}
}

// NewSealer builds a Sealer from a 64-byte Ed25519 private key and a 32-byte
// encryption root key.  Both are copied.
func NewSealer(signKey ed25519.PrivateKey, encKey []byte) (*Sealer, error) {
	if len(signKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("envelope/v2: ed25519 private key must be %d bytes", ed25519.PrivateKeySize)
	}
	if len(encKey) != KeyLen {
		return nil, fmt.Errorf("envelope/v2: encryption key must be %d bytes", KeyLen)
	}
	s := &Sealer{signKey: append(ed25519.PrivateKey(nil), signKey...), rand: cryptoRand, nonceSeen: make(map[string]struct{})}
	copy(s.encKey[:], encKey)
	return s, nil
}

// WithRand injects the random source used for salt and nonce.  Tests use it
// to force uniqueness failures and random-source failures.
func (s *Sealer) WithRand(r Rand) *Sealer {
	if r == nil {
		r = cryptoRand
	}
	s.rand = r
	return s
}

// Seal encrypts plaintext under the supplied Context and returns the complete
// signed envelope.  Any random-source failure aborts without emitting a
// partial envelope.
func (s *Sealer) Seal(ctx context.Context, plaintext []byte, c Context) ([]byte, error) {
	if s.rand == nil {
		s.rand = cryptoRand
	}
	var salt [SaltLen]byte
	if err := s.rand(salt[:]); err != nil {
		return nil, fmt.Errorf("%w: salt: %v", ErrRand, err)
	}
	var nonce [NonceLen]byte
	if err := s.rand(nonce[:]); err != nil {
		return nil, fmt.Errorf("%w: nonce: %v", ErrRand, err)
	}
	s.mu.Lock()
	nonceKey := string(nonce[:])
	if _, ok := s.nonceSeen[nonceKey]; ok {
		s.mu.Unlock()
		return nil, ErrNonce
	}
	s.nonceSeen[nonceKey] = struct{}{}
	s.mu.Unlock()

	h := header{ctx: c, salt: salt, nonce: nonce}
	hdr := encodeHeader(h)

	key, err := deriveKey(s.encKey[:], salt[:], hdr)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	sealed := aead.Seal(nil, nonce[:], plaintext, aadFor(hdr))
	if len(sealed) < TagLen {
		return nil, errors.New("envelope/v2: aead seal produced short output")
	}
	ct := sealed[:len(sealed)-TagLen]
	tag := sealed[len(sealed)-TagLen:]

	body := encodeBody(h, ct, tag)
	sig := ed25519.Sign(s.signKey, signingInput(body))

	out := make([]byte, 0, framingPrefixLen+SigLen+len(body))
	out = append(out, Magic...)
	out = binary.BigEndian.AppendUint32(out, FormatVersion)
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, sig...)
	out = append(out, body...)
	return out, nil
}

// ---- verification ----

// TrustBundle is the set of trust decisions the verifier may consult.  The
// VerifyKeys map is keyed by signing_kid and holds the Ed25519 public keys
// that are trusted for that kid; the KeyResolver owns encryption-key state.
type TrustBundle struct {
	VerifyKeys map[string]ed25519.PublicKey
	Resolver   KeyResolver
	Replay     ReplayStore
}

// Verifier wraps a TrustBundle and the clock/rand seams.
type Verifier struct {
	tb    TrustBundle
	clock Clock
	rand  Rand
}

// NewVerifier builds a Verifier with the default clock and random source.
func NewVerifier(tb TrustBundle) *Verifier {
	return &Verifier{tb: tb, clock: time.Now, rand: cryptoRand}
}

// WithClock injects the validity-window clock.
func (v *Verifier) WithClock(c Clock) *Verifier {
	if c == nil {
		c = time.Now
	}
	v.clock = c
	return v
}

// WithRand injects the random source (reserved for future key derivation
// seams; verification itself is deterministic).
func (v *Verifier) WithRand(r Rand) *Verifier {
	if r == nil {
		r = cryptoRand
	}
	v.rand = r
	return v
}

// VerifyAndOpen authenticates and decrypts a blob.  The state machine order is
// fixed: STRUCTURAL -> VERIFY -> TRUST/ALLOWLIST -> REPLAY_RESERVE ->
// KEY_RESOLVE -> AEAD_OPEN -> PAYLOAD_VALIDATE.  Internal fields are parsed
// only after the signature verifies, and the replay store is only touched
// after authentication and trust checks.
func (v *Verifier) VerifyAndOpen(ctx context.Context, blob []byte) (VerifiedPayload, error) {
	var zero VerifiedPayload

	// STRUCTURAL: parse only the fixed framing; do not interpret body fields.
	body, sig, err := parseFraming(blob)
	if err != nil {
		return zero, err
	}

	// VERIFY: authenticate the whole body before parsing any internal field.
	// The signing_kid is itself a body field, so we try each trusted key
	// rather than parsing the field before authentication.
	var verifiedWith []byte
	for kid, pub := range v.tb.VerifyKeys {
		if ed25519.Verify(pub, signingInput(body), sig) {
			verifiedWith = []byte(kid)
			break
		}
	}
	if verifiedWith == nil {
		return zero, ErrSignature
	}

	// Body is authenticated.  Parse it strictly; any non-canonical encoding
	// is a rejection.
	h, ct, tag, err := decodeBody(body)
	if err != nil {
		return zero, err
	}

	// The signing_kid inside the body must be the kid whose key verified.
	if string(h.ctx.SigningKID) != string(verifiedWith) {
		return zero, fmt.Errorf("%w: signing_kid mismatch", ErrAllowlist)
	}
	if err := validateHeader(h); err != nil {
		return zero, err
	}

	// TRUST/ALLOWLIST: key_kid and epoch lifecycle.  State is checked here,
	// before any replay reservation and before key material is returned.
	if v.tb.Resolver == nil {
		return zero, fmt.Errorf("%w: no resolver", ErrKeyResolve)
	}
	state, err := v.tb.Resolver.State(ctx, h.ctx.KeyKID, h.ctx.KeyEpoch)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrKeyResolve, err)
	}
	if state == KeyRevoked {
		return zero, ErrRevoked
	}
	if state != KeyActive && state != KeyDecryptOnly {
		return zero, fmt.Errorf("%w: unknown state", ErrRevoked)
	}

	// Validity window (authenticated metadata).
	now := v.clock().Unix()
	if uint64(now) < h.ctx.IssuedAt || uint64(now) > h.ctx.NotAfter {
		return zero, ErrStale
	}

	// REPLAY_RESERVE: only after authentication + trust.
	if v.tb.Replay != nil {
		if err := v.tb.Replay.Reserve(ctx, h.ctx.KeyKID, h.nonce[:]); err != nil {
			return zero, fmt.Errorf("%w: %v", ErrReplay, err)
		}
	}

	// KEY_RESOLVE + AEAD_OPEN.
	key, err := v.tb.Resolver.Resolve(ctx, h.ctx.KeyKID, h.ctx.KeyEpoch)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrKeyResolve, err)
	}
	if len(key) != KeyLen {
		return zero, fmt.Errorf("%w: bad key length", ErrKeyResolve)
	}
	hdr := encodeHeader(h)
	derived, err := deriveKey(key, h.salt[:], hdr)
	if err != nil {
		return zero, err
	}
	aead, err := newAEAD(derived)
	if err != nil {
		return zero, err
	}
	pt, err := aead.Open(nil, h.nonce[:], append(append([]byte(nil), ct...), tag...), aadFor(hdr))
	if err != nil {
		return zero, ErrAEAD
	}

	// PAYLOAD_VALIDATE.
	if err := validatePayload(h.ctx); err != nil {
		return zero, err
	}

	return VerifiedPayload{Plaintext: pt, Header: h.ctx}, nil
}

// ---- framing ----

// parseFraming reads magic/version/body_len/signature, rejects any oversized
// declared length before allocation, and returns the exact body slice plus
// signature.  No internal field is interpreted here.
func parseFraming(blob []byte) (body, sig []byte, err error) {
	if len(blob) < framingPrefixLen+SigLen {
		return nil, nil, ErrTooShort
	}
	if string(blob[:4]) != Magic {
		return nil, nil, ErrBadMagic
	}
	if binary.BigEndian.Uint32(blob[4:8]) != FormatVersion {
		return nil, nil, ErrBadVersion
	}
	bodyLen := binary.BigEndian.Uint32(blob[8:12])
	if uint64(bodyLen) > MaxBodyLen {
		return nil, nil, ErrTooLarge
	}
	if uint64(len(blob)) != uint64(framingPrefixLen+SigLen)+uint64(bodyLen) {
		if uint64(len(blob)) < uint64(framingPrefixLen+SigLen)+uint64(bodyLen) {
			return nil, nil, ErrTooShort
		}
		return nil, nil, ErrTrailing
	}
	sig = blob[framingPrefixLen : framingPrefixLen+SigLen]
	body = blob[framingPrefixLen+SigLen:]
	return body, sig, nil
}

// ---- canonical encoding ----

// encodeHeader emits the canonical TLV for the metadata plus salt/nonce.  Field
// order is fixed by FormatVersion; every field is a big-endian u32 length
// prefix followed by its raw value.  Integers are fixed width.
func encodeHeader(h header) []byte {
	var b []byte
	b = putTLV(b, []byte(Magic))
	b = putU32(b, FormatVersion)
	b = putTLV(b, []byte(SuiteID))
	b = putTLV(b, []byte(SigAlgID))
	b = putTLV(b, []byte(KDFAlgID))
	b = putTLV(b, []byte(AEADAlgID))
	b = putTLV(b, h.ctx.SigningKID)
	b = putTLV(b, h.ctx.KeyKID)
	b = putU64(b, h.ctx.KeyEpoch)
	b = putTLV(b, []byte(h.ctx.BuildID))
	b = putTLV(b, []byte(h.ctx.ServerID))
	b = putTLV(b, []byte(h.ctx.ComponentID))
	b = putTLV(b, []byte(h.ctx.ArtifactID))
	b = putTLV(b, []byte(h.ctx.SessionID))
	b = putTLV(b, h.ctx.DeviceIDHash)
	b = putU64(b, h.ctx.IssuedAt)
	b = putU64(b, h.ctx.NotAfter)
	b = putU64(b, h.ctx.Seq)
	b = putTLV(b, []byte(h.ctx.PayloadKind))
	b = putTLV(b, []byte(h.ctx.EngineID))
	b = putU32(b, h.ctx.VMOpcodes)
	b = putTLV(b, h.ctx.CapsDigest)
	b = putTLV(b, h.salt[:])
	b = putTLV(b, h.nonce[:])
	return b
}

// encodeBody emits the canonical signed body: header || ciphertext_len ||
// ciphertext || tag.
func encodeBody(h header, ct, tag []byte) []byte {
	b := encodeHeader(h)
	b = putU32(b, uint32(len(ct)))
	b = putTLV(b, ct)
	b = putTLV(b, tag)
	return b
}

// decodeBody strictly parses the canonical body and rejects any reorder,
// duplicate, unknown field, or non-canonical length (including leftover
// bytes).  It returns the parsed header, ciphertext and tag without copying
// the ciphertext.
func decodeBody(body []byte) (header, []byte, []byte, error) {
	var h header
	rest := body
	var err error
	var ct, tag []byte

	readTLV := func() ([]byte, error) {
		if len(rest) < 4 {
			return nil, ErrCanonical
		}
		n := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return nil, ErrCanonical
		}
		v := rest[:n]
		rest = rest[n:]
		return v, nil
	}
	readU32 := func() (uint32, error) {
		v, err := readTLV()
		if err != nil {
			return 0, err
		}
		if len(v) != 4 {
			return 0, ErrCanonical
		}
		return binary.BigEndian.Uint32(v), nil
	}
	readU64 := func() (uint64, error) {
		v, err := readTLV()
		if err != nil {
			return 0, err
		}
		if len(v) != 8 {
			return 0, ErrCanonical
		}
		return binary.BigEndian.Uint64(v), nil
	}

	var v []byte
	if v, err = readTLV(); err != nil {
		return h, nil, nil, err
	}
	if string(v) != Magic {
		return h, nil, nil, ErrCanonical
	}
	var ver uint32
	if ver, err = readU32(); err != nil {
		return h, nil, nil, err
	}
	if ver != FormatVersion {
		return h, nil, nil, ErrBadVersion
	}
	for _, want := range []string{SuiteID, SigAlgID, KDFAlgID, AEADAlgID} {
		if v, err = readTLV(); err != nil {
			return h, nil, nil, err
		}
		if string(v) != want {
			return h, nil, nil, ErrCanonical
		}
	}
	if h.ctx.SigningKID, err = readTLV(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.KeyKID, err = readTLV(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.KeyEpoch, err = readU64(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.BuildID, err = stringTLV(readTLV); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.ServerID, err = stringTLV(readTLV); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.ComponentID, err = stringTLV(readTLV); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.ArtifactID, err = stringTLV(readTLV); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.SessionID, err = stringTLV(readTLV); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.DeviceIDHash, err = readTLV(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.IssuedAt, err = readU64(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.NotAfter, err = readU64(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.Seq, err = readU64(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.PayloadKind, err = stringTLV(readTLV); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.EngineID, err = stringTLV(readTLV); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.VMOpcodes, err = readU32(); err != nil {
		return h, nil, nil, err
	}
	if h.ctx.CapsDigest, err = readTLV(); err != nil {
		return h, nil, nil, err
	}
	if v, err = readTLV(); err != nil {
		return h, nil, nil, err
	}
	if len(v) != SaltLen {
		return h, nil, nil, ErrCanonical
	}
	copy(h.salt[:], v)
	if v, err = readTLV(); err != nil {
		return h, nil, nil, err
	}
	if len(v) != NonceLen {
		return h, nil, nil, ErrCanonical
	}
	copy(h.nonce[:], v)

	// ciphertext_len + ciphertext
	var ctLen uint32
	if ctLen, err = readU32(); err != nil {
		return h, nil, nil, err
	}
	ct, err = readTLV()
	if err != nil {
		return h, nil, nil, err
	}
	if uint32(len(ct)) != ctLen {
		return h, nil, nil, ErrCanonical
	}
	// tag
	tag, err = readTLV()
	if err != nil {
		return h, nil, nil, err
	}
	if len(tag) != TagLen {
		return h, nil, nil, ErrCanonical
	}

	if len(rest) != 0 {
		return h, nil, nil, ErrCanonical
	}
	return h, ct, tag, nil
}

func stringTLV(fn func() ([]byte, error)) (string, error) {
	v, err := fn()
	if err != nil {
		return "", err
	}
	return string(v), nil
}

// ---- small helpers ----

func putU32(b []byte, v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	return putTLV(b, buf[:])
}

func putU64(b []byte, v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return putTLV(b, buf[:])
}

func putTLV(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	b = append(b, v...)
	return b
}

func signingInput(body []byte) []byte {
	out := make([]byte, 0, len(DomainSign)+len(body))
	out = append(out, DomainSign...)
	out = append(out, body...)
	return out
}

func aadFor(hdr []byte) []byte {
	out := make([]byte, 0, len(DomainAAD)+len(hdr))
	out = append(out, DomainAAD...)
	out = append(out, hdr...)
	return out
}

func deriveKey(kek, salt, info []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, kek, salt, info)
	key := make([]byte, KeyLen)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithTagSize(block, TagLen)
}

func cryptoRand(b []byte) error {
	_, err := rand.Read(b)
	return err
}

func validateHeader(h header) error {
	if h.ctx.NotAfter <= h.ctx.IssuedAt {
		return ErrStale
	}
	return nil
}

func validatePayload(c Context) error {
	if c.PayloadKind == "" {
		return ErrBadPayload
	}
	return nil
}

// Seal is the package-level convenience form of (*Sealer).Seal.  It builds a
// throwaway Sealer from the supplied keys and uses the cryptographic random
// source.
func Seal(ctx context.Context, plaintext []byte, c Context, signKey ed25519.PrivateKey, encKey []byte) ([]byte, error) {
	s, err := NewSealer(signKey, encKey)
	if err != nil {
		return nil, err
	}
	return s.Seal(ctx, plaintext, c)
}

// VerifyAndOpen is the package-level convenience form of
// (*Verifier).VerifyAndOpen.
func VerifyAndOpen(ctx context.Context, blob []byte, tb TrustBundle) (VerifiedPayload, error) {
	return NewVerifier(tb).VerifyAndOpen(ctx, blob)
}
