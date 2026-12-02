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

	// MaxBindingLen bounds the signed binding fields.  It is deliberately
	// small: these are identifiers/digests, not blobs.
	MaxBindingLen = 4 << 10 // 4 KiB
)

// Domain separation prefixes.  The signature domain and the AAD domain are
// deliberately distinct so an Ed25519 signature can never be replayed as an
// AEAD binding and vice versa.
const (
	DomainSign = "goapp.envelope.v2.signature"
	DomainAAD  = "goapp.envelope.v2.aad"
)

var (
	ErrBadMagic     = errors.New("envelope/v2: bad magic")
	ErrBadVersion   = errors.New("envelope/v2: bad format version")
	ErrTooShort     = errors.New("envelope/v2: truncated envelope")
	ErrTooLarge     = errors.New("envelope/v2: body exceeds limit")
	ErrTrailing     = errors.New("envelope/v2: trailing bytes")
	ErrCanonical    = errors.New("envelope/v2: non-canonical body")
	ErrSignature    = errors.New("envelope/v2: signature verification failed")
	ErrAllowlist    = errors.New("envelope/v2: key not allowed")
	ErrRevoked      = errors.New("envelope/v2: key revoked")
	ErrKeyResolve   = errors.New("envelope/v2: key resolve failed")
	ErrReplay       = errors.New("envelope/v2: replay rejected")
	ErrSeq          = errors.New("envelope/v2: sequence not increasing")
	ErrStale        = errors.New("envelope/v2: outside validity window")
	ErrAEAD         = errors.New("envelope/v2: aead open failed")
	ErrBadPayload   = errors.New("envelope/v2: invalid payload kind")
	ErrRand         = errors.New("envelope/v2: random source failed")
	ErrNonce        = errors.New("envelope/v2: nonce already used")
	ErrBadBinding   = errors.New("envelope/v2: empty or oversized binding field")
	ErrScope        = errors.New("envelope/v2: signing kid scope denied")
	ErrNoReplay     = errors.New("envelope/v2: nil replay store")
	ErrNoNonceStore = errors.New("envelope/v2: nil nonce store")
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
	// Resolve returns the encryption key for (key_kid, key_epoch).
	Resolve(ctx context.Context, keyKID []byte, keyEpoch uint64) ([]byte, error)
}

// ReplayIdentity is the identity that groups nonce uniqueness and sequence
// monotonicity.  All three components are signed into the envelope, so the
// grouping cannot be forged.  The GCM key is derived from (key_kid,
// key_epoch, session_id) through the canonical binding info, so only these
// fields participate in the group identity.
type ReplayIdentity struct {
	KeyKID    []byte
	KeyEpoch  uint64
	SessionID string
}

// ReplayReservation is the opaque token returned by ReplayStore.Reserve.  The
// verifier releases it when PAYLOAD_VALIDATE (or any later pre-execution
// step) fails, so one failed envelope cannot consume the nonce/sequence of a
// later legitimate one.
type ReplayReservation struct {
	identity ReplayIdentity
	nonce    []byte
	seq      uint64
	prevSeq  uint64
	hadPrev  bool
	// Token is the opaque handle set by the issuing ReplayStore.  The store
	// interprets it on Commit/Rollback; the verifier only passes it back.
	Token []byte
}

// ReplayStore reserves a (ReplayIdentity, nonce) pair exactly once and
// enforces an increasing sequence number per identity.  Persistent atomic
// storage is T03; the interface is the seam the runtime injects.
//
// Sequence policy: within one identity group the first accepted seq sets the
// high-water mark; any later seq <= high-water mark is rejected.  There is no
// sliding window and no out-of-order acceptance.  A reset can only be caused
// by a new key_epoch or a new session_id (a new identity).
type ReplayStore interface {
	Reserve(ctx context.Context, id ReplayIdentity, nonce []byte, seq uint64) (ReplayReservation, error)
	Commit(ctx context.Context, r ReplayReservation) error
	Rollback(ctx context.Context, r ReplayReservation) error
}

// NonceStore is the sealing-time cross-instance nonce uniqueness seam.  Seal
// requires it; a nil store aborts sealing.  T03 wires this to shared
// persistent storage.  The same ReplayIdentity grouping is used.
type NonceStore interface {
	Reserve(ctx context.Context, id ReplayIdentity, nonce []byte) error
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
// it.  All header byte slices are copies, not aliases of the input blob.
//
// plaintext and header are unexported so an authenticated payload cannot be
// mutated through its public surface once it leaves VerifyAndOpen: the only
// way to read them is through the copy-returning accessors below, so changing
// the returned slice/fields never changes what the runtime will execute.  The
// unexported verified flag is set only by VerifyAndOpen after signature
// verification and AEAD open both succeed, so a struct literal built outside
// this package can never forge an executable payload.
type VerifiedPayload struct {
	plaintext []byte
	header    Context
	verified  bool
}

// Plaintext returns a deep copy of the authenticated plaintext.  Mutating the
// returned slice has no effect on the payload.
func (p VerifiedPayload) Plaintext() []byte {
	return append([]byte(nil), p.plaintext...)
}

// Header returns a deep copy of the header that bound the plaintext.  The
// returned Context's byte slices are fresh copies; mutating them has no effect
// on the payload.
func (p VerifiedPayload) Header() Context {
	return cloneContext(p.header)
}

// Authenticated reports whether this payload was produced by VerifyAndOpen
// (signature verified and AEAD open succeeded).  A VerifiedPayload constructed
// by hand outside this package always reports false.
func (p VerifiedPayload) Authenticated() bool { return p.verified }

// ---- sealing ----

// Sealer holds the server-side signing and encryption key material.  It is
// deliberately not a key store: the signing key and encryption root key are
// supplied explicitly and never exposed.
type Sealer struct {
	signKey    ed25519.PrivateKey
	encKey     [KeyLen]byte
	rand       Rand
	nonceStore NonceStore
}

// NewSealer builds a Sealer from a 64-byte Ed25519 private key and a 32-byte
// encryption root key.  A NonceStore must be supplied via WithNonceStore
// before Seal.
func NewSealer(signKey ed25519.PrivateKey, encKey []byte) (*Sealer, error) {
	if len(signKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("envelope/v2: ed25519 private key must be %d bytes", ed25519.PrivateKeySize)
	}
	if len(encKey) != KeyLen {
		return nil, fmt.Errorf("envelope/v2: encryption key must be %d bytes", KeyLen)
	}
	s := &Sealer{signKey: append(ed25519.PrivateKey(nil), signKey...), rand: cryptoRand}
	copy(s.encKey[:], encKey)
	return s, nil
}

// WithRand injects the random source used for salt and nonce.  Test-only;
// not safe for concurrent mutation after the Sealer is shared.
func (s *Sealer) WithRand(r Rand) *Sealer {
	if r == nil {
		r = cryptoRand
	}
	s.rand = r
	return s
}

// WithNonceStore injects the shared cross-instance nonce uniqueness store.
func (s *Sealer) WithNonceStore(ns NonceStore) *Sealer {
	s.nonceStore = ns
	return s
}

// Seal encrypts plaintext under the supplied Context and returns the complete
// signed envelope.  The Context is validated first; a random-source failure
// or a nonce-store conflict aborts without emitting a partial envelope.
func (s *Sealer) Seal(ctx context.Context, plaintext []byte, c Context) ([]byte, error) {
	if s.rand == nil {
		s.rand = cryptoRand
	}
	if s.nonceStore == nil {
		return nil, ErrNoNonceStore
	}
	if err := validateContext(c); err != nil {
		return nil, err
	}

	var salt [SaltLen]byte
	if err := s.rand(salt[:]); err != nil {
		return nil, fmt.Errorf("%w: salt: %v", ErrRand, err)
	}
	var nonce [NonceLen]byte
	if err := s.rand(nonce[:]); err != nil {
		return nil, fmt.Errorf("%w: nonce: %v", ErrRand, err)
	}

	id := replayIdentity(c)
	if err := s.nonceStore.Reserve(ctx, id, nonce[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonce, err)
	}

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

// SigningScope is the complete set of bindings a signing kid may authorize.
// Every dimension is mandatory and exact-match; there is no wildcard.  A scope
// with an empty dimension, an empty value, or a value outside the envelope's
// authenticated Context makes VerifyAndOpen reject the envelope.
type SigningScope struct {
	ComponentIDs []string
	ArtifactIDs  []string
	EngineIDs    []string
	PayloadKinds []string
}

// Validate rejects incomplete or empty signing scopes.
func (s SigningScope) Validate() error {
	dimensions := []struct {
		name   string
		values []string
	}{
		{"component_id", s.ComponentIDs},
		{"artifact_id", s.ArtifactIDs},
		{"engine_id", s.EngineIDs},
		{"payload_kind", s.PayloadKinds},
	}
	for _, d := range dimensions {
		if len(d.values) == 0 {
			return fmt.Errorf("%w: %s allowlist empty", ErrScope, d.name)
		}
		for _, value := range d.values {
			if value == "" {
				return fmt.Errorf("%w: %s allowlist contains empty value", ErrScope, d.name)
			}
		}
	}
	return nil
}

// Allows reports whether c matches every dimension in this scope.  An invalid
// scope allows nothing.
func (s SigningScope) Allows(c Context) bool {
	if err := s.Validate(); err != nil {
		return false
	}
	return containsString(s.ComponentIDs, c.ComponentID) &&
		containsString(s.ArtifactIDs, c.ArtifactID) &&
		containsString(s.EngineIDs, c.EngineID) &&
		containsString(s.PayloadKinds, c.PayloadKind)
}

// TrustBundle is the set of trust decisions the verifier may consult.
// VerifyKeys and SigningScopes are keyed by signing_kid.  A signing key without
// an explicit, complete SigningScope is rejected; there is no unscoped fallback.
// The KeyResolver owns encryption-key state.  Replay must be non-nil.
type TrustBundle struct {
	VerifyKeys    map[string]ed25519.PublicKey
	SigningScopes map[string]SigningScope
	Resolver      KeyResolver
	Replay        ReplayStore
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

// WithClock injects the validity-window clock.  Test-only; not safe for
// concurrent mutation after the Verifier is shared.
func (v *Verifier) WithClock(c Clock) *Verifier {
	if c == nil {
		c = time.Now
	}
	v.clock = c
	return v
}

// WithRand injects the random source (reserved for future key derivation
// seams; verification itself is deterministic).  Test-only.
func (v *Verifier) WithRand(r Rand) *Verifier {
	if r == nil {
		r = cryptoRand
	}
	v.rand = r
	return v
}

// VerifyAndOpen authenticates and decrypts a blob.  The state machine order is:
//
//	STRUCTURAL -> VERIFY -> TRUST/ALLOWLIST -> KEY_RESOLVE -> AEAD_OPEN
//	  -> REPLAY_RESERVE -> PAYLOAD_VALIDATE
//
// Internal fields are parsed only after the signature verifies.  Replay state
// is reserved only after AEAD authentication succeeds, and is rolled back if
// PAYLOAD_VALIDATE fails, so one failed envelope cannot consume the nonce or
// sequence of a later legitimate one.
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
	if err := authorizeSigningScope(verifiedWith, h.ctx, v.tb.SigningScopes); err != nil {
		return zero, err
	}

	// TRUST/ALLOWLIST: key_kid and epoch lifecycle.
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

	// KEY_RESOLVE.
	key, err := v.tb.Resolver.Resolve(ctx, h.ctx.KeyKID, h.ctx.KeyEpoch)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrKeyResolve, err)
	}
	if len(key) != KeyLen {
		return zero, fmt.Errorf("%w: bad key length", ErrKeyResolve)
	}

	// AEAD_OPEN.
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

	// REPLAY_RESERVE: only after authentication + trust + AEAD success.
	if v.tb.Replay == nil {
		return zero, ErrNoReplay
	}
	res, err := v.tb.Replay.Reserve(ctx, replayIdentity(h.ctx), h.nonce[:], h.ctx.Seq)
	if err != nil {
		return zero, err
	}

	// PAYLOAD_VALIDATE.  Release the replay reservation on failure.
	if err := validatePayload(h.ctx); err != nil {
		_ = v.tb.Replay.Rollback(ctx, res)
		return zero, err
	}

	// PAYLOAD_VALIDATE succeeded: make the reservation permanent.  If commit
	// fails, roll the reservation back so the nonce is not left consumed by a
	// half-failed verify.
	if err := v.tb.Replay.Commit(ctx, res); err != nil {
		_ = v.tb.Replay.Rollback(ctx, res)
		return zero, fmt.Errorf("%w: commit: %v", ErrReplay, err)
	}

	return VerifiedPayload{plaintext: pt, header: cloneContext(h.ctx), verified: true}, nil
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
// bytes).  It returns the parsed header, ciphertext and tag.  The returned
// byte slices may alias the input body; VerifyAndOpen copies the ones it
// exposes.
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

func replayIdentity(c Context) ReplayIdentity {
	return ReplayIdentity{KeyKID: append([]byte(nil), c.KeyKID...), KeyEpoch: c.KeyEpoch, SessionID: c.SessionID}
}

func cloneContext(c Context) Context {
	out := c
	out.SigningKID = append([]byte(nil), c.SigningKID...)
	out.KeyKID = append([]byte(nil), c.KeyKID...)
	out.DeviceIDHash = append([]byte(nil), c.DeviceIDHash...)
	out.CapsDigest = append([]byte(nil), c.CapsDigest...)
	return out
}

func authorizeSigningScope(signingKID []byte, c Context, scopes map[string]SigningScope) error {
	scope, ok := scopes[string(signingKID)]
	if !ok {
		return fmt.Errorf("%w: no scope for signing_kid %q", ErrScope, signingKID)
	}
	if !scope.Allows(c) {
		return fmt.Errorf("%w: signing_kid %q may not sign component_id=%q artifact_id=%q engine_id=%q payload_kind=%q",
			ErrScope, signingKID, c.ComponentID, c.ArtifactID, c.EngineID, c.PayloadKind)
	}
	return nil
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func validateHeader(h header) error {
	if err := validateContext(h.ctx); err != nil {
		return err
	}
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

// validateContext enforces the mandatory binding fields.  All of these are
// signed; rejecting empty/oversized values prevents the ATK-01 class of
// unbound envelopes from ever reaching key resolution or replay reservation.
func validateContext(c Context) error {
	strings := map[string]string{
		"build_id":     c.BuildID,
		"server_id":    c.ServerID,
		"component_id": c.ComponentID,
		"artifact_id":  c.ArtifactID,
		"session_id":   c.SessionID,
		"payload_kind": c.PayloadKind,
		"engine_id":    c.EngineID,
	}
	bytes := map[string][]byte{
		"signing_kid":    c.SigningKID,
		"key_kid":        c.KeyKID,
		"device_id_hash": c.DeviceIDHash,
		"caps_digest":    c.CapsDigest,
	}
	for name, v := range strings {
		if len(v) == 0 {
			return fmt.Errorf("%w: %s empty", ErrBadBinding, name)
		}
		if len(v) > MaxBindingLen {
			return fmt.Errorf("%w: %s too long", ErrBadBinding, name)
		}
	}
	for name, v := range bytes {
		if len(v) == 0 {
			return fmt.Errorf("%w: %s empty", ErrBadBinding, name)
		}
		if len(v) > MaxBindingLen {
			return fmt.Errorf("%w: %s too long", ErrBadBinding, name)
		}
	}
	return nil
}

// Seal is the package-level convenience form of (*Sealer).Seal.  The supplied
// sealer gets no NonceStore, so this form aborts with ErrNoNonceStore; use a
// configured Sealer for production sealing.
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
