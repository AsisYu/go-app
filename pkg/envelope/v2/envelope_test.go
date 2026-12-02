package envelopev2

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"
)

// ---- test seams ----

type memResolver struct {
	keys  map[string][]byte
	state map[string]KeyState
	calls []string
}

func (m *memResolver) State(ctx context.Context, keyKID []byte, epoch uint64) (KeyState, error) {
	m.calls = append(m.calls, fmt.Sprintf("state:%s:%d", keyKID, epoch))
	s, ok := m.state[string(keyKID)]
	if !ok {
		return KeyRevoked, ErrRevoked
	}
	return s, nil
}

func (m *memResolver) Resolve(ctx context.Context, keyKID []byte, epoch uint64) ([]byte, error) {
	m.calls = append(m.calls, fmt.Sprintf("resolve:%s:%d", keyKID, epoch))
	k, ok := m.keys[string(keyKID)]
	if !ok {
		return nil, ErrKeyResolve
	}
	return k, nil
}

type memReplay struct {
	nonceSeen map[string]bool
	maxSeq    map[string]uint64
	calls     int
}

func newMemReplay() *memReplay {
	return &memReplay{nonceSeen: map[string]bool{}, maxSeq: map[string]uint64{}}
}

func (m *memReplay) idKey(id ReplayIdentity) string {
	return string(id.KeyKID) + ":" + fmt.Sprintf("%d", id.KeyEpoch) + ":" + id.SessionID
}

func (m *memReplay) Reserve(ctx context.Context, id ReplayIdentity, nonce []byte, seq uint64) (ReplayReservation, error) {
	m.calls++
	ik := m.idKey(id)
	nk := ik + ":" + string(nonce)
	if m.nonceSeen[nk] {
		return ReplayReservation{}, ErrReplay
	}
	if prev, ok := m.maxSeq[ik]; ok && seq <= prev {
		return ReplayReservation{}, ErrSeq
	}
	m.nonceSeen[nk] = true
	prev, had := m.maxSeq[ik]
	m.maxSeq[ik] = seq
	return ReplayReservation{identity: id, nonce: append([]byte(nil), nonce...), seq: seq, prevSeq: prev, hadPrev: had}, nil
}

func (m *memReplay) Commit(ctx context.Context, r ReplayReservation) error {
	// In-memory test seam: Reserve already made the reservation permanent.
	return nil
}

func (m *memReplay) Rollback(ctx context.Context, r ReplayReservation) error {
	ik := m.idKey(r.identity)
	delete(m.nonceSeen, ik+":"+string(r.nonce))
	if r.hadPrev {
		m.maxSeq[ik] = r.prevSeq
	} else {
		delete(m.maxSeq, ik)
	}
	return nil
}

type memNonceStore struct {
	seen map[string]bool
}

func newMemNonceStore() *memNonceStore {
	return &memNonceStore{seen: map[string]bool{}}
}

func (m *memNonceStore) idKey(id ReplayIdentity) string {
	return string(id.KeyKID) + ":" + fmt.Sprintf("%d", id.KeyEpoch) + ":" + id.SessionID
}

func (m *memNonceStore) Reserve(ctx context.Context, id ReplayIdentity, nonce []byte) error {
	k := m.idKey(id) + ":" + string(nonce)
	if m.seen[k] {
		return ErrNonce
	}
	m.seen[k] = true
	return nil
}

type fixedRand struct {
	seq    int
	vals   [][]byte
	failAt int
}

func (f *fixedRand) Read(p []byte) error {
	return f.rand(p)
}

func (f *fixedRand) rand(p []byte) error {
	if f.failAt >= 0 && f.seq >= f.failAt {
		return errors.New("rand failed")
	}
	if f.seq >= len(f.vals) {
		for i := range p {
			p[i] = 0
		}
		f.seq++
		return nil
	}
	v := f.vals[f.seq]
	f.seq++
	copy(p, v)
	return nil
}

func newRand(vals ...[]byte) *fixedRand {
	return &fixedRand{vals: vals, failAt: -1}
}

// ---- helpers ----

func mustSealer(t *testing.T) (*Sealer, ed25519.PrivateKey, ed25519.PublicKey, [KeyLen]byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	s, err := NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	return s.WithNonceStore(newMemNonceStore()), priv, pub, ek
}

func testContext() Context {
	return Context{
		SigningKID:   []byte("signing-kid-1"),
		KeyKID:       []byte("key-kid-1"),
		KeyEpoch:     7,
		BuildID:      "build-1",
		ServerID:     "server-1",
		ComponentID:  "component-1",
		ArtifactID:   "artifact-1",
		SessionID:    "session-1",
		DeviceIDHash: []byte{0xde, 0xad, 0xbe, 0xef},
		IssuedAt:     1000,
		NotAfter:     2000,
		Seq:          42,
		PayloadKind:  "config",
		EngineID:     "engine-1",
		VMOpcodes:    0xCAFE,
		CapsDigest:   []byte{0x01, 0x02, 0x03},
	}
}

func bundleFor(t *testing.T, pub ed25519.PublicKey, ek [KeyLen]byte, c Context) TrustBundle {
	t.Helper()
	res := &memResolver{
		keys:  map[string][]byte{string(c.KeyKID): ek[:]},
		state: map[string]KeyState{string(c.KeyKID): KeyActive},
	}
	return TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub},
		Resolver:   res,
		Replay:     newMemReplay(),
	}
}

func sealOne(t *testing.T) ([]byte, []byte, ed25519.PublicKey, [KeyLen]byte, Context, *memResolver, *memReplay) {
	t.Helper()
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("hello v2"), c)
	if err != nil {
		t.Fatal(err)
	}
	b := bundleFor(t, pub, ek, c)
	res := b.Resolver.(*memResolver)
	rep := b.Replay.(*memReplay)
	return blob, []byte("hello v2"), pub, ek, c, res, rep
}

func verifierFor(t *testing.T, pub ed25519.PublicKey, ek [KeyLen]byte, c Context) *Verifier {
	t.Helper()
	return NewVerifier(bundleFor(t, pub, ek, c)).WithClock(func() time.Time { return time.Unix(1500, 0) })
}

// ---- positive round trip ----

func TestSealAndOpenRoundTrip(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("hello v2"), c)
	if err != nil {
		t.Fatal(err)
	}
	v := verifierFor(t, pub, ek, c)
	got, err := v.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Plaintext, []byte("hello v2")) {
		t.Fatalf("plaintext mismatch: %q", got.Plaintext)
	}
	if got.Header.KeyEpoch != c.KeyEpoch || got.Header.Seq != c.Seq || got.Header.ServerID != c.ServerID {
		t.Fatalf("header mismatch: %+v", got.Header)
	}
}

func TestVerifiedPayloadAuthenticatedFlag(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("hello v2"), c)
	if err != nil {
		t.Fatal(err)
	}
	v := verifierFor(t, pub, ek, c)
	got, err := v.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Authenticated() {
		t.Fatal("VerifyAndOpen payload must report authenticated")
	}

	// 手写字面量即使把字段填满，verified 仍为 false，只能被 Authenticated 拒绝。
	forged := VerifiedPayload{Plaintext: []byte("x"), Header: c}
	if forged.Authenticated() {
		t.Fatal("hand-built payload must not report authenticated")
	}
}

// ---- canonical encoding fixed vector ----

func TestCanonicalEncodingFixedVector(t *testing.T) {
	c := testContext()
	h := header{ctx: c, salt: [SaltLen]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, nonce: [NonceLen]byte{21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}}
	ct := []byte{0xAA, 0xBB, 0xCC}
	tag := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	b := encodeBody(h, ct, tag)

	// Build expected by hand using the same TLV primitives; the vector locks
	// the order and the fixed-width integer encodings.
	var want []byte
	want = putTLV(want, []byte(Magic))
	want = putU32(want, FormatVersion)
	want = putTLV(want, []byte(SuiteID))
	want = putTLV(want, []byte(SigAlgID))
	want = putTLV(want, []byte(KDFAlgID))
	want = putTLV(want, []byte(AEADAlgID))
	want = putTLV(want, c.SigningKID)
	want = putTLV(want, c.KeyKID)
	want = putU64(want, c.KeyEpoch)
	want = putTLV(want, []byte(c.BuildID))
	want = putTLV(want, []byte(c.ServerID))
	want = putTLV(want, []byte(c.ComponentID))
	want = putTLV(want, []byte(c.ArtifactID))
	want = putTLV(want, []byte(c.SessionID))
	want = putTLV(want, c.DeviceIDHash)
	want = putU64(want, c.IssuedAt)
	want = putU64(want, c.NotAfter)
	want = putU64(want, c.Seq)
	want = putTLV(want, []byte(c.PayloadKind))
	want = putTLV(want, []byte(c.EngineID))
	want = putU32(want, c.VMOpcodes)
	want = putTLV(want, c.CapsDigest)
	want = putTLV(want, h.salt[:])
	want = putTLV(want, h.nonce[:])
	want = putU32(want, uint32(len(ct)))
	want = putTLV(want, ct)
	want = putTLV(want, tag)

	if !bytes.Equal(b, want) {
		t.Fatalf("canonical encoding drifted:\n got %x\nwant %x", b, want)
	}
	if len(b) == 0 {
		t.Fatal("empty canonical body")
	}
}

func TestDecodeBodyRejectsFieldReorder(t *testing.T) {
	c := testContext()
	h := header{ctx: c, salt: [SaltLen]byte{1}, nonce: [NonceLen]byte{2}}
	ct := []byte("cipher")
	tag := make([]byte, TagLen)
	body := encodeBody(h, ct, tag)

	// Swap the first two TLV fields (magic and format_version).  The fixed
	// order parser must reject the reordered stream.
	firstLen := 4 + binary.BigEndian.Uint32(body[0:4])
	secondLen := 4 + binary.BigEndian.Uint32(body[firstLen:firstLen+4])
	swapped := make([]byte, 0, len(body))
	swapped = append(swapped, body[firstLen:firstLen+secondLen]...)
	swapped = append(swapped, body[:firstLen]...)
	swapped = append(swapped, body[firstLen+secondLen:]...)
	if _, _, _, err := decodeBody(swapped); !errors.Is(err, ErrCanonical) && !errors.Is(err, ErrBadMagic) {
		t.Fatalf("reordered fields: got %v", err)
	}
}

func TestDecodeBodyRejectsUnknownField(t *testing.T) {
	c := testContext()
	h := header{ctx: c, salt: [SaltLen]byte{1}, nonce: [NonceLen]byte{2}}
	ct := []byte("cipher")
	tag := make([]byte, TagLen)
	body := encodeBody(h, ct, tag)

	// Append an extra unknown field after the final tag; leftover bytes are
	// non-canonical.
	extra := append(append([]byte(nil), body...), 0, 0, 0, 1, 0xFF)
	if _, _, _, err := decodeBody(extra); !errors.Is(err, ErrCanonical) {
		t.Fatalf("unknown field: got %v", err)
	}
}

func TestDecodeBodyRejectsTrailingAndTruncation(t *testing.T) {
	c := testContext()
	h := header{ctx: c, salt: [SaltLen]byte{1}, nonce: [NonceLen]byte{2}}
	ct := []byte("cipher")
	tag := make([]byte, TagLen)
	body := encodeBody(h, ct, tag)

	if _, _, _, err := decodeBody(append(append([]byte(nil), body...), 0)); !errors.Is(err, ErrCanonical) {
		t.Fatalf("trailing byte: got %v", err)
	}
	for i := 1; i < len(body); i++ {
		if _, _, _, err := decodeBody(body[:i]); !errors.Is(err, ErrCanonical) && !errors.Is(err, ErrTooShort) {
			t.Fatalf("truncated at %d: got %v", i, err)
		}
	}
}

func TestDecodeBodyRejectsDuplicateField(t *testing.T) {
	c := testContext()
	h := header{ctx: c, salt: [SaltLen]byte{1}, nonce: [NonceLen]byte{2}}
	ct := []byte("cipher")
	tag := make([]byte, TagLen)
	body := encodeBody(h, ct, tag)

	// Duplicate the first field by inserting another magic TLV right after
	// the first.  The resulting length stream no longer matches the fixed
	// field order, so it must be rejected.
	dup := append([]byte(nil), body...)
	// find end of first TLV (magic): len prefix(4) + 4 bytes
	insert := make([]byte, 0, len(dup)+8)
	insert = append(insert, dup[:8]...)
	insert = append(insert, dup[:8]...)
	insert = append(insert, dup[8:]...)
	if _, _, _, err := decodeBody(insert); !errors.Is(err, ErrCanonical) && !errors.Is(err, ErrBadVersion) {
		t.Fatalf("duplicate field: got %v", err)
	}
}

// ---- field-by-field tampering and signature coverage ----

func TestFieldByFieldTamperingRejected(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)

	// Parse to locate the body for precise tampering.
	body := blob[framingPrefixLen+SigLen:]

	// Locate each field offset by walking the canonical body TLV stream.
	type loc struct {
		name string
		off  int
		n    int
	}
	var locs []loc
	off := 0
	read := func() (v []byte) {
		n := binary.BigEndian.Uint32(body[off : off+4])
		off += 4
		v = body[off : off+int(n)]
		off += int(n)
		return v
	}
	// magic
	locs = append(locs, loc{"magic", off, 4})
	read()
	locs = append(locs, loc{"format_version", off, 4})
	read()
	for _, name := range []string{"suite_id", "sig_alg_id", "kdf_id", "aead_id", "signing_kid", "key_kid"} {
		locs = append(locs, loc{name, off + 4, len(read())})
	}
	// key_epoch u64
	locs = append(locs, loc{"key_epoch", off + 4, 8})
	read()
	for _, name := range []string{"build_id", "server_id", "component_id", "artifact_id", "session_id", "device_id_hash"} {
		locs = append(locs, loc{name, off + 4, len(read())})
	}
	for _, name := range []string{"issued_at", "not_after", "seq"} {
		locs = append(locs, loc{name, off + 4, 8})
		read()
	}
	for _, name := range []string{"payload_kind", "engine_id"} {
		locs = append(locs, loc{name, off + 4, len(read())})
	}
	locs = append(locs, loc{"vm_opcodes", off + 4, 4})
	read()
	locs = append(locs, loc{"caps_digest", off + 4, len(read())})
	locs = append(locs, loc{"salt", off + 4, SaltLen})
	read()
	locs = append(locs, loc{"gcm_nonce", off + 4, NonceLen})
	read()
	locs = append(locs, loc{"ciphertext_len", off + 4, 4})
	read()
	locs = append(locs, loc{"ciphertext", off + 4, len(read())})
	locs = append(locs, loc{"tag", off + 4, TagLen})
	read()

	v := verifierFor(t, pub, ek, c)
	for _, l := range locs {
		if l.off+4+8 > len(blob) {
			continue
		}
		before := append([]byte(nil), blob...)
		// Flip the first bit of the field value.  l.off is relative to body;
		// the body starts after framingPrefixLen+SigLen.
		idx := framingPrefixLen + SigLen + l.off + 4
		if idx >= len(blob) || idx < framingPrefixLen+SigLen {
			t.Fatalf("%s: index %d outside body", l.name, idx)
		}
		orig := before[idx]
		before[idx] ^= 0x80
		if before[idx] == orig {
			t.Fatalf("%s: byte did not change", l.name)
		}
		if _, err := v.VerifyAndOpen(context.Background(), before); err == nil {
			t.Fatalf("tamper %s accepted", l.name)
		}
	}

	// Positive control still passes.
	if _, err := v.VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("positive control failed after tampering: %v", err)
	}
}

func TestTamperSignatureRejected(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	b := append([]byte(nil), blob...)
	b[framingPrefixLen] ^= 0x01 // first signature byte
	v := verifierFor(t, pub, ek, c)
	if _, err := v.VerifyAndOpen(context.Background(), b); !errors.Is(err, ErrSignature) {
		t.Fatalf("signature tamper: got %v", err)
	}
}

func TestTamperCiphertextRejected(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	// Last field is the tag; the ciphertext value is the field before it.
	// Find the tag field and walk backwards.
	body := blob[framingPrefixLen+SigLen:]
	// locate ciphertext value offset by scanning all TLVs and tracking the
	// value offset of the second-to-last field.
	off := 0
	var prevValOff, prevValLen int
	for off < len(body) {
		n := binary.BigEndian.Uint32(body[off : off+4])
		prevValOff = off + 4
		prevValLen = int(n)
		off += 4 + int(n)
		if off >= len(body)-4-TagLen {
			break
		}
	}
	_ = prevValLen
	b := append([]byte(nil), blob...)
	b[framingPrefixLen+SigLen+prevValOff] ^= 0x01
	v := verifierFor(t, pub, ek, c)
	if _, err := v.VerifyAndOpen(context.Background(), b); err == nil {
		t.Fatalf("ciphertext tamper accepted")
	}
}

// ---- AAD binding ----

func TestAADBindingMismatchRejected(t *testing.T) {
	// Prove that AEAD opening is bound to the canonical header AAD: sealing
	// under one header and attempting to open with a different AAD must fail.
	c := testContext()
	h := header{ctx: c, salt: [SaltLen]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, nonce: [NonceLen]byte{21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}}
	hdr := encodeHeader(h)
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	key, err := deriveKey(ek[:], h.salt[:], hdr)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := newAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed := aead.Seal(nil, h.nonce[:], []byte("secret"), aadFor(hdr))
	ct := sealed[:len(sealed)-TagLen]
	tag := sealed[len(sealed)-TagLen:]

	// Wrong AAD (simulate a server-side binding mismatch).
	h2 := h
	h2.ctx.ServerID = "other-server"
	wrongAAD := aadFor(encodeHeader(h2))
	if _, err := aead.Open(nil, h.nonce[:], append(append([]byte(nil), ct...), tag...), wrongAAD); err == nil {
		t.Fatal("AEAD open succeeded with mismatched AAD")
	}

	// Correct AAD still opens.
	if _, err := aead.Open(nil, h.nonce[:], append(append([]byte(nil), ct...), tag...), aadFor(hdr)); err != nil {
		t.Fatalf("AEAD open failed with correct AAD: %v", err)
	}
}

// ---- nonce uniqueness and rand failure ----

func TestNonceUniquenessEnforcedByReplay(t *testing.T) {
	// Two independent Sealers share one NonceStore; the second must abort at
	// Seal time, and (independent of that) the replay store must reject a
	// duplicate nonce within the same identity group.
	s, priv, pub, ek := mustSealer(t)
	c := testContext()
	sharedNonces := newMemNonceStore()

	s1, err := NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	s1 = s1.WithNonceStore(sharedNonces).WithRand(newRand(
		[]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		[]byte{21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
	).rand)
	blob1, err := s1.Seal(context.Background(), []byte("one"), c)
	if err != nil {
		t.Fatal(err)
	}

	s2, err := NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	s2 = s2.WithNonceStore(sharedNonces).WithRand(newRand(
		[]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		[]byte{21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32},
	).rand)
	if _, err := s2.Seal(context.Background(), []byte("two"), c); !errors.Is(err, ErrNonce) {
		t.Fatalf("cross-Sealer nonce reuse: got %v, want nonce error", err)
	}

	// Bypass the NonceStore to construct an envelope that shares the same
	// nonce and identity, then prove the replay store rejects it.
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	rep := newMemReplay()
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: rep}).WithClock(func() time.Time { return time.Unix(1500, 0) })
	if _, err := v.VerifyAndOpen(context.Background(), blob1); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := v.VerifyAndOpen(context.Background(), blob1); !errors.Is(err, ErrReplay) {
		t.Fatalf("second open with duplicate nonce: got %v, want replay", err)
	}
	_ = s
}

func TestRandFailureAbortsSeal(t *testing.T) {
	s, _, _, _ := mustSealer(t)
	rr := newRand()
	rr.failAt = 0
	s = s.WithRand(rr.rand)
	_, err := s.Seal(context.Background(), []byte("x"), testContext())
	if !errors.Is(err, ErrRand) {
		t.Fatalf("rand failure: got %v", err)
	}
}

// ---- verify-before-parse: forged unsigned fields must not be interpreted ----

func TestVerifyBeforeParseForgedUnsignedField(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)

	// Corrupt an internal field (server_id) and also corrupt the signature so
	// that the signature check fails.  The forged server_id must never be
	// parsed; the resolver/clock must not be called.
	b := append([]byte(nil), blob...)
	body := b[framingPrefixLen+SigLen:]
	// Locate server_id value offset (walk: magic, version, suite, sig_alg, kdf,
	// aead, signing_kid, key_kid, key_epoch, build_id, then server_id).
	off := 0
	skip := func() { n := binary.BigEndian.Uint32(body[off : off+4]); off += 4 + int(n) }
	skip() // magic
	skip() // version
	skip() // suite
	skip() // sig_alg
	skip() // kdf
	skip() // aead
	skip() // signing_kid
	skip() // key_kid
	skip() // key_epoch
	skip() // build_id
	// server_id value begins at off+4
	serverValOff := off + 4
	b[framingPrefixLen+SigLen+serverValOff] ^= 0x01 // forge server_id
	b[framingPrefixLen] ^= 0x01                     // invalidate signature

	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	rep := newMemReplay()
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: rep}).WithClock(func() time.Time { return time.Unix(1500, 0) })

	if _, err := v.VerifyAndOpen(context.Background(), b); !errors.Is(err, ErrSignature) {
		t.Fatalf("forged unsigned field: got %v", err)
	}
	if len(res.calls) != 0 || rep.calls != 0 {
		t.Fatalf("internal fields interpreted before verification: resolver=%v replay=%d", res.calls, rep.calls)
	}
}

// ---- authenticate-before-reserve: forged high seq must not pollute replay ----

func TestAuthBeforeReplayReserve(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	good, err := s.Seal(context.Background(), []byte("good"), c)
	if err != nil {
		t.Fatal(err)
	}

	// Build a forged blob with a high seq and an invalid signature.  It must
	// fail before Reserve is called.
	forged := append([]byte(nil), good...)
	body := forged[framingPrefixLen+SigLen:]
	off := 0
	skip := func() { n := binary.BigEndian.Uint32(body[off : off+4]); off += 4 + int(n) }
	skip() // magic
	skip() // version
	skip() // suite
	skip() // sig_alg
	skip() // kdf
	skip() // aead
	skip() // signing_kid
	skip() // key_kid
	skip() // key_epoch
	skip() // build_id
	skip() // server_id
	skip() // component_id
	skip() // artifact_id
	skip() // session_id
	skip() // device_id_hash
	skip() // issued_at
	skip() // not_after
	// seq value starts at off+4
	seqValOff := off + 4
	binary.BigEndian.PutUint64(forged[framingPrefixLen+SigLen+seqValOff:], 9999999999)
	forged[framingPrefixLen] ^= 0x01 // break signature

	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	rep := newMemReplay()
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: rep}).WithClock(func() time.Time { return time.Unix(1500, 0) })

	if _, err := v.VerifyAndOpen(context.Background(), forged); !errors.Is(err, ErrSignature) {
		t.Fatalf("forged high seq: got %v", err)
	}
	if rep.calls != 0 {
		t.Fatalf("replay reserved before authentication: %d calls", rep.calls)
	}

	// The legitimate envelope must still open (forged seq did not pollute).
	if _, err := v.VerifyAndOpen(context.Background(), good); err != nil {
		t.Fatalf("legitimate envelope rejected after forged seq: %v", err)
	}
}

// ---- state machine: revoked / unknown kid / expired ----

func TestRevokedKeyRejected(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("x"), c)
	if err != nil {
		t.Fatal(err)
	}
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyRevoked}}
	rep := newMemReplay()
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: rep}).WithClock(func() time.Time { return time.Unix(1500, 0) })
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked: got %v", err)
	}
	if rep.calls != 0 {
		t.Fatalf("replay reserved for revoked key")
	}
}

func TestUnknownSigningKidRejected(t *testing.T) {
	blob, _, _, ek, c, _, _ := sealOne(t)
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{}, Resolver: res, Replay: newMemReplay()}).WithClock(func() time.Time { return time.Unix(1500, 0) })
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrSignature) && !errors.Is(err, ErrAllowlist) {
		t.Fatalf("unknown signing kid: got %v", err)
	}
}

func TestExpiredEnvelopeRejected(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	c.IssuedAt = 100
	c.NotAfter = 200
	blob, err := s.Seal(context.Background(), []byte("x"), c)
	if err != nil {
		t.Fatal(err)
	}
	v := verifierFor(t, pub, ek, c) // clock at 1500
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrStale) {
		t.Fatalf("expired: got %v", err)
	}
}

// ---- framing: truncation, trailing, oversized length ----

func TestFramingRejections(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	v := verifierFor(t, pub, ek, c)

	// truncation
	for i := 0; i < len(blob); i++ {
		if _, err := v.VerifyAndOpen(context.Background(), blob[:i]); err == nil {
			t.Fatalf("truncated at %d accepted", i)
		}
	}
	// trailing byte
	if _, err := v.VerifyAndOpen(context.Background(), append(append([]byte(nil), blob...), 0)); !errors.Is(err, ErrTrailing) {
		t.Fatalf("trailing: got %v", err)
	}
	// oversized declared length: patch body_len to MaxBodyLen+1
	b := append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(b[8:12], MaxBodyLen+1)
	if _, err := v.VerifyAndOpen(context.Background(), b); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized: got %v", err)
	}
	// bad magic / version
	b2 := append([]byte(nil), blob...)
	b2[0] ^= 0x01
	if _, err := v.VerifyAndOpen(context.Background(), b2); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("bad magic: got %v", err)
	}
	b3 := append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(b3[4:8], 1)
	if _, err := v.VerifyAndOpen(context.Background(), b3); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("bad version: got %v", err)
	}
}

// ---- RFC 8032 Ed25519 test vector ----

func TestRFC8032Ed25519Vector(t *testing.T) {
	// RFC 8032 Section 7.1 TEST 1 (empty message), decoded from the frozen
	// audit vectors.
	seedHex := "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	pubHex := "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	sigHex := "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

	seed := make([]byte, hex.DecodedLen(len(seedHex)))
	if _, err := hex.Decode(seed, []byte(seedHex)); err != nil {
		t.Fatal(err)
	}
	wantPub := make([]byte, hex.DecodedLen(len(pubHex)))
	if _, err := hex.Decode(wantPub, []byte(pubHex)); err != nil {
		t.Fatal(err)
	}
	wantSig := make([]byte, hex.DecodedLen(len(sigHex)))
	if _, err := hex.Decode(wantSig, []byte(sigHex)); err != nil {
		t.Fatal(err)
	}

	priv := ed25519.NewKeyFromSeed(seed)
	gotPub := priv.Public().(ed25519.PublicKey)
	if !bytes.Equal(gotPub, wantPub) {
		t.Fatalf("RFC8032 public key mismatch:\n got %x\nwant %x", gotPub, wantPub)
	}
	gotSig := ed25519.Sign(priv, nil)
	if !bytes.Equal(gotSig, wantSig) {
		t.Fatalf("RFC8032 signature mismatch:\n got %x\nwant %x", gotSig, wantSig)
	}
	if !ed25519.Verify(gotPub, nil, wantSig) {
		t.Fatal("RFC8032 vector failed to verify")
	}
}

// ---- RFC 5869 HKDF test vector ----

func TestRFC5869HKDFVector(t *testing.T) {
	// RFC 5869 Test Case 1 (SHA-256).
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	info := []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9}
	wantOKM := []byte{
		0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
		0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
		0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
		0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
		0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
		0x58, 0x65,
	}
	r := hkdf.New(sha256.New, ikm, salt, info)
	okm := make([]byte, len(wantOKM))
	if _, err := r.Read(okm); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(okm, wantOKM) {
		t.Fatalf("RFC5869 vector mismatch:\n got %x\nwant %x", okm, wantOKM)
	}
}

// ---- NIST GCM test vector ----

func TestNISTGCMVector(t *testing.T) {
	// NIST GCM revised test vector, AES-256 zero-key case (frozen audit
	// vectors).  Assert both ciphertext and tag.
	keyHex := "0000000000000000000000000000000000000000000000000000000000000000"
	nonceHex := "000000000000000000000000"
	ptHex := "00000000000000000000000000000000"
	ctHex := "cea7403d4d606b6e074ec5d3baf39d18"
	tagHex := "d0d1c8a799996bf0265b98b5d48ab919"

	decode := func(s string) []byte {
		b := make([]byte, hex.DecodedLen(len(s)))
		if _, err := hex.Decode(b, []byte(s)); err != nil {
			t.Fatal(err)
		}
		return b
	}
	key := decode(keyHex)
	nonce := decode(nonceHex)
	pt := decode(ptHex)
	wantCT := decode(ctHex)
	wantTag := decode(tagHex)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithTagSize(block, TagLen)
	if err != nil {
		t.Fatal(err)
	}
	sealed := aead.Seal(nil, nonce, pt, nil)
	if !bytes.Equal(sealed[:len(wantCT)], wantCT) {
		t.Fatalf("NIST GCM ciphertext mismatch:\n got %x\nwant %x", sealed[:len(wantCT)], wantCT)
	}
	if !bytes.Equal(sealed[len(wantCT):], wantTag) {
		t.Fatalf("NIST GCM tag mismatch:\n got %x\nwant %x", sealed[len(wantCT):], wantTag)
	}
	opened, err := aead.Open(nil, nonce, sealed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, pt) {
		t.Fatal("NIST GCM round trip mismatch")
	}
}
