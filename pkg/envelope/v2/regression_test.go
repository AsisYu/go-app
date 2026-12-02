package envelopev2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// rawSeal signs an arbitrary Context (bypassing Seal's own validation) so the
// regression tests can construct envelopes that Seal would refuse to emit.
func rawSeal(t *testing.T, priv ed25519.PrivateKey, c Context, salt, nonce []byte, pt []byte) []byte {
	return rawSealMutate(t, priv, c, salt, nonce, pt, nil)
}

// rawSealMutate signs an arbitrary Context and lets the test mutate the
// ciphertext/tag before the body is signed (so the signature stays valid and
// the failure must come from AEAD open).
func rawSealMutate(t *testing.T, priv ed25519.PrivateKey, c Context, salt, nonce []byte, pt []byte, mutate func(ct, tag []byte)) []byte {
	t.Helper()
	h := header{ctx: c}
	copy(h.salt[:], salt)
	copy(h.nonce[:], nonce)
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
	sealed := aead.Seal(nil, h.nonce[:], pt, aadFor(hdr))
	ct := sealed[:len(sealed)-TagLen]
	tag := sealed[len(sealed)-TagLen:]
	if mutate != nil {
		mutate(ct, tag)
	}
	body := encodeBody(h, ct, tag)
	sig := ed25519.Sign(priv, signingInput(body))
	out := make([]byte, 0, framingPrefixLen+SigLen+len(body))
	out = append(out, Magic...)
	out = binary.BigEndian.AppendUint32(out, FormatVersion)
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, sig...)
	out = append(out, body...)
	return out
}

func defaultVerifierFor(t *testing.T, pub ed25519.PublicKey, c Context, replay ReplayStore) *Verifier {
	t.Helper()
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	return NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: replay}).WithClock(func() time.Time { return time.Unix(1500, 0) })
}

func TestATK01_EmptyMandatoryBindingsRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := testContext()
	salt := bytes.Repeat([]byte{1}, SaltLen)
	nonce := bytes.Repeat([]byte{2}, NonceLen)

	fields := []struct {
		name string
		mut  func(*Context)
	}{
		{"server_id", func(c *Context) { c.ServerID = "" }},
		{"session_id", func(c *Context) { c.SessionID = "" }},
		{"build_id", func(c *Context) { c.BuildID = "" }},
		{"component_id", func(c *Context) { c.ComponentID = "" }},
		{"artifact_id", func(c *Context) { c.ArtifactID = "" }},
		{"engine_id", func(c *Context) { c.EngineID = "" }},
		{"device_id_hash", func(c *Context) { c.DeviceIDHash = nil }},
		{"key_kid", func(c *Context) { c.KeyKID = nil }},
		{"signing_kid", func(c *Context) { c.SigningKID = nil }},
		{"caps_digest", func(c *Context) { c.CapsDigest = nil }},
	}
	for _, tc := range fields {
		c := base
		tc.mut(&c)
		blob := rawSeal(t, priv, c, salt, nonce, []byte("x"))
		v := defaultVerifierFor(t, pub, c, newMemReplay())
		if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrBadBinding) {
			t.Fatalf("%s empty: got %v, want ErrBadBinding", tc.name, err)
		}
	}
}

func TestATK02_NilReplayStoreRejected(t *testing.T) {
	s, _, pub, ek := mustSealer(t)
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("x"), c)
	if err != nil {
		t.Fatal(err)
	}
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: nil}).WithClock(func() time.Time { return time.Unix(1500, 0) })
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrNoReplay) {
		t.Fatalf("nil replay store: got %v, want ErrNoReplay", err)
	}
}

func TestATK03_LowSeqRejectedPerIdentity(t *testing.T) {
	_, priv, pub, _ := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{3}, SaltLen)
	nonce1 := bytes.Repeat([]byte{4}, NonceLen)
	nonce2 := bytes.Repeat([]byte{5}, NonceLen)
	nonce3 := bytes.Repeat([]byte{6}, NonceLen)

	c.Seq = 5
	blob5 := rawSeal(t, priv, c, salt, nonce1, []byte("a"))
	c.Seq = 5
	blob5b := rawSeal(t, priv, c, salt, nonce2, []byte("b"))
	c.Seq = 4
	blob4 := rawSeal(t, priv, c, salt, nonce3, []byte("c"))

	rep := newMemReplay()
	v := defaultVerifierFor(t, pub, c, rep)
	if _, err := v.VerifyAndOpen(context.Background(), blob5); err != nil {
		t.Fatalf("seq=5 first: %v", err)
	}
	if _, err := v.VerifyAndOpen(context.Background(), blob5b); !errors.Is(err, ErrSeq) {
		t.Fatalf("seq=5 equal: got %v, want ErrSeq", err)
	}
	if _, err := v.VerifyAndOpen(context.Background(), blob4); !errors.Is(err, ErrSeq) {
		t.Fatalf("seq=4 lower: got %v, want ErrSeq", err)
	}
}

func TestATK05_ReplayIdentityIncludesEpoch(t *testing.T) {
	_, priv, pub, _ := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{7}, SaltLen)
	nonce := bytes.Repeat([]byte{8}, NonceLen)

	c.KeyEpoch = 1
	blob1 := rawSeal(t, priv, c, salt, nonce, []byte("a"))
	c.KeyEpoch = 2
	blob2 := rawSeal(t, priv, c, salt, nonce, []byte("b"))

	rep := newMemReplay()
	v1 := defaultVerifierFor(t, pub, c, rep)
	if _, err := v1.VerifyAndOpen(context.Background(), blob1); err != nil {
		t.Fatalf("epoch 1: %v", err)
	}
	c2 := testContext()
	c2.KeyEpoch = 2
	v2 := defaultVerifierFor(t, pub, c2, rep)
	if _, err := v2.VerifyAndOpen(context.Background(), blob2); err != nil {
		t.Fatalf("epoch 2 (different key): %v", err)
	}
}

func TestATK06_ReplayIdentityIncludesSession(t *testing.T) {
	_, priv, pub, _ := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{9}, SaltLen)
	nonce := bytes.Repeat([]byte{10}, NonceLen)

	c.SessionID = "session-A"
	blobA := rawSeal(t, priv, c, salt, nonce, []byte("a"))
	c.SessionID = "session-B"
	blobB := rawSeal(t, priv, c, salt, nonce, []byte("b"))

	rep := newMemReplay()
	cA := testContext()
	cA.SessionID = "session-A"
	cB := testContext()
	cB.SessionID = "session-B"
	vA := defaultVerifierFor(t, pub, cA, rep)
	if _, err := vA.VerifyAndOpen(context.Background(), blobA); err != nil {
		t.Fatalf("session A: %v", err)
	}
	vB := defaultVerifierFor(t, pub, cB, rep)
	if _, err := vB.VerifyAndOpen(context.Background(), blobB); err != nil {
		t.Fatalf("session B (different key): %v", err)
	}
}

func TestATK04_AEADFailureDoesNotConsumeNonce(t *testing.T) {
	_, priv, pub, ek := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{13}, SaltLen)
	nonce := bytes.Repeat([]byte{14}, NonceLen)

	// A validly-signed envelope whose ciphertext is corrupted: signature
	// passes, AEAD open must fail, and replay must not have been reserved.
	bad := rawSealMutate(t, priv, c, salt, nonce, []byte("good"), func(ct, _ []byte) {
		ct[0] ^= 0x01
	})
	// A legitimate envelope with the same nonce/identity, sealed independently.
	good := rawSeal(t, priv, c, salt, nonce, []byte("good"))

	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	rep := newMemReplay()
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: rep}).WithClock(func() time.Time { return time.Unix(1500, 0) })

	if _, err := v.VerifyAndOpen(context.Background(), bad); !errors.Is(err, ErrAEAD) {
		t.Fatalf("corrupted ciphertext: got %v, want ErrAEAD", err)
	}
	if rep.calls != 0 {
		t.Fatalf("replay reserved before AEAD success: %d calls", rep.calls)
	}
	if _, err := v.VerifyAndOpen(context.Background(), good); err != nil {
		t.Fatalf("legitimate envelope after AEAD failure: %v", err)
	}
}

func TestATK11_NilNonceStoreAbortsSeal(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	s, err := NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Seal(context.Background(), []byte("x"), testContext()); !errors.Is(err, ErrNoNonceStore) {
		t.Fatalf("nil nonce store: got %v, want ErrNoNonceStore", err)
	}
}

func TestATK11_CrossSealerNonceReuseAbortsSeal(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	_ = pub
	store := newMemNonceStore()
	mk := func() *Sealer {
		s, err := NewSealer(priv, ek[:])
		if err != nil {
			t.Fatal(err)
		}
		return s.WithNonceStore(store)
	}
	rr := func() Rand {
		return newRand(
			bytes.Repeat([]byte{11}, SaltLen),
			bytes.Repeat([]byte{12}, NonceLen),
		).rand
	}
	s1 := mk().WithRand(rr())
	if _, err := s1.Seal(context.Background(), []byte("one"), testContext()); err != nil {
		t.Fatal(err)
	}
	s2 := mk().WithRand(rr())
	if _, err := s2.Seal(context.Background(), []byte("two"), testContext()); !errors.Is(err, ErrNonce) {
		t.Fatalf("cross-Sealer nonce reuse: got %v, want ErrNonce", err)
	}
}

func TestPackageLevelSealAndVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	c := testContext()

	// Package-level Seal has no NonceStore, so it must abort (negative).
	if _, err := Seal(context.Background(), []byte("x"), c, priv, ek[:]); !errors.Is(err, ErrNoNonceStore) {
		t.Fatalf("package Seal: got %v, want ErrNoNonceStore", err)
	}

	// Package-level VerifyAndOpen with a nil replay store must reject.
	now := time.Now().Unix()
	c.IssuedAt = uint64(now - 60)
	c.NotAfter = uint64(now + 60)
	s, err := NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	s = s.WithNonceStore(newMemNonceStore())
	blob, err := s.Seal(context.Background(), []byte("x"), c)
	if err != nil {
		t.Fatal(err)
	}
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	_, err = VerifyAndOpen(context.Background(), blob, TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: nil})
	if !errors.Is(err, ErrNoReplay) {
		t.Fatalf("package VerifyAndOpen nil replay: got %v", err)
	}
}
