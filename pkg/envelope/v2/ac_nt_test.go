package envelopev2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	envelopev2test "github.com/AsisYu/go-app/internal/testutil/envelopev2"
)

// This file maps the Envelope v2 acceptance criteria (AC-01..AC-10) and
// negative tests (NT-01..NT-10) to named Go tests.  It only uses the real
// VerifyAndOpen / Seal / KeyResolver / ReplayStore seams from T01.

func acntBody(t *testing.T, c Context, salt, nonce, pt []byte) []byte {
	t.Helper()
	if len(salt) != SaltLen || len(nonce) != NonceLen {
		t.Fatalf("bad salt/nonce lengths: %d/%d", len(salt), len(nonce))
	}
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
	return encodeBody(h, ct, tag)
}

func acntFrame(t *testing.T, priv ed25519.PrivateKey, body []byte) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, signingInput(body))
	out := make([]byte, 0, framingPrefixLen+SigLen+len(body))
	out = append(out, Magic...)
	out = binary.BigEndian.AppendUint32(out, FormatVersion)
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, sig...)
	out = append(out, body...)
	return out
}

func acntVerifierWithState(t *testing.T, pub ed25519.PublicKey, ek [KeyLen]byte, c Context, state KeyState) *Verifier {
	t.Helper()
	res := &memResolver{
		keys:  map[string][]byte{string(c.KeyKID): ek[:]},
		state: map[string]KeyState{string(c.KeyKID): state},
	}
	return NewVerifier(trustBundleForTest(c, pub, res, newMemReplay())).
		WithClock(func() time.Time { return time.Unix(1500, 0) })
}

func TestAC01_CanonicalTLVStrictEncoding(t *testing.T) {
	c := testContext()
	salt := bytes.Repeat([]byte{1}, SaltLen)
	nonce := bytes.Repeat([]byte{2}, NonceLen)
	body := acntBody(t, c, salt, nonce, []byte("ac01"))

	got, ct, tag, err := decodeBody(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.ctx.ServerID != c.ServerID || got.ctx.Seq != c.Seq || got.ctx.KeyEpoch != c.KeyEpoch {
		t.Fatalf("decoded context mismatch: %+v", got.ctx)
	}
	if len(ct) != len("ac01") || len(tag) != TagLen {
		t.Fatalf("unexpected ct/tag lengths: %d/%d", len(ct), len(tag))
	}
	if _, _, _, err := decodeBody(append(append([]byte(nil), body...), 0)); !errors.Is(err, ErrCanonical) {
		t.Fatalf("trailing byte: got %v, want ErrCanonical", err)
	}
}

func TestAC02_SignatureAndAADBindings(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	v := verifierFor(t, pub, ek, c)

	b := append([]byte(nil), blob...)
	b[framingPrefixLen] ^= 0x01
	if _, err := v.VerifyAndOpen(context.Background(), b); !errors.Is(err, ErrSignature) {
		t.Fatalf("signature tamper: got %v, want ErrSignature", err)
	}

	b = append([]byte(nil), blob...)
	// Flip a ciphertext byte inside the signed body.  The signature still
	// verifies, so the failure must come from the AEAD/AAD binding.
	bodyStart := framingPrefixLen + SigLen
	b[bodyStart+len(b)-bodyStart-TagLen-1] ^= 0x01
	if _, err := v.VerifyAndOpen(context.Background(), b); err == nil {
		t.Fatal("ciphertext tamper accepted")
	}
}

func TestAC03_KeyLifecycleStates(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)

	if _, err := acntVerifierWithState(t, pub, ek, c, KeyActive).VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("active: %v", err)
	}
	if _, err := acntVerifierWithState(t, pub, ek, c, KeyDecryptOnly).VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("decrypt-only: %v", err)
	}
	if _, err := acntVerifierWithState(t, pub, ek, c, KeyRevoked).VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked: got %v, want ErrRevoked", err)
	}
}

func TestAC04_NonceStoreAndRandFailure(t *testing.T) {
	_, priv, _, ek := mustSealer(t)
	c := testContext()

	s, err := NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	s = s.WithNonceStore(newMemNonceStore()).WithRand(func([]byte) error { return errors.New("rand failed") })
	if _, err := s.Seal(context.Background(), []byte("x"), c); !errors.Is(err, ErrRand) {
		t.Fatalf("rand failure: got %v, want ErrRand", err)
	}

	shared := newMemNonceStore()
	mk := func() *Sealer {
		s, err := NewSealer(priv, ek[:])
		if err != nil {
			t.Fatal(err)
		}
		rr := newRand(
			bytes.Repeat([]byte{1}, SaltLen),
			bytes.Repeat([]byte{2}, NonceLen),
		).rand
		return s.WithNonceStore(shared).WithRand(rr)
	}
	if _, err := mk().Seal(context.Background(), []byte("one"), c); err != nil {
		t.Fatal(err)
	}
	if _, err := mk().Seal(context.Background(), []byte("two"), c); !errors.Is(err, ErrNonce) {
		t.Fatalf("nonce reuse: got %v, want ErrNonce", err)
	}
}

func TestAC05_ReplaySequenceMonotonic(t *testing.T) {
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
		t.Fatalf("first seq=5: %v", err)
	}
	if _, err := v.VerifyAndOpen(context.Background(), blob5b); !errors.Is(err, ErrSeq) {
		t.Fatalf("equal seq: got %v, want ErrSeq", err)
	}
	if _, err := v.VerifyAndOpen(context.Background(), blob4); !errors.Is(err, ErrSeq) {
		t.Fatalf("lower seq: got %v, want ErrSeq", err)
	}
}

func TestAC06_BindingFieldTamperRejected(t *testing.T) {
	_, priv, pub, _ := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{7}, SaltLen)
	nonce := bytes.Repeat([]byte{8}, NonceLen)

	body := acntBody(t, c, salt, nonce, []byte("ac06"))
	patched := bytes.Replace(body, []byte(c.ServerID), []byte("server-2"), 1)
	if bytes.Equal(patched, body) {
		t.Fatal("server_id was not patched")
	}
	blob := acntFrame(t, priv, patched)
	v := defaultVerifierFor(t, pub, c, newMemReplay())
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrAEAD) {
		t.Fatalf("binding-field swap: got %v, want ErrAEAD", err)
	}
}

func TestAC07_BoundedFramingRejections(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	v := verifierFor(t, pub, ek, c)

	if _, err := v.VerifyAndOpen(context.Background(), blob[:1]); !errors.Is(err, ErrTooShort) {
		t.Fatalf("truncated: got %v, want ErrTooShort", err)
	}
	if _, err := v.VerifyAndOpen(context.Background(), append(append([]byte(nil), blob...), 0)); !errors.Is(err, ErrTrailing) {
		t.Fatalf("trailing: got %v, want ErrTrailing", err)
	}
	b := append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(b[8:12], MaxBodyLen+1)
	if _, err := v.VerifyAndOpen(context.Background(), b); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized: got %v, want ErrTooLarge", err)
	}
}

func TestAC08_NoLegacyOrPlaintextFallback(t *testing.T) {
	_, _, pub, ek, c, _, _ := sealOne(t)
	legacy := make([]byte, framingPrefixLen+SigLen)
	copy(legacy[:4], "NJS2")
	v := acntVerifierWithState(t, pub, ek, c, KeyActive)
	if _, err := v.VerifyAndOpen(context.Background(), legacy); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("legacy magic: got %v, want ErrBadMagic", err)
	}

	s, _, _, _ := mustSealer(t)
	blob, err := s.Seal(context.Background(), []byte("x"), testContext())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(blob, []byte(Magic)) {
		t.Fatal("sealed envelope does not start with Envelope v2 magic")
	}
}

func TestAC09_RejectedEnvelopeHasNoResolverOrReplayCalls(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	rep := newMemReplay()
	v := NewVerifier(trustBundleForTest(c, pub, res, rep)).WithClock(func() time.Time { return time.Unix(1500, 0) })

	b := append([]byte(nil), blob...)
	b[framingPrefixLen] ^= 0x01
	if _, err := v.VerifyAndOpen(context.Background(), b); err == nil {
		t.Fatal("tampered envelope accepted")
	}
	if len(res.calls) != 0 || rep.calls != 0 {
		t.Fatalf("rejected envelope had side effects: resolver=%v replay=%d", res.calls, rep.calls)
	}
}

func TestAC10_NoPanicOnMutatedInputs(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	v := verifierFor(t, pub, ek, c)

	for i := 0; i < len(blob); i++ {
		b := append([]byte(nil), blob...)
		b[i] ^= 0x80
		_, _ = v.VerifyAndOpen(context.Background(), b)
	}
	for i := 0; i < len(blob); i++ {
		_, _ = v.VerifyAndOpen(context.Background(), blob[:i])
	}
}

func TestNT01_FieldByFieldTamperingRejected(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	v := verifierFor(t, pub, ek, c)

	for i := 0; i < len(blob); i++ {
		b := append([]byte(nil), blob...)
		b[i] ^= 0x01
		if _, err := v.VerifyAndOpen(context.Background(), b); err == nil {
			t.Fatalf("byte %d tampering accepted", i)
		}
	}
	if _, err := v.VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("positive control failed: %v", err)
	}
}

func TestNT02_AtMostOnceAndReplayRejection(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	v := verifierFor(t, pub, ek, c)

	if _, err := v.VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate nonce: got %v, want ErrReplay", err)
	}
}

func TestNT03_LegacyLowSeqRevokedUnknownVersionDeletedFieldOldSuite(t *testing.T) {
	_, priv, pub, ek := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{9}, SaltLen)
	nonce := bytes.Repeat([]byte{10}, NonceLen)

	t.Run("legacy magic", func(t *testing.T) {
		legacy := make([]byte, framingPrefixLen+SigLen)
		copy(legacy[:4], "NJS2")
		v := acntVerifierWithState(t, pub, ek, c, KeyActive)
		if _, err := v.VerifyAndOpen(context.Background(), legacy); !errors.Is(err, ErrBadMagic) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("low seq", func(t *testing.T) {
		c.Seq = 5
		blob5 := rawSeal(t, priv, c, salt, nonce, []byte("a"))
		rep := newMemReplay()
		v := defaultVerifierFor(t, pub, c, rep)
		if _, err := v.VerifyAndOpen(context.Background(), blob5); err != nil {
			t.Fatal(err)
		}
		c.Seq = 4
		blob4 := rawSeal(t, priv, c, salt, bytes.Repeat([]byte{11}, NonceLen), []byte("b"))
		if _, err := v.VerifyAndOpen(context.Background(), blob4); !errors.Is(err, ErrSeq) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("revoked", func(t *testing.T) {
		blob := rawSeal(t, priv, c, salt, nonce, []byte("x"))
		v := acntVerifierWithState(t, pub, ek, c, KeyRevoked)
		if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrRevoked) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unknown version", func(t *testing.T) {
		blob := rawSeal(t, priv, c, salt, nonce, []byte("x"))
		b := append([]byte(nil), blob...)
		binary.BigEndian.PutUint32(b[4:8], 1)
		v := defaultVerifierFor(t, pub, c, newMemReplay())
		if _, err := v.VerifyAndOpen(context.Background(), b); !errors.Is(err, ErrBadVersion) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("deleted security field", func(t *testing.T) {
		bad := c
		bad.ServerID = ""
		blob := rawSeal(t, priv, bad, salt, nonce, []byte("x"))
		v := defaultVerifierFor(t, pub, bad, newMemReplay())
		if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrBadBinding) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("old suite", func(t *testing.T) {
		body := acntBody(t, c, salt, nonce, []byte("x"))
		oldSuite := "OLD" + strings.Repeat("X", len(SuiteID)-3)
		patched := bytes.Replace(body, []byte(SuiteID), []byte(oldSuite), 1)
		if bytes.Equal(patched, body) {
			t.Fatal("suite_id was not patched")
		}
		blob := acntFrame(t, priv, patched)
		v := defaultVerifierFor(t, pub, c, newMemReplay())
		if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrCanonical) {
			t.Fatalf("got %v, want ErrCanonical", err)
		}
	})
}

func TestNT04_RandomNonceErrorsAndWrongNonce(t *testing.T) {
	_, priv, pub, ek := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{12}, SaltLen)
	nonceA := bytes.Repeat([]byte{13}, NonceLen)
	nonceB := bytes.Repeat([]byte{14}, NonceLen)

	t.Run("rand failure", func(t *testing.T) {
		s, err := NewSealer(priv, ek[:])
		if err != nil {
			t.Fatal(err)
		}
		s = s.WithNonceStore(newMemNonceStore()).WithRand(func([]byte) error { return errors.New("rand failed") })
		if _, err := s.Seal(context.Background(), []byte("x"), c); !errors.Is(err, ErrRand) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("duplicate nonce", func(t *testing.T) {
		shared := newMemNonceStore()
		mk := func() *Sealer {
			s, err := NewSealer(priv, ek[:])
			if err != nil {
				t.Fatal(err)
			}
			rr := newRand(salt, nonceA).rand
			return s.WithNonceStore(shared).WithRand(rr)
		}
		if _, err := mk().Seal(context.Background(), []byte("one"), c); err != nil {
			t.Fatal(err)
		}
		if _, err := mk().Seal(context.Background(), []byte("two"), c); !errors.Is(err, ErrNonce) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("wrong nonce decrypt", func(t *testing.T) {
		body := acntBody(t, c, salt, nonceA, []byte("x"))
		patched := bytes.Replace(body, nonceA, nonceB, 1)
		if bytes.Equal(patched, body) {
			t.Fatal("nonce was not patched")
		}
		blob := acntFrame(t, priv, patched)
		v := defaultVerifierFor(t, pub, c, newMemReplay())
		if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrAEAD) {
			t.Fatalf("got %v, want ErrAEAD", err)
		}
	})
}

func TestNT05_KeyLifecycleAndExpiry(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)

	if _, err := acntVerifierWithState(t, pub, ek, c, KeyActive).VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("active: %v", err)
	}
	if _, err := acntVerifierWithState(t, pub, ek, c, KeyDecryptOnly).VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("decrypt-only: %v", err)
	}
	if _, err := acntVerifierWithState(t, pub, ek, c, KeyRevoked).VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	expired := acntVerifierWithState(t, pub, ek, c, KeyActive).WithClock(func() time.Time { return time.Unix(3000, 0) })
	if _, err := expired.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrStale) {
		t.Fatalf("expired: %v", err)
	}
}

func TestNT06_BindingFieldSwapAADMismatch(t *testing.T) {
	_, priv, pub, _ := mustSealer(t)
	c := testContext()
	salt := bytes.Repeat([]byte{15}, SaltLen)
	nonce := bytes.Repeat([]byte{16}, NonceLen)
	body := acntBody(t, c, salt, nonce, []byte("nt06"))

	fields := []string{c.BuildID, c.ServerID, c.ComponentID, c.ArtifactID, c.SessionID, c.EngineID}
	for _, field := range fields {
		replacement := strings.Repeat("X", len(field))
		patched := bytes.Replace(body, []byte(field), []byte(replacement), 1)
		if bytes.Equal(patched, body) {
			t.Fatalf("field %q was not patched", field)
		}
		blob := acntFrame(t, priv, patched)
		res := &memResolver{
			keys:  map[string][]byte{string(c.KeyKID): nil},
			state: map[string]KeyState{string(c.KeyKID): KeyActive},
		}
		var ek [KeyLen]byte
		for i := range ek {
			ek[i] = byte(i + 1)
		}
		res.keys[string(c.KeyKID)] = ek[:]
		tb := trustBundleForTest(c, pub, res, newMemReplay())
		scope := tb.SigningScopes[string(c.SigningKID)]
		scope.ComponentIDs = append(scope.ComponentIDs, replacement)
		scope.ArtifactIDs = append(scope.ArtifactIDs, replacement)
		scope.EngineIDs = append(scope.EngineIDs, replacement)
		tb.SigningScopes[string(c.SigningKID)] = scope
		v := NewVerifier(tb).WithClock(func() time.Time { return time.Unix(1500, 0) })
		if _, err := v.VerifyAndOpen(context.Background(), blob); !errors.Is(err, ErrAEAD) {
			t.Fatalf("field %q: got %v, want ErrAEAD", field, err)
		}
	}
}

func TestNT07_BoundedParsingAndNonCanonical(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	v := verifierFor(t, pub, ek, c)

	cases := map[string]func() error{
		"truncated": func() error {
			_, err := v.VerifyAndOpen(context.Background(), blob[:1])
			return err
		},
		"trailing": func() error {
			_, err := v.VerifyAndOpen(context.Background(), append(append([]byte(nil), blob...), 0))
			return err
		},
		"oversized": func() error {
			b := append([]byte(nil), blob...)
			binary.BigEndian.PutUint32(b[8:12], MaxBodyLen+1)
			_, err := v.VerifyAndOpen(context.Background(), b)
			return err
		},
		"bad magic": func() error {
			b := append([]byte(nil), blob...)
			b[0] ^= 0x01
			_, err := v.VerifyAndOpen(context.Background(), b)
			return err
		},
		"bad version": func() error {
			b := append([]byte(nil), blob...)
			binary.BigEndian.PutUint32(b[4:8], 1)
			_, err := v.VerifyAndOpen(context.Background(), b)
			return err
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			if err := fn(); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}

// ---- thread-safe fakes for the concurrency test ----

type syncResolver struct {
	mu    sync.Mutex
	keys  map[string][]byte
	state map[string]KeyState
	calls int
}

func (r *syncResolver) State(ctx context.Context, keyKID []byte, epoch uint64) (KeyState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	s, ok := r.state[string(keyKID)]
	if !ok {
		return KeyRevoked, ErrRevoked
	}
	return s, nil
}

func (r *syncResolver) Resolve(ctx context.Context, keyKID []byte, epoch uint64) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	k, ok := r.keys[string(keyKID)]
	if !ok {
		return nil, ErrKeyResolve
	}
	return append([]byte(nil), k...), nil
}

type syncReplay struct {
	mu        sync.Mutex
	nonceSeen map[string]bool
	maxSeq    map[string]uint64
	calls     int
}

func newSyncReplay() *syncReplay {
	return &syncReplay{nonceSeen: map[string]bool{}, maxSeq: map[string]uint64{}}
}

func (m *syncReplay) Reserve(ctx context.Context, id ReplayIdentity, nonce []byte, seq uint64) (ReplayReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	ik := string(id.KeyKID) + ":" + fmt.Sprintf("%d", id.KeyEpoch) + ":" + id.SessionID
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

func (m *syncReplay) Commit(ctx context.Context, r ReplayReservation) error {
	// In-memory test seam: Reserve already made the reservation permanent, so
	// a successful open is committed the moment it reserves.
	return nil
}

func (m *syncReplay) Rollback(ctx context.Context, r ReplayReservation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ik := string(r.identity.KeyKID) + ":" + fmt.Sprintf("%d", r.identity.KeyEpoch) + ":" + r.identity.SessionID
	delete(m.nonceSeen, ik+":"+string(r.nonce))
	if r.hadPrev {
		m.maxSeq[ik] = r.prevSeq
	} else {
		delete(m.maxSeq, ik)
	}
	return nil
}

func TestNT08_ConcurrentSameEnvelopeAtMostOnce(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)

	res := &syncResolver{
		keys:  map[string][]byte{string(c.KeyKID): ek[:]},
		state: map[string]KeyState{string(c.KeyKID): KeyActive},
	}
	rep := newSyncReplay()
	v := NewVerifier(trustBundleForTest(c, pub, res, rep)).
		WithClock(func() time.Time { return time.Unix(1500, 0) })

	const workers = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	failures := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := v.VerifyAndOpen(context.Background(), blob)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else {
				failures++
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("concurrent opens succeeded %d times, want exactly 1", successes)
	}
	if failures != workers-1 {
		t.Fatalf("concurrent opens failed %d times, want %d", failures, workers-1)
	}
}

// TestReplayReservationRollbackSeam is a unit test of the in-memory
// ReplayStore seam used by the other AC/NT tests.  It is deliberately NOT the
// NT-09 acceptance test: the durable crash/restart behaviour that NT-09
// requires lives in nt09_replay_crash_restart_test.go (external test package,
// to avoid an import cycle with pkg/replay).
func TestReplayReservationRollbackSeam(t *testing.T) {
	rep := newMemReplay()
	ctx := context.Background()
	id := ReplayIdentity{KeyKID: []byte("key"), KeyEpoch: 1, SessionID: "session"}
	nonce := []byte("nonce")

	r1, err := rep.Reserve(ctx, id, nonce, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rep.Reserve(ctx, id, nonce, 1); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate before rollback: got %v, want ErrReplay", err)
	}
	if err := rep.Rollback(ctx, r1); err != nil {
		t.Fatal(err)
	}
	if _, err := rep.Reserve(ctx, id, nonce, 1); err != nil {
		t.Fatalf("reserve after rollback: %v", err)
	}
}

func TestNT10_RejectedEnvelopeHasNoExecutionSideEffects(t *testing.T) {
	blob, _, pub, ek, c, _, _ := sealOne(t)
	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	rep := newMemReplay()
	v := NewVerifier(trustBundleForTest(c, pub, res, rep)).WithClock(func() time.Time { return time.Unix(1500, 0) })

	b := append([]byte(nil), blob...)
	b[framingPrefixLen] ^= 0x01
	if _, err := v.VerifyAndOpen(context.Background(), b); err == nil {
		t.Fatal("tampered envelope accepted")
	}
	if len(res.calls) != 0 || rep.calls != 0 {
		t.Fatalf("rejected envelope had side effects: resolver=%v replay=%d", res.calls, rep.calls)
	}
}

// ---- decision-table oracle wiring ----

// ntSealEnvelope seals a fresh valid envelope without a *testing.T so the
// decision-table closures can report failures through the oracle as errors.
func ntSealEnvelope() ([]byte, ed25519.PublicKey, [KeyLen]byte, Context, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, [KeyLen]byte{}, Context{}, err
	}
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	s, err := NewSealer(priv, ek[:])
	if err != nil {
		return nil, nil, [KeyLen]byte{}, Context{}, err
	}
	s = s.WithNonceStore(newMemNonceStore())
	c := testContext()
	blob, err := s.Seal(context.Background(), []byte("oracle"), c)
	if err != nil {
		return nil, nil, [KeyLen]byte{}, Context{}, err
	}
	return blob, pub, ek, c, nil
}

func ntVerifier(pub ed25519.PublicKey, ek [KeyLen]byte, c Context) *Verifier {
	res := &memResolver{
		keys:  map[string][]byte{string(c.KeyKID): ek[:]},
		state: map[string]KeyState{string(c.KeyKID): KeyActive},
	}
	return NewVerifier(trustBundleForTest(c, pub, res, newMemReplay())).
		WithClock(func() time.Time { return time.Unix(1500, 0) })
}

// ntFreshOpen is a fresh valid open that never shares replay state with the
// negative case, so the positive control cannot fail for an unrelated reason.
func ntFreshOpen() error {
	blob, pub, ek, c, err := ntSealEnvelope()
	if err != nil {
		return err
	}
	_, err = ntVerifier(pub, ek, c).VerifyAndOpen(context.Background(), blob)
	return err
}

// TestNT_DecisionTableOracle drives the key negative tests through the shared
// decision-table runner so each negative case has a live positive control and
// a panic/side-effect check.  NT-09 lives in the external test package
// (nt09_replay_crash_restart_test.go) because it needs pkg/replay, which
// imports this package.
func TestNT_DecisionTableOracle(t *testing.T) {
	probe := envelopev2test.NewProbe()
	envelopev2test.RunDecisionTable(t, probe, []envelopev2test.DecisionCase{
		{
			ID: "NT-01/field-tamper", AC: "AC-01/02",
			Positive: ntFreshOpen,
			Negative: func() error {
				blob, pub, ek, c, err := ntSealEnvelope()
				if err != nil {
					return err
				}
				b := append([]byte(nil), blob...)
				b[framingPrefixLen] ^= 0x01
				_, err = ntVerifier(pub, ek, c).VerifyAndOpen(context.Background(), b)
				return err
			},
		},
		{
			ID: "NT-02/replay", AC: "AC-05",
			Positive: ntFreshOpen,
			Negative: func() error {
				blob, pub, ek, c, err := ntSealEnvelope()
				if err != nil {
					return err
				}
				v := ntVerifier(pub, ek, c)
				if _, err := v.VerifyAndOpen(context.Background(), blob); err != nil {
					return err
				}
				_, err = v.VerifyAndOpen(context.Background(), blob)
				return err
			},
		},
		{
			ID: "NT-03/legacy-magic", AC: "AC-08",
			Positive: ntFreshOpen,
			Negative: func() error {
				_, pub, ek, c, err := ntSealEnvelope()
				if err != nil {
					return err
				}
				legacy := make([]byte, framingPrefixLen+SigLen)
				copy(legacy[:4], "NJS2")
				_, err = ntVerifier(pub, ek, c).VerifyAndOpen(context.Background(), legacy)
				return err
			},
		},
		{
			ID: "NT-03/revoked", AC: "AC-03",
			Positive: ntFreshOpen,
			Negative: func() error {
				blob, pub, ek, c, err := ntSealEnvelope()
				if err != nil {
					return err
				}
				res := &memResolver{
					keys:  map[string][]byte{string(c.KeyKID): ek[:]},
					state: map[string]KeyState{string(c.KeyKID): KeyRevoked},
				}
				v := NewVerifier(trustBundleForTest(c, pub, res, newMemReplay())).
					WithClock(func() time.Time { return time.Unix(1500, 0) })
				_, err = v.VerifyAndOpen(context.Background(), blob)
				return err
			},
		},
		{
			ID: "NT-07/truncated", AC: "AC-07",
			Positive: ntFreshOpen,
			Negative: func() error {
				blob, pub, ek, c, err := ntSealEnvelope()
				if err != nil {
					return err
				}
				_, err = ntVerifier(pub, ek, c).VerifyAndOpen(context.Background(), blob[:1])
				return err
			},
		},
	})
}
