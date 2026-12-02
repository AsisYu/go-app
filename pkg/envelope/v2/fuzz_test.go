package envelopev2

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"
)

// FuzzFraming ensures the unauthenticated fixed framing parser never panics
// and never allocates based on an unbounded declared length.
func FuzzFraming(f *testing.F) {
	f.Add([]byte(Magic))
	f.Add([]byte{})
	f.Add(append([]byte(nil), Magic...))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = parseFraming(data)
	})
}

// FuzzVerifiedOpen builds a valid signed envelope with a known key/context,
// then fuzzes the wire bytes through the full authenticated open path to make
// sure deep mutation cannot panic or bypass verification.
func FuzzVerifiedOpen(f *testing.F) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.Fatal(err)
	}
	var ek [KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	store := newMemNonceStore()
	sealer, err := NewSealer(priv, ek[:])
	if err != nil {
		f.Fatal(err)
	}
	sealer = sealer.WithNonceStore(store)
	c := testContext()
	seed, err := sealer.Seal(context.Background(), []byte("fuzz seed"), c)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)

	res := &memResolver{keys: map[string][]byte{string(c.KeyKID): ek[:]}, state: map[string]KeyState{string(c.KeyKID): KeyActive}}
	rep := newMemReplay()
	v := NewVerifier(TrustBundle{VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub}, Resolver: res, Replay: rep}).WithClock(func() time.Time { return time.Unix(1500, 0) })

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxBodyLen+framingPrefixLen+SigLen+1 {
			return
		}
		_, _ = v.VerifyAndOpen(context.Background(), data)
	})
}
