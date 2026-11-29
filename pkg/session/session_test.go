package session

import (
	"bytes"
	"testing"
)

func TestSharedSecretMatches(t *testing.T) {
	a, err := NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}

	salt := []byte("shared-handshake-salt")
	ka, err := a.DeriveSession(b.Public[:], salt, "ctx-1")
	if err != nil {
		t.Fatal(err)
	}
	kb, err := b.DeriveSession(a.Public[:], salt, "ctx-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ka, kb) {
		t.Fatal("both sides must derive the same session key")
	}
	if len(ka) != SessionKey {
		t.Fatalf("key length %d", len(ka))
	}
}

func TestContextSeparation(t *testing.T) {
	a, _ := NewEphemeralPair()
	b, _ := NewEphemeralPair()

	salt := []byte("s")
	k1, _ := a.DeriveSession(b.Public[:], salt, "request")
	k2, _ := a.DeriveSession(b.Public[:], salt, "response")
	if bytes.Equal(k1, k2) {
		t.Fatal("different contexts must yield different keys")
	}
}

func TestEphemeralUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		p, err := NewEphemeralPair()
		if err != nil {
			t.Fatal(err)
		}
		k := string(p.Public[:])
		if seen[k] {
			t.Fatal("duplicate ephemeral key")
		}
		seen[k] = true
	}
}

func TestBadPeerKeyRejected(t *testing.T) {
	a, _ := NewEphemeralPair()
	if _, err := a.DeriveSession(make([]byte, 16), nil, "x"); err != ErrBadKey {
		t.Fatalf("short peer key must be rejected, got %v", err)
	}
}

func TestLowOrderPointRejected(t *testing.T) {
	a, _ := NewEphemeralPair()
	// 全零公钥是低阶点，X25519 结果为零，必须拒绝
	if _, err := a.DeriveSession(make([]byte, 32), nil, "x"); err == nil {
		t.Fatal("low-order point must be rejected")
	}
}

func TestHKDFSubKeys(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	salt := bytes.Repeat([]byte{0x01}, 32)

	enc, err := HKDF(secret, salt, "enc", 32)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := HKDF(secret, salt, "mac", 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(enc, mac) {
		t.Fatal("encryption and MAC keys must differ")
	}
}

func TestDeriveDeterministicReproducible(t *testing.T) {
	a, _ := NewEphemeralPair()
	b, _ := NewEphemeralPair()
	salt := []byte("fixed-salt")

	k1, err := DeriveSessionDeterministic(a.Private(), b.Public[:], salt, "ctx")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DeriveSessionDeterministic(a.Private(), b.Public[:], salt, "ctx")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("deterministic derivation must be reproducible")
	}
}