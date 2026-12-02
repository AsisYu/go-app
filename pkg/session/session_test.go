package session

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/crypto/curve25519"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pairFromPrivate 用给定私钥构造 Pair，供标准向量测试直接使用。
func pairFromPrivate(t *testing.T, priv []byte) *Pair {
	t.Helper()
	if len(priv) != PrivKeyLen {
		t.Fatalf("private key length %d", len(priv))
	}
	var p Pair
	copy(p.private[:], priv)
	pub, err := curve25519.X25519(p.private[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(p.Public[:], pub)
	return &p
}

// RFC 7748 Section 5.2 测试向量：锁定 X25519 公钥派生与共享秘密。
func TestRFC7748X25519Vector(t *testing.T) {
	alicePriv := mustHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	alicePubWant := mustHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	bobPubWant := mustHex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	sharedWant := mustHex(t, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

	alice := pairFromPrivate(t, alicePriv)
	if !bytes.Equal(alice.Public[:], alicePubWant) {
		t.Fatalf("alice public key mismatch:\n got %x\nwant %x", alice.Public[:], alicePubWant)
	}

	shared, err := alice.DeriveShared(bobPubWant)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared, sharedWant) {
		t.Fatalf("shared secret mismatch:\n got %x\nwant %x", shared, sharedWant)
	}
}

// RFC 5869 Test Case 1（SHA-256）：锁定 HKDF 输出。
func TestRFC5869HKDFVector(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	wantOKM := mustHex(t,
		"3cb25f25faacd57a90434f64d0362f2a"+
			"2d2d0a90cf1a5a4c5db02d56ecc4c5bf"+
			"34007208d5b887185865")

	okm, err := HKDF(ikm, salt, info, 42)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(okm, wantOKM) {
		t.Fatalf("RFC5869 vector mismatch:\n got %x\nwant %x", okm, wantOKM)
	}
}

func TestSharedSecretMatches(t *testing.T) {
	a, err := NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}

	ka, err := a.DeriveShared(b.Public[:])
	if err != nil {
		t.Fatal(err)
	}
	kb, err := b.DeriveShared(a.Public[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ka, kb) {
		t.Fatal("both sides must derive the same shared secret")
	}
	if len(ka) != PubKeyLen {
		t.Fatalf("shared secret length %d", len(ka))
	}
}

func TestTranscriptKeysAgree(t *testing.T) {
	a, _ := NewEphemeralPair()
	b, _ := NewEphemeralPair()
	info := Info{BuildID: "build-1", ServerID: "server-1", ComponentID: "component-1", SessionID: "session-1"}
	salt := bytes.Repeat([]byte{0x42}, 16)

	sa, err := a.DeriveShared(b.Public[:])
	if err != nil {
		t.Fatal(err)
	}
	sb, err := b.DeriveShared(a.Public[:])
	if err != nil {
		t.Fatal(err)
	}
	ka, err := DeriveTranscriptKeys(sa, salt, info)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := DeriveTranscriptKeys(sb, salt, info)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ka.Enc, kb.Enc) || !bytes.Equal(ka.Nonce, kb.Nonce) || !bytes.Equal(ka.Mac, kb.Mac) {
		t.Fatal("both sides must derive identical transcript keys")
	}
	if len(ka.Enc) != KeyLen || len(ka.Nonce) != NonceLen || len(ka.Mac) != MacLen {
		t.Fatalf("key lengths enc=%d nonce=%d mac=%d", len(ka.Enc), len(ka.Nonce), len(ka.Mac))
	}
}

func TestTranscriptKeyDomainSeparation(t *testing.T) {
	a, _ := NewEphemeralPair()
	b, _ := NewEphemeralPair()
	info := Info{BuildID: "b", ServerID: "s", ComponentID: "c", SessionID: "sid"}
	salt := []byte("salt-16-bytes!!!")
	shared, err := a.DeriveShared(b.Public[:])
	if err != nil {
		t.Fatal(err)
	}
	k, err := DeriveTranscriptKeys(shared, salt, info)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k.Enc, k.Nonce) || bytes.Equal(k.Enc, k.Mac) || bytes.Equal(k.Nonce, k.Mac) {
		t.Fatal("K_enc/K_nonce/K_mac must be pairwise distinct")
	}
}

// 跨 build/server/component/session 互解负向矩阵：任一身份字段不同，
// 派生出的密钥必须不同，不能跨上下文互解。
func TestTranscriptInfoBindingMatrix(t *testing.T) {
	a, _ := NewEphemeralPair()
	b, _ := NewEphemeralPair()
	shared, err := a.DeriveShared(b.Public[:])
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x07}, 16)

	base := Info{BuildID: "build-1", ServerID: "server-1", ComponentID: "component-1", SessionID: "session-1"}
	want, err := DeriveTranscriptKeys(shared, salt, base)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		info Info
	}{
		{"build", Info{BuildID: "build-2", ServerID: "server-1", ComponentID: "component-1", SessionID: "session-1"}},
		{"server", Info{BuildID: "build-1", ServerID: "server-2", ComponentID: "component-1", SessionID: "session-1"}},
		{"component", Info{BuildID: "build-1", ServerID: "server-1", ComponentID: "component-2", SessionID: "session-1"}},
		{"session", Info{BuildID: "build-1", ServerID: "server-1", ComponentID: "component-1", SessionID: "session-2"}},
	}
	for _, tc := range cases {
		got, err := DeriveTranscriptKeys(shared, salt, tc.info)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if bytes.Equal(got.Enc, want.Enc) ||
			bytes.Equal(got.Nonce, want.Nonce) ||
			bytes.Equal(got.Mac, want.Mac) {
			t.Fatalf("%s: transcript keys must differ across contexts", tc.name)
		}
	}
}

func TestTranscriptSaltValidation(t *testing.T) {
	shared := bytes.Repeat([]byte{0x11}, KeyLen)
	info := Info{BuildID: "b", ServerID: "s", ComponentID: "c", SessionID: "sid"}
	cases := []struct {
		name string
		salt []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"all zero", make([]byte, SaltLen)},
		{"too short", bytes.Repeat([]byte{0x22}, SaltLen-1)},
		{"too long", bytes.Repeat([]byte{0x22}, SaltLen+1)},
	}
	for _, tc := range cases {
		if _, err := DeriveTranscriptKeys(shared, tc.salt, info); !errors.Is(err, ErrBadSalt) {
			t.Fatalf("%s: got %v, want ErrBadSalt", tc.name, err)
		}
	}
}

func TestTranscriptInfoMissingFieldRejected(t *testing.T) {
	shared := bytes.Repeat([]byte{0x11}, KeyLen)
	salt := bytes.Repeat([]byte{0x22}, 16)
	base := Info{BuildID: "b", ServerID: "s", ComponentID: "c", SessionID: "sid"}
	fields := []Info{
		{BuildID: "", ServerID: "s", ComponentID: "c", SessionID: "sid"},
		{BuildID: "b", ServerID: "", ComponentID: "c", SessionID: "sid"},
		{BuildID: "b", ServerID: "s", ComponentID: "", SessionID: "sid"},
		{BuildID: "b", ServerID: "s", ComponentID: "c", SessionID: ""},
	}
	for i, f := range fields {
		if _, err := DeriveTranscriptKeys(shared, salt, f); err != ErrBadInfo {
			t.Fatalf("field %d: expected ErrBadInfo, got %v", i, err)
		}
	}
	_ = base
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
	if _, err := a.DeriveShared(make([]byte, 16)); err != ErrBadKey {
		t.Fatalf("short peer key must be rejected, got %v", err)
	}
}

func TestLowOrderPointRejected(t *testing.T) {
	a, _ := NewEphemeralPair()
	// 全零公钥是低阶点，X25519 结果为零，必须拒绝。
	if _, err := a.DeriveShared(make([]byte, PubKeyLen)); err != ErrAllZeroKey {
		t.Fatalf("low-order point must be rejected, got %v", err)
	}
}

func TestAllZeroSharedSecretRejected(t *testing.T) {
	shared := make([]byte, KeyLen)
	salt := bytes.Repeat([]byte{0x33}, 16)
	info := Info{BuildID: "b", ServerID: "s", ComponentID: "c", SessionID: "sid"}
	if _, err := DeriveTranscriptKeys(shared, salt, info); err != ErrAllZeroKey {
		t.Fatalf("all-zero shared secret must be rejected, got %v", err)
	}
}

func TestBadSharedSecretLengthRejected(t *testing.T) {
	salt := bytes.Repeat([]byte{0x33}, 16)
	info := Info{BuildID: "b", ServerID: "s", ComponentID: "c", SessionID: "sid"}
	if _, err := DeriveTranscriptKeys(make([]byte, 16), salt, info); err != ErrBadKey {
		t.Fatalf("short shared secret must be rejected, got %v", err)
	}
}
