package lease

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func newSigner(t *testing.T) *Signer {
	t.Helper()
	seed, err := RandomSeed()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIssueVerify(t *testing.T) {
	s := newSigner(t)
	v, err := NewVerifier(s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)

	g := Grant{
		BuildID: "build-x", ClientVersion: "1.0.0",
		Subject: SubjectHash("card-123"), DeviceID: "dev-1",
		BindServer: "srv-a", KeyVersion: 1,
	}
	signed, err := s.Issue(g, now)
	if err != nil {
		t.Fatal(err)
	}

	got, err := v.Verify(signed, Expect{
		DeviceID: "dev-1", BindServer: "srv-a",
		BuildID: "build-x", ClientVersion: "1.0.0", KeyVersion: 1,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != SubjectHash("card-123") {
		t.Fatalf("subject mismatch")
	}
	if got.NotAfter-got.IssuedAt != 900 {
		t.Fatalf("default ttl should be 900s, got %d", got.NotAfter-got.IssuedAt)
	}
}

func TestPlaintextCardNeverLeaks(t *testing.T) {
	s := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	const card = "netcraft_secret_card_key"
	signed, _ := s.Issue(Grant{Subject: SubjectHash(card)}, now)

	// 载荷中不应出现明文凭据
	payload, _ := b64uDecode(signed.Payload)
	if containsSub(payload, []byte(card)) {
		t.Fatal("plaintext credential leaked into lease payload")
	}
}

func TestSignatureFirst(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)

	signed, _ := s.Issue(Grant{DeviceID: "d"}, now)
	// 篡改签名
	bad := signed
	bad.Signature = "AAAA"
	if _, err := v.Verify(bad, Expect{}, now); err != ErrSignatureInvalid {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}

	// 篡改载荷
	bad2 := signed
	raw, _ := b64uDecode(signed.Payload)
	raw[0] ^= 0xFF
	bad2.Payload = b64u(raw)
	if _, err := v.Verify(bad2, Expect{}, now); err != ErrSignatureInvalid {
		t.Fatalf("expected ErrSignatureInvalid on tampered payload, got %v", err)
	}
}

func TestExpiry(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	issued := time.Unix(1_800_000_000, 0)

	signed, _ := s.Issue(Grant{NotAfter: issued.Unix() + 900}, issued)

	// 默认 Skew=30s，超出 NotAfter+30s 才算过期
	if _, err := v.Verify(signed, Expect{}, issued.Add(931*time.Second)); err != ErrExpired {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if _, err := v.Verify(signed, Expect{}, issued.Add(890*time.Second)); err != nil {
		t.Fatalf("should still be valid: %v", err)
	}
	// 容差窗口内仍接受
	if _, err := v.Verify(signed, Expect{}, issued.Add(920*time.Second)); err != nil {
		t.Fatalf("within skew window should pass: %v", err)
	}
	// 零容差下立即过期
	if _, err := v.Verify(signed, Expect{Skew: 1}, issued.Add(902*time.Second)); err != ErrExpired {
		t.Fatalf("zero-skew should expire, got %v", err)
	}
}

func TestBindingMismatch(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)

	signed, _ := s.Issue(Grant{
		DeviceID: "dev-A", BindServer: "srv-A", BuildID: "b", ClientVersion: "1",
	}, now)

	cases := []Expect{
		{DeviceID: "dev-B"},
		{BindServer: "srv-B"},
		{BuildID: "x"},
		{ClientVersion: "2"},
	}
	for i, exp := range cases {
		if _, err := v.Verify(signed, exp, now); err == nil {
			t.Fatalf("case %d should fail binding", i)
		}
	}
}

func TestKeyVersionMismatch(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)
	signed, _ := s.Issue(Grant{KeyVersion: 2}, now)
	if _, err := v.Verify(signed, Expect{KeyVersion: 3}, now); err != ErrKeyVersion {
		t.Fatalf("expected ErrKeyVersion, got %v", err)
	}
}

func TestWrongPublicKey(t *testing.T) {
	a := newSigner(t)
	b := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	signed, _ := a.Issue(Grant{}, now)

	v, _ := NewVerifier(b.PublicKey())
	if _, err := v.Verify(signed, Expect{}, now); err != ErrSignatureInvalid {
		t.Fatalf("cross-key must fail, got %v", err)
	}
}

func TestPublicKeySizeGuard(t *testing.T) {
	if _, err := NewVerifier(ed25519.PublicKey(make([]byte, 16))); err == nil {
		t.Fatal("short public key must be rejected")
	}
}

func containsSub(hay, needle []byte) bool {
	if len(needle) == 0 || len(needle) > len(hay) {
		return false
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		if string(hay[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}