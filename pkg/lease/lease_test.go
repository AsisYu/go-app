package lease

import (
	"bytes"
	"crypto/ed25519"
	"errors"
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

func testGrant() Grant {
	return Grant{
		ProtocolVersion: 1,
		BuildID:         "build-x",
		ClientVersion:   "1.0.0",
		Subject:         SubjectHash("card-123"),
		DeviceID:        "dev-1",
		ServerID:        "srv-a",
		Session:         "sess-1",
		KeyVersion:      1,
		EphemeralPub:    bytes.Repeat([]byte{0x0a}, EphemeralPubLen),
		Salt:            bytes.Repeat([]byte{0x0b}, SaltLen),
		Capabilities:    []string{"general", "chat"},
	}
}

func testExpect() Expect {
	return Expect{
		BuildID:      "build-x",
		ServerID:     "srv-a",
		DeviceID:     "dev-1",
		Session:      "sess-1",
		KeyVersion:   1,
		EphemeralPub: bytes.Repeat([]byte{0x0a}, EphemeralPubLen),
	}
}

func TestIssueVerifyRoundTrip(t *testing.T) {
	s := newSigner(t)
	v, err := NewVerifier(s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)

	signed, err := s.Issue(testGrant(), now)
	if err != nil {
		t.Fatal(err)
	}

	got, err := v.Verify(signed, testExpect(), now)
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

// 签名字节可复现：同一租约签发两次，载荷必须逐字节一致。
func TestIssueDeterministic(t *testing.T) {
	s := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	a, err := s.Issue(testGrant(), now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Issue(testGrant(), now)
	if err != nil {
		t.Fatal(err)
	}
	if a.Payload != b.Payload || a.Signature != b.Signature {
		t.Fatal("canonical encoding must be deterministic")
	}
}

// 锁定 canonical TLV 的字段顺序与整数宽度。用与 encodeGrant 相同的
// TLV 原语手工拼出期望字节，任何字段重排或宽度错误都会被捕获。
func TestCanonicalEncodingFieldOrder(t *testing.T) {
	g := testGrant()
	g.IssuedAt = 1_800_000_000
	g.NotAfter = 1_800_000_900

	got := encodeGrant(g)

	var want []byte
	want = putTLV(want, []byte(Magic))
	want = putU32(want, FormatVersion)
	want = putU32(want, uint32(g.ProtocolVersion))
	want = putTLV(want, []byte(g.BuildID))
	want = putTLV(want, []byte(g.ClientVersion))
	want = putTLV(want, []byte(g.Subject))
	want = putTLV(want, []byte(g.DeviceID))
	want = putTLV(want, []byte(g.ServerID))
	want = putTLV(want, []byte(g.Session))
	want = putU64(want, uint64(g.IssuedAt))
	want = putU64(want, uint64(g.NotAfter))
	want = putU32(want, uint32(g.KeyVersion))
	want = putTLV(want, g.EphemeralPub)
	want = putTLV(want, g.Salt)
	want = putU32(want, uint32(len(g.Capabilities)))
	for _, c := range g.Capabilities {
		want = putTLV(want, []byte(c))
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("canonical encoding drifted:\n got %x\nwant %x", got, want)
	}
}

func TestDecodeRejectsTrailingAndTruncation(t *testing.T) {
	g := testGrant()
	g.IssuedAt = 1_800_000_000
	g.NotAfter = 1_800_000_900
	body := encodeGrant(g)

	if _, err := decodeGrant(append(append([]byte(nil), body...), 0)); err != ErrCanonical {
		t.Fatalf("trailing byte: got %v", err)
	}
	for i := 1; i < len(body); i++ {
		if _, err := decodeGrant(body[:i]); err == nil {
			t.Fatalf("truncated at %d accepted", i)
		}
	}
}

func TestDecodeRejectsBadMagicVersion(t *testing.T) {
	g := testGrant()
	g.IssuedAt = 1_800_000_000
	g.NotAfter = 1_800_000_900
	body := encodeGrant(g)

	// magic 是第一个字段：4 字节长度前缀后紧跟 4 字节 "LSE1\x00"。
	b := append([]byte(nil), body...)
	b[4] ^= 0x01
	if _, err := decodeGrant(b); err != ErrCanonical {
		t.Fatalf("bad magic: got %v", err)
	}

	// format_version 是第二个字段：magic TLV(8 字节) + 4 字节长度前缀 + 4 字节值。
	b2 := append([]byte(nil), body...)
	b2[8+4+3] ^= 0x01 // 把版本值 1 改成 0
	if _, err := decodeGrant(b2); !errors.Is(err, ErrCanonical) {
		t.Fatalf("bad format version: got %v", err)
	}
}

func TestEmptyExpectRejected(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)
	signed, err := s.Issue(testGrant(), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(signed, Expect{}, now); err == nil {
		t.Fatal("empty Expect must not skip binding checks")
	}
}

func TestExpectMissingFieldRejected(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)
	signed, err := s.Issue(testGrant(), now)
	if err != nil {
		t.Fatal(err)
	}
	base := testExpect()
	mutations := []Expect{
		func() Expect { e := base; e.BuildID = ""; return e }(),
		func() Expect { e := base; e.ServerID = ""; return e }(),
		func() Expect { e := base; e.DeviceID = ""; return e }(),
		func() Expect { e := base; e.Session = ""; return e }(),
		func() Expect { e := base; e.KeyVersion = 0; return e }(),
		func() Expect { e := base; e.EphemeralPub = nil; return e }(),
	}
	for i, exp := range mutations {
		if _, err := v.Verify(signed, exp, now); err == nil {
			t.Fatalf("expect mutation %d must be rejected", i)
		}
	}
}

func TestIssueRejectsMissingGrantField(t *testing.T) {
	s := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	mutations := []func(*Grant){
		func(g *Grant) { g.BuildID = "" },
		func(g *Grant) { g.ServerID = "" },
		func(g *Grant) { g.DeviceID = "" },
		func(g *Grant) { g.Session = "" },
		func(g *Grant) { g.Subject = "" },
		func(g *Grant) { g.KeyVersion = 0 },
		func(g *Grant) { g.EphemeralPub = nil },
		func(g *Grant) { g.EphemeralPub = make([]byte, 16) },
		func(g *Grant) { g.Salt = nil },
		func(g *Grant) { g.Salt = make([]byte, 0) },
	}
	for i, mut := range mutations {
		g := testGrant()
		mut(&g)
		if _, err := s.Issue(g, now); err == nil {
			t.Fatalf("grant mutation %d must be rejected", i)
		}
	}
}

func TestVerifyRejectsMissingGrantField(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)
	base := testGrant()
	base.IssuedAt = now.Unix()
	base.NotAfter = now.Add(900 * time.Second).Unix()

	mutations := []func(*Grant){
		func(g *Grant) { g.BuildID = "" },
		func(g *Grant) { g.ServerID = "" },
		func(g *Grant) { g.DeviceID = "" },
		func(g *Grant) { g.Session = "" },
		func(g *Grant) { g.Subject = "" },
		func(g *Grant) { g.KeyVersion = 0 },
		func(g *Grant) { g.EphemeralPub = nil },
		func(g *Grant) { g.Salt = nil },
	}
	for i, mut := range mutations {
		g := base
		mut(&g)
		body := encodeGrant(g)
		signed := Signed{Payload: b64u(body), Signature: b64u(s.SignRaw(body))}
		if _, err := v.Verify(signed, testExpect(), now); err == nil {
			t.Fatalf("verify mutation %d must be rejected", i)
		}
	}
}

func TestPlaintextCardNeverLeaks(t *testing.T) {
	s := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	const card = "netcraft_secret_card_key"
	signed, err := s.Issue(Grant{
		BuildID: "b", ServerID: "s", DeviceID: "d", Session: "sid",
		Subject: SubjectHash(card), KeyVersion: 1,
		EphemeralPub: bytes.Repeat([]byte{0x01}, EphemeralPubLen),
		Salt:         bytes.Repeat([]byte{0x02}, SaltLen),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := b64uDecode(signed.Payload)
	if containsSub(payload, []byte(card)) {
		t.Fatal("plaintext credential leaked into lease payload")
	}
}

func TestSignatureFirst(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)

	signed, _ := s.Issue(testGrant(), now)
	bad := signed
	bad.Signature = "AAAA"
	if _, err := v.Verify(bad, testExpect(), now); err != ErrSignatureInvalid {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}

	bad2 := signed
	raw, _ := b64uDecode(signed.Payload)
	raw[0] ^= 0xFF
	bad2.Payload = b64u(raw)
	if _, err := v.Verify(bad2, testExpect(), now); err != ErrSignatureInvalid {
		t.Fatalf("expected ErrSignatureInvalid on tampered payload, got %v", err)
	}
}

func TestExpiry(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	issued := time.Unix(1_800_000_000, 0)
	g := testGrant()
	g.NotAfter = issued.Unix() + 900
	signed, _ := s.Issue(g, issued)

	if _, err := v.Verify(signed, testExpect(), issued.Add(931*time.Second)); err != ErrExpired {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	if _, err := v.Verify(signed, testExpect(), issued.Add(890*time.Second)); err != nil {
		t.Fatalf("should still be valid: %v", err)
	}
	if _, err := v.Verify(signed, testExpect(), issued.Add(920*time.Second)); err != nil {
		t.Fatalf("within skew window should pass: %v", err)
	}
	// 零容差下立即过期
	if _, err := v.Verify(signed, func() Expect { e := testExpect(); e.Skew = 1; return e }(), issued.Add(902*time.Second)); err != ErrExpired {
		t.Fatalf("zero-skew should expire, got %v", err)
	}
}

func TestNotYetValid(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	issued := time.Unix(1_800_000_000, 0)
	g := testGrant()
	signed, _ := s.Issue(g, issued)
	if _, err := v.Verify(signed, testExpect(), issued.Add(-100*time.Second)); err != ErrNotYetValid {
		t.Fatalf("expected ErrNotYetValid, got %v", err)
	}
}

func TestBindingMismatch(t *testing.T) {
	s := newSigner(t)
	v, _ := NewVerifier(s.PublicKey())
	now := time.Unix(1_800_000_000, 0)
	signed, _ := s.Issue(testGrant(), now)

	base := testExpect()
	cases := []Expect{
		func() Expect { e := base; e.BuildID = "other"; return e }(),
		func() Expect { e := base; e.ServerID = "other"; return e }(),
		func() Expect { e := base; e.DeviceID = "other"; return e }(),
		func() Expect { e := base; e.Session = "other"; return e }(),
		func() Expect { e := base; e.EphemeralPub = bytes.Repeat([]byte{0xff}, EphemeralPubLen); return e }(),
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
	signed, _ := s.Issue(testGrant(), now)
	exp := testExpect()
	exp.KeyVersion = 3
	if _, err := v.Verify(signed, exp, now); err != ErrKeyVersion {
		t.Fatalf("expected ErrKeyVersion, got %v", err)
	}
}

func TestWrongPublicKey(t *testing.T) {
	a := newSigner(t)
	b := newSigner(t)
	now := time.Unix(1_800_000_000, 0)
	signed, _ := a.Issue(testGrant(), now)

	v, _ := NewVerifier(b.PublicKey())
	if _, err := v.Verify(signed, testExpect(), now); err != ErrSignatureInvalid {
		t.Fatalf("cross-key must fail, got %v", err)
	}
}

func TestPublicKeySizeGuard(t *testing.T) {
	if _, err := NewVerifier(ed25519.PublicKey(make([]byte, 16))); err == nil {
		t.Fatal("short public key must be rejected")
	}
}

// NewEphemeralPair 必须生成真实 X25519 对，不再是占位。
func TestNewEphemeralPairReal(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		pub, priv, err := NewEphemeralPair()
		if err != nil {
			t.Fatal(err)
		}
		if len(pub) != EphemeralPubLen || len(priv) != EphemeralPrivLen {
			t.Fatalf("bad lengths pub=%d priv=%d", len(pub), len(priv))
		}
		k := string(pub)
		if seen[k] {
			t.Fatal("duplicate ephemeral public key")
		}
		seen[k] = true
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
