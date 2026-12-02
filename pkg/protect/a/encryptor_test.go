package a

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/AsisYu/go-app/pkg/protect"
)

func master(t *testing.T) []byte {
	t.Helper()
	m := make([]byte, 32)
	if _, err := rand.Read(m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPackDecryptRoundTrip(t *testing.T) {
	m := master(t)
	enc := New()
	plain := []byte("protected payload content")

	p, err := enc.PackWith(m, plain, "ref-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := enc.Decrypt(m, p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("mismatch: %q", got)
	}
}

func TestWrongMasterRejected(t *testing.T) {
	enc := New()
	p, err := enc.PackWith(master(t), []byte("x"), "r", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Decrypt(master(t), p); err != protect.ErrDecrypt {
		t.Fatalf("expected ErrDecrypt, got %v", err)
	}
}

func TestKeyRefMismatchRejected(t *testing.T) {
	m := master(t)
	enc := New()
	p, err := enc.PackWith(m, []byte("x"), "ref-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	// 攻击者把外部 KeyRef 改成别的值，诱导用错密钥
	p.KeyRef = "ref-b"
	if _, err := enc.Decrypt(m, p); err == nil {
		t.Fatal("keyRef mismatch must be rejected")
	}
}

func TestDigestTamperRejected(t *testing.T) {
	m := master(t)
	enc := New()
	p, err := enc.PackWith(m, []byte("x"), "r", nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Digest[0] ^= 0xFF
	if _, err := enc.Decrypt(m, p); err != protect.ErrIntegrity {
		t.Fatalf("expected ErrIntegrity, got %v", err)
	}
}

func TestCipherTamperRejected(t *testing.T) {
	m := master(t)
	enc := New()
	p, err := enc.PackWith(m, []byte("payload"), "r", nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Cipher[len(p.Cipher)-1] ^= 0xFF
	if _, err := enc.Decrypt(m, p); err != protect.ErrDecrypt {
		t.Fatalf("expected ErrDecrypt, got %v", err)
	}
}

func TestTruncatedCipherRejected(t *testing.T) {
	m := master(t)
	enc := New()
	p, _ := enc.PackWith(m, []byte("payload"), "r", nil)
	p.Cipher = p.Cipher[:10]
	if _, err := enc.Decrypt(m, p); err == nil {
		t.Fatal("truncated cipher must be rejected")
	}
}

func TestPaddingHidesLength(t *testing.T) {
	m := master(t)
	enc := New(WithPadding(128))
	p1, _ := enc.PackWith(m, bytes.Repeat([]byte("a"), 1), "r", nil)
	p2, _ := enc.PackWith(m, bytes.Repeat([]byte("a"), 100), "r", nil)
	if len(p1.Cipher) != len(p2.Cipher) {
		t.Fatalf("padding failed: %d vs %d", len(p1.Cipher), len(p2.Cipher))
	}
}

func TestRandomSaltPerPack(t *testing.T) {
	m := master(t)
	enc := New()
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p, err := enc.PackWith(m, []byte("same"), "r", nil)
		if err != nil {
			t.Fatal(err)
		}
		// salt 在 headerLen+keyRefLen 之后
		off := headerLen + len("r")
		salt := string(p.Cipher[off : off+saltLen])
		if seen[salt] {
			t.Fatal("salt reused")
		}
		seen[salt] = true
	}
}

func TestNameStable(t *testing.T) {
	if New().Name() != "aes256-gcm+hkdf/v1" {
		t.Fatalf("name changed: %s", New().Name())
	}
}

func TestMasterLengthGuard(t *testing.T) {
	if _, err := New().PackWith(make([]byte, 16), []byte("x"), "r", nil); err == nil {
		t.Fatal("short master must be rejected")
	}
	if _, err := New().Decrypt(make([]byte, 16), protect.Payload{}); err == nil {
		t.Fatal("short master must be rejected on decrypt")
	}
}

func TestPackRequiresMasterInjection(t *testing.T) {
	if _, err := New().Pack([]byte("x"), "r", nil); err == nil {
		t.Fatal("Pack without an injected master must fail closed")
	}
}

func TestUnpadRejectsMalformedPadding(t *testing.T) {
	for _, input := range [][]byte{
		nil,
		{0},
		{3, 3, 2},
		{3, 3},
	} {
		if _, err := unpad(input); err != protect.ErrDecrypt {
			t.Fatalf("unpad(%v): got %v, want ErrDecrypt", input, err)
		}
	}
}

func TestHeaderLayoutConstants(t *testing.T) {
	version, refLenLen, salt, nonce, tag := headerLayout()
	if version != 1 || refLenLen != 1 || salt != saltLen || nonce != nonceLen || tag != tagLen {
		t.Fatalf("unexpected header layout: %d %d %d %d %d", version, refLenLen, salt, nonce, tag)
	}
}
