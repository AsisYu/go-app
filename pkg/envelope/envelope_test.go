package envelope

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func newKEK(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeyLen)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRoundTrip(t *testing.T) {
	kek := newKEK(t)
	sealer, err := NewSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := NewOpener(kek)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"op":"ping","data":"hello"}`)
	const now = int64(1_800_000_000)

	enc, err := sealer.SealString(payload, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := opener.OpenString(enc, now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch: %q", got)
	}
}

func TestHeaderLayout(t *testing.T) {
	kek := newKEK(t)
	sealer, _ := NewSealer(kek)
	blob, err := sealer.Seal(make([]byte, 100), 1_800_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(blob) != HeaderLen+100+TagLen {
		t.Fatalf("unexpected length %d, want %d", len(blob), HeaderLen+100+TagLen)
	}
	if string(blob[:len(Magic)]) != Magic {
		t.Fatalf("bad magic %q", blob[:len(Magic)])
	}
}

func TestTamperRejected(t *testing.T) {
	kek := newKEK(t)
	sealer, _ := NewSealer(kek)
	opener, _ := NewOpener(kek)
	const now = int64(1_800_000_000)

	cases := map[string]func([]byte){
		"tag":        func(b []byte) { b[len(b)-1] ^= 0xFF },
		"ciphertext": func(b []byte) { b[HeaderLen] ^= 0xFF },
		"seq":        func(b []byte) { b[len(Magic)+3] ^= 0xFF },
		"timestamp":  func(b []byte) { b[len(Magic)+11] ^= 0x01 },
		"salt":       func(b []byte) { b[HeaderLen-SaltLen-NonceLen] ^= 0xFF },
		"nonce":      func(b []byte) { b[HeaderLen-1] ^= 0xFF },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			blob, _ := sealer.Seal([]byte("payload"), now)
			mutated := append([]byte(nil), blob...)
			mutate(mutated)
			// 序列号被改会触发重放检查或认证失败，两者都算拒绝
			if _, err := opener.Open(mutated, now); err == nil {
				t.Fatalf("tampered %s must be rejected", name)
			}
		})
	}
}

func TestReplayRejected(t *testing.T) {
	kek := newKEK(t)
	sealer, _ := NewSealer(kek)
	opener, _ := NewOpener(kek)
	const now = int64(1_800_000_000)

	blob, _ := sealer.Seal([]byte("once"), now)
	if _, err := opener.Open(blob, now); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := opener.Open(blob, now); err != ErrReplay {
		t.Fatalf("replay must be rejected, got %v", err)
	}
}

func TestStaleRejected(t *testing.T) {
	kek := newKEK(t)
	sealer, _ := NewSealer(kek)
	opener, _ := NewOpener(kek, WithSkewWindow(30))
	const now = int64(1_800_000_000)

	blob, _ := sealer.Seal([]byte("old"), now-120)
	if _, err := opener.Open(blob, now); err != ErrStale {
		t.Fatalf("stale must be rejected, got %v", err)
	}
}

func TestPaddingHidesLength(t *testing.T) {
	kek := newKEK(t)
	sealer, _ := NewSealer(kek)
	sealer = sealer.WithPadding(256)
	opener, _ := NewOpener(kek)
	const now = int64(1_800_000_000)

	sizes := map[int]int{}
	for _, n := range []int{1, 50, 200, 255} {
		blob, _ := sealer.Seal(bytes.Repeat([]byte("a"), n), now)
		sizes[n] = len(blob)
		got, err := opener.Open(blob, now)
		if err != nil {
			t.Fatalf("open n=%d: %v", n, err)
		}
		if len(got) != n {
			t.Fatalf("unpad mismatch: got %d want %d", len(got), n)
		}
	}
	// 全部应落在同一个 256 字节块上
	if sizes[1] != sizes[200] {
		t.Fatalf("padding failed to hide length: %v", sizes)
	}
}

func TestWrongKEKRejected(t *testing.T) {
	sealer, _ := NewSealer(newKEK(t))
	opener, _ := NewOpener(newKEK(t))
	const now = int64(1_800_000_000)
	blob, _ := sealer.Seal([]byte("secret"), now)
	if _, err := opener.Open(blob, now); err != ErrAuth {
		t.Fatalf("wrong kek must fail with ErrAuth, got %v", err)
	}
}

func TestBadBase64Rejected(t *testing.T) {
	opener, _ := NewOpener(newKEK(t))
	if _, err := opener.OpenString("not base64!!!", 1_800_000_000); err == nil ||
		!strings.Contains(err.Error(), "not valid base64") {
		t.Fatalf("expected base64 error, got %v", err)
	}
}

func TestMaxSizeGuard(t *testing.T) {
	kek := newKEK(t)
	opener, _ := NewOpener(kek)
	// 伪造一个超长头部声明的信封
	h := Header{Version: 1, TS: 1_800_000_000}
	aad := h.MarshalBinary()
	huge := append(aad, make([]byte, MaxCiphertextSize+TagLen+1)...)
	if _, err := opener.Open(huge, 1_800_000_000); err != ErrTooLarge {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}

func TestConcurrentSealUnique(t *testing.T) {
	kek := newKEK(t)
	const now = int64(1_800_000_000)

	// 每消息独立 Sealer，验证 salt/nonce 全程随机，无计数器依赖
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		s, _ := NewSealer(kek)
		blob, err := s.Seal([]byte("x"), now)
		if err != nil {
			t.Fatal(err)
		}
		h, _ := UnmarshalHeader(blob)
		key := string(h.Salt[:]) + string(h.Nonce[:])
		if seen[key] {
			t.Fatalf("duplicate salt+nonce at iteration %d", i)
		}
		seen[key] = true
	}
}