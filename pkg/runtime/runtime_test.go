package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

// ── 测试替身 ──

type fakeEngine struct {
	ran    bool
	source []byte
	err    error
}

func (e *fakeEngine) Name() string { return "fake" }
func (e *fakeEngine) Execute(ctx context.Context, src []byte, h HostBridge) error {
	e.ran = true
	e.source = append([]byte(nil), src...)
	return e.err
}

type fakeFetcher struct {
	payload SignedPayload
	key     []byte
	err     error
	keyErr  error
}

func (f *fakeFetcher) Name() string { return "fake-fetch" }
func (f *fakeFetcher) Fetch(ctx context.Context, r FetchRequest) (SignedPayload, error) {
	return f.payload, f.err
}
func (f *fakeFetcher) Key(ctx context.Context, p SignedPayload) ([]byte, error) {
	return f.key, f.keyErr
}

type fakeVerifier struct{ fail bool }

func (v *fakeVerifier) Name() string { return "fake-verify" }
func (v *fakeVerifier) Verify(payload, sig []byte) error {
	if v.fail {
		return ErrSignature
	}
	return nil
}

type fakeHost struct {
	logs []string
}

func (h *fakeHost) Call(name string, args []any) (any, error) { return nil, nil }
func (h *fakeHost) Log(level, msg string)                   { h.logs = append(h.logs, msg) }
func (h *fakeHost) Now() time.Time                          { return time.Unix(0, 0) }

// ── 测试 ──

func TestValidateRequiresAll(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want error
	}{
		{"no engine", Config{}, ErrNoEngine},
		{"no fetcher", Config{Engine: &fakeEngine{}}, ErrNoFetcher},
		{"no verifier", Config{Engine: &fakeEngine{}, Fetcher: &fakeFetcher{}}, ErrNoVerifier},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := New(c.cfg)
			if err := l.Boot(context.Background(), FetchRequest{}); !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
		})
	}
}

func TestSignatureCheckedBeforeDecrypt(t *testing.T) {
	eng := &fakeEngine{}
	// Key 故意返回错误：若实现先解密，会返回 keyErr 而非 ErrSignature
	f := &fakeFetcher{
		payload: SignedPayload{
			Payload:   "AAAA",
			Signature: make64(),
		},
		keyErr: errors.New("should not be reached"),
	}
	l := New(Config{
		Engine:   eng,
		Fetcher:  f,
		Verifier: &fakeVerifier{fail: true},
		Host:     &fakeHost{},
	})
	err := l.Boot(context.Background(), FetchRequest{})
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("want ErrSignature, got %v", err)
	}
	if eng.ran {
		t.Fatal("engine must not run when signature fails")
	}
}

func TestExpiredPayloadRejected(t *testing.T) {
	l := New(Config{
		Engine:   &fakeEngine{},
		Fetcher:  &fakeFetcher{payload: SignedPayload{NotAfter: time.Now().Add(-time.Hour).Unix()}},
		Verifier: &fakeVerifier{},
		Host:     &fakeHost{},
	})
	if err := l.Boot(context.Background(), FetchRequest{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("want ErrDenied, got %v", err)
	}
}

func TestBadSignatureLength(t *testing.T) {
	l := New(Config{
		Engine: &fakeEngine{},
		Fetcher: &fakeFetcher{payload: SignedPayload{
			Payload:   "AAAA",
			Signature: "AAAA", // 太短
		}},
		Verifier: &fakeVerifier{},
		Host:     &fakeHost{},
	})
	if err := l.Boot(context.Background(), FetchRequest{}); !errors.Is(err, ErrSignature) {
		t.Fatalf("want ErrSignature, got %v", err)
	}
}

func TestEngineErrorWrapped(t *testing.T) {
	eng := &fakeEngine{err: errors.New("script blew up")}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})

	err := l.Run(context.Background(), []byte("code"), host)
	if !errors.Is(err, ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
	if !eng.ran {
		t.Fatal("engine should have been invoked")
	}
}

func TestRunPassesSourceToEngine(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})
	src := []byte("my source code")
	if err := l.Run(context.Background(), src, host); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(eng.source, src) {
		t.Fatalf("engine got %q", eng.source)
	}
}

func TestRunRequiresEngine(t *testing.T) {
	if err := New(Config{}).Run(context.Background(), nil, nil); !errors.Is(err, ErrNoEngine) {
		t.Fatalf("want ErrNoEngine, got %v", err)
	}
}

func make64() string {
	b := make([]byte, 64)
	rand.Read(b)
	return b64(b)
}

func b64(b []byte) string {
	const table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var sb bytes.Buffer
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n |= uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		sb.WriteByte(table[(n>>18)&0x3F])
		sb.WriteByte(table[(n>>12)&0x3F])
		if rem > 1 {
			sb.WriteByte(table[(n>>6)&0x3F])
		}
		if rem > 2 {
			sb.WriteByte(table[n&0x3F])
		}
	}
	return sb.String()
}

func TestEd25519RoundTripWithRealKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("payload bytes")
	sig := ed25519.Sign(priv, msg)
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("signature should verify")
	}
	msg[0] ^= 0xFF
	if ed25519.Verify(pub, msg, sig) {
		t.Fatal("tampered message must not verify")
	}
}
