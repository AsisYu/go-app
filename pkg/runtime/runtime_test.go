package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	protoa "github.com/AsisYu/go-app/pkg/protect/a"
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

type fakeVerifier struct {
	fail bool
	pub  ed25519.PublicKey
}

func (v *fakeVerifier) Name() string { return "fake-verify" }
func (v *fakeVerifier) Verify(payload, sig []byte) error {
	if v.fail {
		return ErrSignature
	}
	if len(v.pub) > 0 && !ed25519.Verify(v.pub, payload, sig) {
		return ErrSignature
	}
	return nil
}

type fakeHost struct {
	logs []string
}

func (h *fakeHost) Call(name string, args []any) (any, error) { return nil, nil }
func (h *fakeHost) Log(level, msg string)                     { h.logs = append(h.logs, msg) }
func (h *fakeHost) Now() time.Time                            { return time.Unix(0, 0) }

// ── 测试 ──

func TestValidateRequiresAll(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want error
	}{
		{"no engine", Config{}, ErrNoEngine},
		{"no host", Config{Engine: &fakeEngine{}}, ErrNoHost},
		{"no fetcher", Config{Engine: &fakeEngine{}, Host: &fakeHost{}}, ErrNoFetcher},
		{"no verifier", Config{Engine: &fakeEngine{}, Fetcher: &fakeFetcher{}, Host: &fakeHost{}}, ErrNoVerifier},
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

func validSignedPayload(t *testing.T, master []byte, priv ed25519.PrivateKey) SignedPayload {
	t.Helper()
	packed, err := protoa.New().PackWith(master, []byte("hostLog('info', 'ok');"), "test/program", nil)
	if err != nil {
		t.Fatal(err)
	}
	return SignedPayload{
		Payload:   base64.RawURLEncoding.EncodeToString(packed.Cipher),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, packed.Cipher)),
		KeyRef:    packed.KeyRef,
		KeyKID:    "key-1",
		KeyEpoch:  1,
		NotAfter:  time.Now().Add(time.Minute).Unix(),
	}
}

func TestBootSuccess(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	rand.Read(master)
	sp := validSignedPayload(t, master, priv)
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{
		Engine:   eng,
		Fetcher:  &fakeFetcher{payload: sp, key: master},
		Verifier: &fakeVerifier{pub: pub},
		Host:     host,
	})
	if err := l.Boot(context.Background(), FetchRequest{}); err != nil {
		t.Fatal(err)
	}
	if !eng.ran || !bytes.Contains(eng.source, []byte("hostLog")) {
		t.Fatal("decrypted source did not reach the engine")
	}
	if len(host.logs) == 0 {
		t.Fatal("successful boot must log progress")
	}
}

func TestBootFetchAndKeyFailures(t *testing.T) {
	wantFetch := errors.New("fetch failed")
	l := New(Config{
		Engine:   &fakeEngine{},
		Fetcher:  &fakeFetcher{err: wantFetch},
		Verifier: &fakeVerifier{},
		Host:     &fakeHost{},
	})
	if err := l.Boot(context.Background(), FetchRequest{}); !errors.Is(err, wantFetch) {
		t.Fatalf("fetch failure: got %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	rand.Read(master)
	wantKey := errors.New("key denied")
	l = New(Config{
		Engine:   &fakeEngine{},
		Fetcher:  &fakeFetcher{payload: validSignedPayload(t, master, priv), keyErr: wantKey},
		Verifier: &fakeVerifier{pub: pub},
		Host:     &fakeHost{},
	})
	if err := l.Boot(context.Background(), FetchRequest{}); !errors.Is(err, wantKey) {
		t.Fatalf("key failure: got %v", err)
	}
}

func TestBootDecryptFailures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	rand.Read(master)
	good := validSignedPayload(t, master, priv)

	tests := []struct {
		name   string
		key    []byte
		mutate func(*SignedPayload)
	}{
		{"wrong key", make([]byte, 32), nil},
		{"short ciphertext", master, func(p *SignedPayload) {
			raw := []byte{1}
			p.Payload = base64.RawURLEncoding.EncodeToString(raw)
			p.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, raw))
		}},
		{"wrong version", master, func(p *SignedPayload) {
			raw, _ := base64.RawURLEncoding.DecodeString(p.Payload)
			raw[0] = 9
			p.Payload = base64.RawURLEncoding.EncodeToString(raw)
			p.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, raw))
		}},
		{"keyref mismatch", master, func(p *SignedPayload) { p.KeyRef = "wrong/ref" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sp := good
			if tc.mutate != nil {
				tc.mutate(&sp)
			}
			l := New(Config{
				Engine:   &fakeEngine{},
				Fetcher:  &fakeFetcher{payload: sp, key: tc.key},
				Verifier: &fakeVerifier{pub: pub},
				Host:     &fakeHost{},
			})
			if err := l.Boot(context.Background(), FetchRequest{}); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("got %v, want ErrDecrypt", err)
			}
		})
	}
}

func TestBootEngineFailure(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	rand.Read(master)
	sp := validSignedPayload(t, master, priv)
	l := New(Config{
		Engine:   &fakeEngine{err: errors.New("boom")},
		Fetcher:  &fakeFetcher{payload: sp, key: master},
		Verifier: &fakeVerifier{pub: pub},
		Host:     &fakeHost{},
	})
	if err := l.Boot(context.Background(), FetchRequest{}); !errors.Is(err, ErrEngineFailure) {
		t.Fatalf("got %v, want ErrEngineFailure", err)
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
