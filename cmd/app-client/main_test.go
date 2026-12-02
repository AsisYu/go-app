package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	apprt "github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
)

func TestLoadTrustRootMissing(t *testing.T) {
	if _, err := loadTrustRoot(""); err == nil {
		t.Fatal("empty trust root must fail")
	}
}

func TestLoadTrustRootInvalidEncoding(t *testing.T) {
	if _, err := loadTrustRoot("!!not-base64!!"); err == nil {
		t.Fatal("invalid base64 trust root must fail")
	}
}

func TestLoadTrustRootWrongLength(t *testing.T) {
	if _, err := loadTrustRoot(base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})); err == nil {
		t.Fatal("short trust root must fail")
	}
}

func TestLoadTrustRootValid(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := loadTrustRoot(base64.RawURLEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(pub) {
		t.Fatalf("trust root mismatch: got %x want %x", got, pub)
	}
}

func TestCheckServerPubKeyMismatch(t *testing.T) {
	pinned, _, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"public_key":"` + base64.RawURLEncoding.EncodeToString(other) + `"}`))
	}))
	defer srv.Close()

	if err := checkServerPubKey(context.Background(), srv.URL, pinned); err == nil {
		t.Fatal("mismatched server public key must be rejected")
	}
}

func TestCheckServerPubKeyMatch(t *testing.T) {
	pinned, _, _ := ed25519.GenerateKey(nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"public_key":"` + base64.RawURLEncoding.EncodeToString(pinned) + `"}`))
	}))
	defer srv.Close()

	if err := checkServerPubKey(context.Background(), srv.URL, pinned); err != nil {
		t.Fatalf("matching server public key must pass: %v", err)
	}
}

func TestDecryptKeyFromLeasePayload(t *testing.T) {
	key := make([]byte, 32)
	key[0] = 0xAB
	payload := []byte(`{"device_id":"d","nonce":"n","services":[{"service_id":1,"service_name":"demo","decrypt_key":"` +
		base64.RawURLEncoding.EncodeToString(key) + `"}]}`)

	got, err := decryptKeyFromLeasePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(key) {
		t.Fatalf("decrypt key mismatch: got %x want %x", got, key)
	}

	if _, err := decryptKeyFromLeasePayload([]byte(`{"services":[]}`)); err == nil {
		t.Fatal("missing decrypt key must fail")
	}
	if _, err := decryptKeyFromLeasePayload([]byte(`{"services":[{"decrypt_key":"!!!"}]}`)); err == nil {
		t.Fatal("bad decrypt key must fail")
	}
}

type testNonceStore struct{}

func (*testNonceStore) Reserve(context.Context, envelopev2.ReplayIdentity, []byte) error {
	return nil
}

func TestDefaultChatScriptVerifyAndOpenThenExecute(t *testing.T) {
	script, err := os.ReadFile("../../examples/app/script/chat.js")
	if err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, envelopev2.KeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	sealer, err := envelopev2.NewSealer(priv, key)
	if err != nil {
		t.Fatal(err)
	}
	sealer = sealer.WithNonceStore(&testNonceStore{})

	now := time.Now()
	blob, err := sealer.Seal(context.Background(), script, envelopev2.Context{
		SigningKID:   pub,
		KeyKID:       []byte("app-chat-test"),
		KeyEpoch:     1,
		BuildID:      "test-build",
		ServerID:     "test-server",
		ComponentID:  "app",
		ArtifactID:   "chat.js",
		SessionID:    "test-session",
		DeviceIDHash: []byte("test-device"),
		IssuedAt:     uint64(now.Add(-time.Minute).Unix()),
		NotAfter:     uint64(now.Add(time.Hour).Unix()),
		Seq:          1,
		PayloadKind:  "script",
		EngineID:     "goja/es",
		VMOpcodes:    1,
		CapsDigest:   []byte("chat"),
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(pub): pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			string(pub): {
				ComponentIDs: []string{"app"},
				ArtifactIDs:  []string{"chat.js"},
				EngineIDs:    []string{"goja/es"},
				PayloadKinds: []string{"script"},
			},
		},
		Resolver: &leaseKeyResolver{key: key},
		Replay:   newMemReplay(),
	})
	vp, err := verifier.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatalf("default chat.js must verify: %v", err)
	}

	h := newHost(nil)
	engine := runtimejs.New()
	engine.Timeout = 2 * time.Second
	loader := apprt.New(apprt.Config{Engine: engine, Host: h})
	if err := loader.Execute(context.Background(), vp); err != nil {
		t.Fatalf("default chat.js must execute on narrow runtime: %v", err)
	}

	wantLogs := []string{
		"[业务] 会话: TestPlayer",
		"[业务] 冷却 5s，剩余 3 次",
		"[业务] 发送: 已发送: 这是一条测试喊话",
		"[业务] 扫描 7 个矿物，耗时 12ms",
		"[业务] 完成",
	}
	for _, want := range wantLogs {
		if !strings.Contains(hostLogs(h), want) {
			t.Fatalf("missing log %q in %q", want, hostLogs(h))
		}
	}
	if h.calls != 7 {
		t.Fatalf("host call count = %d, want 7", h.calls)
	}
	if h.reports != 1 {
		t.Fatalf("report count = %d, want 1", h.reports)
	}
}

func hostLogs(h *host) string {
	var out strings.Builder
	for _, line := range h.logs {
		out.WriteString(line.msg)
		out.WriteByte('\n')
	}
	return out.String()
}
