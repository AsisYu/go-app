package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/lease"
	protoa "github.com/AsisYu/go-app/pkg/protect/a"
	"github.com/AsisYu/go-app/pkg/runtime"
)

func TestHTTPFetcherVerifiesSignedKeyLease(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	leasePayload, err := json.Marshal(map[string]any{
		"key_kid":   "key-1",
		"key_epoch": 7,
		"key_ref":   "program/main",
		"device_id": "device-1",
		"build_id":  "build-1",
		"key":       base64.RawURLEncoding.EncodeToString(key),
		"not_after": time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, leasePayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lease": map[string]string{
				"payload":   base64.RawURLEncoding.EncodeToString(leasePayload),
				"signature": base64.RawURLEncoding.EncodeToString(signature),
			},
			"key_kid":   "key-1",
			"key_epoch": 7,
		})
	}))
	defer srv.Close()

	f := &httpFetcher{base: srv.URL, pub: pub, device: "device-1", build: "build-1"}
	got, err := f.Key(context.Background(), runtime.SignedPayload{
		KeyRef:   "program/main",
		KeyKID:   "key-1",
		KeyEpoch: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(key) {
		t.Fatal("signed key lease returned the wrong key")
	}
}

func TestHTTPFetcherRejectsKeyLeaseForDifferentEpoch(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	leasePayload, err := json.Marshal(map[string]any{
		"key_kid":   "key-1",
		"key_epoch": 7,
		"key_ref":   "program/main",
		"device_id": "device-1",
		"build_id":  "build-1",
		"key":       base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"not_after": time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, leasePayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lease": map[string]string{
				"payload":   base64.RawURLEncoding.EncodeToString(leasePayload),
				"signature": base64.RawURLEncoding.EncodeToString(signature),
			},
		})
	}))
	defer srv.Close()

	f := &httpFetcher{base: srv.URL, pub: pub, device: "device-1", build: "build-1"}
	if _, err := f.Key(context.Background(), runtime.SignedPayload{
		KeyKID:   "key-1",
		KeyEpoch: 8,
	}); err == nil {
		t.Fatal("key lease for a different epoch must be rejected")
	}
}

func TestRunExecutesSignedProgramWithSignedKeyLease(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 1)
	}
	packed, err := protoa.New().PackWith(master, []byte("call greet loader\nlog complete\n"), "program/main", nil)
	if err != nil {
		t.Fatal(err)
	}
	program := runtime.SignedPayload{
		Payload:   base64.RawURLEncoding.EncodeToString(packed.Cipher),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, packed.Cipher)),
		KeyRef:    packed.KeyRef,
		KeyKID:    "key-1",
		KeyEpoch:  1,
		NotAfter:  time.Now().Add(time.Minute).Unix(),
		SessionID: "session-1",
	}
	keyLease, err := json.Marshal(map[string]any{
		"key_kid":   "key-1",
		"key_epoch": 1,
		"key_ref":   packed.KeyRef,
		"device_id": "device-1",
		"build_id":  "build-1",
		"key":       base64.RawURLEncoding.EncodeToString(master),
		"not_after": time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	keyLeaseSig := ed25519.Sign(priv, keyLease)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pubkey":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"public_key": base64.RawURLEncoding.EncodeToString(pub),
			})
		case "/program":
			_ = json.NewEncoder(w).Encode(program)
		case "/program/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease": map[string]string{
					"payload":   base64.RawURLEncoding.EncodeToString(keyLease),
					"signature": base64.RawURLEncoding.EncodeToString(keyLeaseSig),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	if err := run(loaderOptions{
		server:     srv.URL,
		device:     "device-1",
		build:      "build-1",
		engineName: "fake",
		timeout:    time.Second,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestHostBridgeCapabilities(t *testing.T) {
	h := &hostBridge{}
	if got, err := h.Call("greet", []any{"codex"}); err != nil || got != "hello, codex" {
		t.Fatalf("greet = %v, %v", got, err)
	}
	if got, err := h.Call("greet", nil); err != nil || got != "hello" {
		t.Fatalf("default greet = %v, %v", got, err)
	}
	if got, err := h.Call("sum", []any{float64(1), int64(2), 3}); err != nil || got != float64(6) {
		t.Fatalf("sum = %v, %v", got, err)
	}
	if _, err := h.Call("missing", nil); err == nil {
		t.Fatal("unknown capability must fail")
	}
	h.Log("info", "message")
	if h.Now().IsZero() || h.callCount() != 4 || len(h.logs) != 1 {
		t.Fatal("host bridge state is incomplete")
	}
}

func TestAdapterAndRandomNonce(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := lease.NewVerifierB64(base64.RawURLEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	adapter := &verifierAdapter{v: verifier}
	if adapter.Name() == "" {
		t.Fatal("verifier adapter name is empty")
	}
	msg := []byte("message")
	if err := adapter.Verify(msg, ed25519.Sign(priv, msg)); err != nil {
		t.Fatal(err)
	}
	if (&httpFetcher{}).Name() == "" {
		t.Fatal("fetcher name is empty")
	}
	if randomNonce() == "" {
		t.Fatal("random nonce is empty")
	}
}

func TestFetchPubKeyRejectsInvalidResponses(t *testing.T) {
	tests := []http.HandlerFunc{
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{`)) },
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) },
	}
	for _, handler := range tests {
		srv := httptest.NewServer(handler)
		if _, err := fetchPubKey(srv.URL); err == nil {
			srv.Close()
			t.Fatal("invalid public key response must fail")
		}
		srv.Close()
	}
}

func TestPostJSONRejectsHTTPAndJSONFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{`))
	}))
	defer srv.Close()
	var out map[string]any
	if err := postJSON(context.Background(), srv.URL+"/status", map[string]any{}, &out); err == nil {
		t.Fatal("non-200 response must fail")
	}
	if err := postJSON(context.Background(), srv.URL+"/json", map[string]any{}, &out); err == nil {
		t.Fatal("invalid JSON response must fail")
	}
}

func TestRunFailsWhenPublicKeyIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "missing", http.StatusNotFound)
	}))
	defer srv.Close()
	if err := run(loaderOptions{server: srv.URL, engineName: "fake"}); err == nil {
		t.Fatal("run without a usable public key must fail")
	}
}

func TestKeyLeaseRejections(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	validPayload, _ := json.Marshal(map[string]any{
		"key_kid":   "key-1",
		"key_epoch": 1,
		"key_ref":   "program/main",
		"device_id": "device-1",
		"build_id":  "build-1",
		"key":       base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"not_after": time.Now().Add(time.Minute).Unix(),
	})
	sign := func(payload []byte) string {
		return base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, payload))
	}
	tests := []struct {
		name     string
		response map[string]any
	}{
		{"server error", map[string]any{"error": "denied"}},
		{"bad payload encoding", map[string]any{"lease": map[string]string{"payload": "!!!", "signature": sign(validPayload)}}},
		{"bad signature encoding", map[string]any{"lease": map[string]string{"payload": base64.RawURLEncoding.EncodeToString(validPayload), "signature": "!!!"}}},
		{"bad signature", map[string]any{"lease": map[string]string{"payload": base64.RawURLEncoding.EncodeToString(validPayload), "signature": sign([]byte("other"))}}},
		{"bad payload JSON", func() map[string]any {
			payload := []byte(`{`)
			return map[string]any{"lease": map[string]string{"payload": base64.RawURLEncoding.EncodeToString(payload), "signature": sign(payload)}}
		}()},
		{"expired", func() map[string]any {
			payload, _ := json.Marshal(map[string]any{
				"key_kid": "key-1", "key_epoch": 1, "key_ref": "program/main",
				"device_id": "device-1", "build_id": "build-1",
				"key": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "not_after": 1,
			})
			return map[string]any{"lease": map[string]string{"payload": base64.RawURLEncoding.EncodeToString(payload), "signature": sign(payload)}}
		}()},
		{"binding mismatch", func() map[string]any {
			payload, _ := json.Marshal(map[string]any{
				"key_kid": "key-1", "key_epoch": 1, "key_ref": "other",
				"device_id": "device-1", "build_id": "build-1",
				"key":       base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
				"not_after": time.Now().Add(time.Minute).Unix(),
			})
			return map[string]any{"lease": map[string]string{"payload": base64.RawURLEncoding.EncodeToString(payload), "signature": sign(payload)}}
		}()},
		{"short key", func() map[string]any {
			payload, _ := json.Marshal(map[string]any{
				"key_kid": "key-1", "key_epoch": 1, "key_ref": "program/main",
				"device_id": "device-1", "build_id": "build-1",
				"key": base64.RawURLEncoding.EncodeToString([]byte{1}), "not_after": time.Now().Add(time.Minute).Unix(),
			})
			return map[string]any{"lease": map[string]string{"payload": base64.RawURLEncoding.EncodeToString(payload), "signature": sign(payload)}}
		}()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(tc.response)
			}))
			defer srv.Close()
			f := &httpFetcher{base: srv.URL, pub: pub, device: "device-1", build: "build-1"}
			if _, err := f.Key(context.Background(), runtime.SignedPayload{
				KeyRef: "program/main", KeyKID: "key-1", KeyEpoch: 1,
			}); err == nil {
				t.Fatal("invalid key lease must be rejected")
			}
		})
	}
}
