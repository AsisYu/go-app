package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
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
