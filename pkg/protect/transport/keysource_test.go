package transport

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/protect"
)

func TestHTTPSourceRejectsTopLevelPlaintextKey(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":       base64.RawURLEncoding.EncodeToString(key),
			"not_after": time.Now().Add(time.Minute).Unix(),
		})
	}))
	defer srv.Close()

	source := &HTTPSource{
		Endpoint: srv.URL,
		Client:   srv.Client(),
		DeviceID: "device-1",
		BuildID:  "build-1",
	}
	got, err := source.Fetch(context.Background(), protect.Payload{
		KeyRef: "program/main",
		Nonce:  []byte("nonce-1"),
	})
	if !errors.Is(err, protect.ErrKeyUnsupported) {
		t.Fatalf("Fetch error = %v, want ErrKeyUnsupported", err)
	}
	if got != nil {
		t.Fatalf("Fetch returned key material %x", got)
	}
}

func TestHTTPSourceErrorStatusesAndRetryMode(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   error
	}{
		{"unauthorized", http.StatusUnauthorized, protect.ErrKeyDenied},
		{"forbidden", http.StatusForbidden, protect.ErrKeyDenied},
		{"payment required", http.StatusPaymentRequired, protect.ErrLicenseExpired},
		{"gone", http.StatusGone, protect.ErrLicenseExpired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"denied"}`))
			}))
			defer srv.Close()
			source := &HTTPSource{Endpoint: srv.URL, Client: srv.Client(), Retries: 2}
			_, err := source.Fetch(context.Background(), protect.Payload{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Fetch error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestHTTPSourceUnavailableBranches(t *testing.T) {
	if _, err := (&HTTPSource{}).Fetch(context.Background(), protect.Payload{}); !errors.Is(err, protect.ErrKeyUnavailable) {
		t.Fatalf("empty endpoint error = %v", err)
	}
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer status.Close()
	source := &HTTPSource{Endpoint: status.URL, Client: status.Client()}
	if _, err := source.Fetch(context.Background(), protect.Payload{}); !errors.Is(err, protect.ErrKeyUnavailable) {
		t.Fatalf("server error = %v", err)
	}

	keys := &StaticSource{Key: make([]byte, 32)}
	got, err := keys.Fetch(context.Background(), protect.Payload{})
	if keys.Name() == "" || err != nil || len(got) != 32 {
		t.Fatal("static source must return a full key")
	}
	if _, err := (&StaticSource{Key: []byte("short")}).Fetch(context.Background(), protect.Payload{}); !errors.Is(err, protect.ErrKeyUnavailable) {
		t.Fatalf("short static key error = %v", err)
	}
	if (&HTTPSource{}).Name() == "" {
		t.Fatal("HTTPSource name is empty")
	}
}

func TestNewHTTPSourceDefaults(t *testing.T) {
	source := NewHTTPSource("https://key.example", "device", "build")
	if source.Endpoint != "https://key.example" || source.DeviceID != "device" || source.BuildID != "build" {
		t.Fatal("NewHTTPSource did not preserve configuration")
	}
	if source.Client == nil || source.Retries != 2 || source.Backoff <= 0 {
		t.Fatal("NewHTTPSource defaults are incomplete")
	}
}
