package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProgramKeyRejectsPlaintextDelivery(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef") // 32 bytes
	masterB64 := base64.RawURLEncoding.EncodeToString(master)
	s := &server{
		master: master,
	}

	// The endpoint is retained only to fail closed for old clients.  It must
	// never return key material, even to an otherwise privileged caller.
	req := httptest.NewRequest(http.MethodPost, "/program/key",
		strings.NewReader(`{"payload":"x","key_ref":"y"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rec := httptest.NewRecorder()
	s.handleProgramKey(rec, req)

	if rec.Code != http.StatusGone {
		t.Fatalf("/program/key status = %d, want 410", rec.Code)
	}
	if strings.Contains(rec.Body.String(), masterB64) {
		t.Fatal("disabled response must not return key material")
	}
	get := httptest.NewRequest(http.MethodGet, "/program/key", nil)
	getRec := httptest.NewRecorder()
	s.handleProgramKey(getRec, get)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /program/key status = %d, want 405", getRec.Code)
	}
}

func newTestAppServer(t *testing.T) *server {
	t.Helper()
	master := []byte("0123456789abcdef0123456789abcdef")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "chat.js"), []byte("hostLog('ok');"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := newAppServer(master, dir, "card-1")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func appRequest(t *testing.T, s *server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	switch path {
	case "/pubkey":
		s.handlePubKey(rec, req)
	case "/api/v4/verify":
		s.handleVerify(rec, req)
	case "/program":
		s.handleProgram(rec, req)
	case "/program/key":
		s.handleProgramKey(rec, req)
	case "/report":
		s.handleReport(rec, req)
	default:
		s.routes().ServeHTTP(rec, req)
	}
	return rec
}

func TestAppServerRoutesAndHelpers(t *testing.T) {
	s := newTestAppServer(t)
	if rec := appRequest(t, s, http.MethodGet, "/pubkey", ""); rec.Code != http.StatusOK {
		t.Fatalf("pubkey status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodGet, "/health", ""); rec.Code != http.StatusOK {
		t.Fatalf("health status = %d", rec.Code)
	}
	if got := splitComma("a,,b,"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("splitComma = %v", got)
	}
	if got := redact("short"); got != "***" {
		t.Fatalf("short redact = %q", got)
	}
	if got := redact("0123456789abcdef"); got != "0123456789ab***" {
		t.Fatalf("long redact = %q", got)
	}
	if randomCard() == "" || randomID() == "" {
		t.Fatal("random identifiers must not be empty")
	}
}

func TestLoadMasterAndNewServerValidation(t *testing.T) {
	if _, err := loadMaster("!!!"); err == nil {
		t.Fatal("invalid APP_MASTER must fail")
	}
	master := []byte("0123456789abcdef0123456789abcdef")
	got, err := loadMaster(base64.RawURLEncoding.EncodeToString(master))
	if err != nil || !bytes.Equal(got, master) {
		t.Fatalf("loadMaster = %x, %v", got, err)
	}
	if generated, err := loadMaster(""); err != nil || len(generated) != 32 {
		t.Fatalf("generated master length = %d, %v", len(generated), err)
	}
	if _, err := newAppServer([]byte("short"), ".", "card"); err == nil {
		t.Fatal("short master must be rejected")
	}
	s, err := newAppServer(master, ".", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.cards) != 1 {
		t.Fatal("generated card was not installed")
	}
}

func TestVerifyIssuesLeaseAndEnforcesCardBinding(t *testing.T) {
	s := newTestAppServer(t)
	body := `{"card_key":"card-1","device_id":"device-1","nonce":"n","build_id":"b","bind_server":"demo-server"}`
	rec := appRequest(t, s, http.MethodPost, "/api/v4/verify", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify status = %d (body %s)", rec.Code, rec.Body.String())
	}
	if rec := appRequest(t, s, http.MethodPost, "/api/v4/verify", body); rec.Code != http.StatusOK {
		t.Fatalf("repeat device status = %d", rec.Code)
	}
	otherDevice := `{"card_key":"card-1","device_id":"device-2","nonce":"n","build_id":"b","bind_server":"demo-server"}`
	if rec := appRequest(t, s, http.MethodPost, "/api/v4/verify", otherDevice); rec.Code != http.StatusForbidden {
		t.Fatalf("other device status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodGet, "/api/v4/verify", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET verify status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodPost, "/api/v4/verify", "{"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed verify status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodPost, "/api/v4/verify", `{"card_key":"missing"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("unknown card status = %d", rec.Code)
	}

	expired := newTestAppServer(t)
	for key, card := range expired.cards {
		card.Expiry = time.Now().Add(-time.Hour).Unix()
		expired.cards[key] = card
	}
	if rec := appRequest(t, expired, http.MethodPost, "/api/v4/verify", body); rec.Code != http.StatusForbidden {
		t.Fatalf("expired card status = %d", rec.Code)
	}
}

func TestProgramAndReportRoutes(t *testing.T) {
	s := newTestAppServer(t)
	rec := appRequest(t, s, http.MethodPost, "/program", `{"script_name":"chat.js","device_id":"d"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("program status = %d (body %s)", rec.Code, rec.Body.String())
	}
	if rec := appRequest(t, s, http.MethodPost, "/program", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("default program status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodGet, "/program", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET program status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodPost, "/program", "{"); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed program status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodPost, "/program", `{"script_name":"missing.js"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("missing script status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodPost, "/report", `{"ok":true}`); rec.Code != http.StatusOK {
		t.Fatalf("report status = %d", rec.Code)
	}
}

func TestServeFailsClosedOnInvalidListener(t *testing.T) {
	t.Setenv("APP_MASTER", base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	dir := t.TempDir()
	if err := serve("127.0.0.1:-1", "", "", dir, "card"); err == nil {
		t.Fatal("invalid listener must fail")
	}
	if err := serve("127.0.0.1:-1", "missing-cert", "missing-key", dir, "card"); err == nil {
		t.Fatal("missing TLS material must fail")
	}
}
