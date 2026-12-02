package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/session"
)

func newTestAppServer(t *testing.T, master []byte, scriptDir, cardKeys string) *server {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	signer, err := lease.NewSignerWithKID(seed, "app-signing")
	if err != nil {
		t.Fatal(err)
	}
	signingPriv := ed25519.NewKeyFromSeed(seed)
	nonces := newMemNonceStore()
	s := &server{
		signer:        signer,
		master:        master,
		scriptDir:     scriptDir,
		signingPriv:   signingPriv,
		programNonces: nonces,
		sessions:      make(map[string]*appSession),
		adminToken:    "test-admin-token",
		cards:         map[string]cardInfo{},
	}
	if cardKeys != "" {
		for _, key := range splitComma(cardKeys) {
			s.cards[key] = cardInfo{
				Expiry:  time.Now().Add(time.Hour).Unix(),
				Devices: map[string]bool{},
				Server:  "demo-server",
			}
		}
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
	s.routes().ServeHTTP(rec, req)
	return rec
}

func TestProgramKeyRequiresAdminToken(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef") // 32 bytes
	masterB64 := base64.RawURLEncoding.EncodeToString(master)
	s := &server{
		master:     master,
		adminToken: "test-admin-token",
	}

	req := httptest.NewRequest(http.MethodPost, "/program/key",
		strings.NewReader(`{"payload":"x","key_ref":"y"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleProgramKey(rec, req)

	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("unauthorized /program/key status = %d, want 401 or 403", rec.Code)
	}
	assertNoRecoverableKeyMaterial(t, rec.Body.Bytes(), master, masterB64)

	req = httptest.NewRequest(http.MethodPost, "/program/key", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	s.handleProgramKey(rec, req)
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token /program/key status = %d, want 401 or 403", rec.Code)
	}
	assertNoRecoverableKeyMaterial(t, rec.Body.Bytes(), master, masterB64)
}

func TestProgramKeyAuthenticatedStillReturnsNoMaterial(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	masterB64 := base64.RawURLEncoding.EncodeToString(master)
	s := newTestAppServer(t, master, t.TempDir(), "card-1")
	s.adminToken = "test-admin-token"

	req := httptest.NewRequest(http.MethodPost, "/program/key",
		strings.NewReader(`{"key_kid":"app-v1","key_epoch":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-admin-token")
	rec := httptest.NewRecorder()
	s.handleProgramKey(rec, req)

	if rec.Code != http.StatusGone {
		t.Fatalf("authenticated /program/key status = %d, want 410", rec.Code)
	}
	assertNoRecoverableKeyMaterial(t, rec.Body.Bytes(), master, masterB64)
	get := httptest.NewRequest(http.MethodGet, "/program/key", nil)
	get.Header.Set("Authorization", "Bearer test-admin-token")
	getRec := httptest.NewRecorder()
	s.handleProgramKey(getRec, get)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /program/key status = %d, want 405", getRec.Code)
	}
	s.adminToken = ""
	unconfigured := httptest.NewRecorder()
	s.handleProgramKey(unconfigured, httptest.NewRequest(http.MethodPost, "/program/key", nil))
	if unconfigured.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured admin token status = %d, want 503", unconfigured.Code)
	}
}

func TestVerifyResponseContainsNoRecoverableKeyMaterial(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	masterB64 := base64.RawURLEncoding.EncodeToString(master)
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/chat.js", []byte(`hostLog("ok");`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestAppServer(t, master, dir, "card-1")
	pair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"card_key":    "card-1",
		"device_id":   "device-1",
		"nonce":       "nonce-1",
		"build_id":    "build-1",
		"bind_server": "demo-server",
		"client_pub":  base64.RawURLEncoding.EncodeToString(pair.Public[:]),
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v4/verify", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleVerify(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body %s", rec.Code, rec.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"lease", "server_pub", "session_id"} {
		if _, ok := response[field]; !ok {
			t.Fatalf("verify response missing %q: %s", field, rec.Body.String())
		}
	}
	if _, ok := response["payload"]; ok {
		t.Fatal("verify response retained the legacy plaintext-key payload field")
	}
	assertNoRecoverableKeyMaterial(t, rec.Body.Bytes(), master, masterB64)
}

func assertNoRecoverableKeyMaterial(t *testing.T, response, master []byte, masterB64 string) {
	t.Helper()
	if bytes.Contains(response, []byte(masterB64)) {
		t.Fatal("response contains the base64 master key")
	}
	var doc any
	if err := json.Unmarshal(response, &doc); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, response)
	}
	assertValueHasNoKeyMaterial(t, doc, master, 0)
}

func assertValueHasNoKeyMaterial(t *testing.T, value any, master []byte, depth int) {
	t.Helper()
	if depth > 8 {
		t.Fatal("nested response is too deep to audit")
	}
	switch v := value.(type) {
	case map[string]any:
		for field, child := range v {
			if isSecretKeyField(field) {
				t.Fatalf("response contains recoverable key field %q", field)
			}
			assertValueHasNoKeyMaterial(t, child, master, depth+1)
		}
	case []any:
		for _, child := range v {
			assertValueHasNoKeyMaterial(t, child, master, depth+1)
		}
	case string:
		if v == base64.RawURLEncoding.EncodeToString(master) ||
			v == base64.URLEncoding.EncodeToString(master) ||
			v == base64.RawStdEncoding.EncodeToString(master) ||
			v == base64.StdEncoding.EncodeToString(master) {
			t.Fatal("response contains encoded master key material")
		}
		for _, enc := range []*base64.Encoding{
			base64.RawURLEncoding,
			base64.URLEncoding,
			base64.RawStdEncoding,
			base64.StdEncoding,
		} {
			decoded, err := enc.DecodeString(v)
			if err != nil {
				continue
			}
			if bytes.Equal(decoded, master) {
				t.Fatal("response contains recoverable master key material")
			}
			trimmed := bytes.TrimSpace(decoded)
			if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"') {
				var nested any
				if json.Unmarshal(trimmed, &nested) == nil {
					assertValueHasNoKeyMaterial(t, nested, master, depth+1)
				}
			}
		}
	}
}

func isSecretKeyField(field string) bool {
	normalized := strings.ToLower(field)
	normalized = strings.ReplaceAll(normalized, "_", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	if strings.Contains(normalized, "secret") || strings.Contains(normalized, "masterkey") {
		return true
	}
	if !strings.Contains(normalized, "key") {
		return false
	}
	switch normalized {
	case "serverpub", "ephemeralpub", "signingpub", "publickey",
		"keykid", "keyepoch", "keyversion", "keyopcodes":
		return false
	default:
		return true
	}
}

type allowReplay struct{}

func (allowReplay) Reserve(context.Context, envelopev2.ReplayIdentity, []byte, uint64) (envelopev2.ReplayReservation, error) {
	return envelopev2.ReplayReservation{}, nil
}

func (allowReplay) Commit(context.Context, envelopev2.ReplayReservation) error   { return nil }
func (allowReplay) Rollback(context.Context, envelopev2.ReplayReservation) error { return nil }

func TestAppServerSessionProgramVerifiesWithDerivedKey(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/chat.js", []byte("hostLog('ok');"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newTestAppServer(t, master, dir, "card-1")
	clientPair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	verifyBody := map[string]any{
		"card_key":    "card-1",
		"device_id":   "device-1",
		"nonce":       "nonce-1",
		"build_id":    "build-1",
		"bind_server": "demo-server",
		"client_pub":  base64.RawURLEncoding.EncodeToString(clientPair.Public[:]),
	}
	raw, _ := json.Marshal(verifyBody)
	verifyReq := httptest.NewRequest(http.MethodPost, "/api/v4/verify", strings.NewReader(string(raw)))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyRec := httptest.NewRecorder()
	s.handleVerify(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body %s", verifyRec.Code, verifyRec.Body.String())
	}
	var issued struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	for _, requestBody := range []string{
		"{",
		`{}`,
		`{"session_id":"missing","device_id":"device-1","nonce":"n"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/program", strings.NewReader(requestBody))
		rec := httptest.NewRecorder()
		s.handleProgram(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatalf("invalid program request %q succeeded", requestBody)
		}
	}
	bindingReq := httptest.NewRequest(http.MethodPost, "/program", strings.NewReader(
		`{"session_id":"`+issued.SessionID+`","device_id":"other","build_id":"build-1","nonce":"n"}`))
	bindingRec := httptest.NewRecorder()
	s.handleProgram(bindingRec, bindingReq)
	if bindingRec.Code != http.StatusForbidden {
		t.Fatalf("program binding mismatch status = %d", bindingRec.Code)
	}
	s.mu.Lock()
	s.sessions[issued.SessionID].ExpiresAt = time.Now().Add(-time.Minute)
	s.mu.Unlock()
	expiredReq := httptest.NewRequest(http.MethodPost, "/program", strings.NewReader(
		`{"session_id":"`+issued.SessionID+`","device_id":"device-1","build_id":"build-1","nonce":"n"}`))
	expiredRec := httptest.NewRecorder()
	s.handleProgram(expiredRec, expiredReq)
	if expiredRec.Code != http.StatusUnauthorized {
		t.Fatalf("expired program session status = %d", expiredRec.Code)
	}
	s.mu.Lock()
	s.sessions[issued.SessionID].ExpiresAt = time.Now().Add(time.Minute)
	s.mu.Unlock()

	programBody := map[string]any{
		"session_id":  issued.SessionID,
		"script_name": "chat.js",
		"device_id":   "device-1",
		"build_id":    "build-1",
		"nonce":       "nonce-2",
		"caps":        []string{"general", "chat"},
	}
	raw, _ = json.Marshal(programBody)
	programReq := httptest.NewRequest(http.MethodPost, "/program", strings.NewReader(string(raw)))
	programReq.Header.Set("Content-Type", "application/json")
	programRec := httptest.NewRecorder()
	s.handleProgram(programRec, programReq)
	if programRec.Code != http.StatusOK {
		t.Fatalf("program status = %d, body %s", programRec.Code, programRec.Body.String())
	}
	var program struct {
		Envelope string `json:"envelope"`
	}
	if err := json.Unmarshal(programRec.Body.Bytes(), &program); err != nil {
		t.Fatal(err)
	}
	blob, err := base64.RawURLEncoding.DecodeString(program.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	sessionKey := append([]byte(nil), s.sessions[issued.SessionID].Key...)
	s.mu.RUnlock()
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{"app-signing": s.signer.PublicKey()},
		SigningScopes: map[string]envelopev2.SigningScope{
			"app-signing": {
				ComponentIDs: []string{"app"},
				ArtifactIDs:  []string{"chat.js"},
				EngineIDs:    []string{"goja/es"},
				PayloadKinds: []string{"script"},
			},
		},
		Resolver: sessionKeyResolver{key: sessionKey, epoch: 1},
		Replay:   allowReplay{},
	})
	vp, err := verifier.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatalf("VerifyAndOpen: %v", err)
	}
	if string(vp.Plaintext()) != "hostLog('ok');" {
		t.Fatalf("plaintext = %q", vp.Plaintext())
	}
}

func TestConstructionAndServeFailurePaths(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	got, err := loadMaster(base64.RawURLEncoding.EncodeToString(master))
	if err != nil || !bytes.Equal(got, master) {
		t.Fatalf("loadMaster = %x, %v", got, err)
	}
	if generated, err := loadMaster(""); err != nil || len(generated) != 32 {
		t.Fatalf("generated master = %d, %v", len(generated), err)
	}
	if _, err := loadMaster("!!!"); err == nil {
		t.Fatal("invalid master must fail")
	}
	if _, err := newAppServer([]byte("short"), ".", "card", "admin"); err == nil {
		t.Fatal("short master must fail")
	}
	s, err := newAppServer(master, t.TempDir(), "card-1,card-2", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.cards) != 2 || s.sessions == nil || s.programNonces == nil {
		t.Fatal("newAppServer dependencies are incomplete")
	}
	if rec := appRequest(t, s, http.MethodGet, "/pubkey", ""); rec.Code != http.StatusOK {
		t.Fatalf("/pubkey status = %d", rec.Code)
	}
	if rec := appRequest(t, s, http.MethodPost, "/report", `{"ok":true}`); rec.Code != http.StatusOK {
		t.Fatalf("/report status = %d", rec.Code)
	}

	t.Setenv("APP_MASTER", base64.RawURLEncoding.EncodeToString(master))
	if err := serve("127.0.0.1:-1", "", "", t.TempDir(), "card"); err == nil {
		t.Fatal("invalid listener must fail")
	}
	if err := serve("127.0.0.1:-1", "missing-cert", "missing-key", t.TempDir(), "card"); err == nil {
		t.Fatal("missing TLS files must fail")
	}
}

func TestVerifyAndProgramValidation(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	s := newTestAppServer(t, master, t.TempDir(), "card-1")

	req := httptest.NewRequest(http.MethodGet, "/api/v4/verify", nil)
	rec := httptest.NewRecorder()
	s.handleVerify(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET verify status = %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v4/verify", strings.NewReader("{"))
	rec = httptest.NewRecorder()
	s.handleVerify(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed verify status = %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v4/verify",
		strings.NewReader(`{"card_key":"missing","client_pub":"x"}`))
	rec = httptest.NewRecorder()
	s.handleVerify(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unknown card status = %d", rec.Code)
	}
	for key, card := range s.cards {
		card.Expiry = time.Now().Add(-time.Hour).Unix()
		s.cards[key] = card
	}
	pair, _ := session.NewEphemeralPair()
	body, _ := json.Marshal(map[string]any{
		"card_key": "card-1", "device_id": "device-1", "nonce": "n",
		"build_id": "build-1", "bind_server": "demo-server",
		"client_pub": base64.RawURLEncoding.EncodeToString(pair.Public[:]),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v4/verify", strings.NewReader(string(body)))
	rec = httptest.NewRecorder()
	s.handleVerify(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired card status = %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/program", nil)
	rec = httptest.NewRecorder()
	s.handleProgram(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET program status = %d", rec.Code)
	}
	for _, requestBody := range []string{
		"{",
		`{}`,
		`{"session_id":"missing","device_id":"device-1","nonce":"n"}`,
	} {
		req = httptest.NewRequest(http.MethodPost, "/program", strings.NewReader(requestBody))
		rec = httptest.NewRecorder()
		s.handleProgram(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatalf("invalid program request %q succeeded", requestBody)
		}
	}
}

func TestAppServerHelpersAndNonceCollision(t *testing.T) {
	if randomAdminToken() == "" || randomCard() == "" {
		t.Fatal("random identifiers must not be empty")
	}
	if redact("short") != "***" || redact("0123456789abcdef") != "0123456789ab***" {
		t.Fatal("redact output is incorrect")
	}
	if got := splitComma("a,,b,"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("splitComma = %v", got)
	}
	nonces := newMemNonceStore()
	id := envelopev2.ReplayIdentity{KeyKID: []byte("kid"), KeyEpoch: 1, SessionID: "sid"}
	if err := nonces.Reserve(context.Background(), id, []byte("nonce")); err != nil {
		t.Fatal(err)
	}
	if err := nonces.Reserve(context.Background(), id, []byte("nonce")); !errors.Is(err, envelopev2.ErrNonce) {
		t.Fatalf("duplicate nonce = %v", err)
	}
}

type sessionKeyResolver struct {
	key   []byte
	epoch uint64
}

func (r sessionKeyResolver) State(_ context.Context, _ []byte, epoch uint64) (envelopev2.KeyState, error) {
	if epoch != r.epoch {
		return 0, fmt.Errorf("epoch %d", epoch)
	}
	return envelopev2.KeyActive, nil
}

func (r sessionKeyResolver) Resolve(_ context.Context, _ []byte, epoch uint64) ([]byte, error) {
	if epoch != r.epoch {
		return nil, fmt.Errorf("epoch %d", epoch)
	}
	return append([]byte(nil), r.key...), nil
}
