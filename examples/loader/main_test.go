package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/runtime"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
	trustsigning "github.com/AsisYu/go-app/pkg/trust/signing"
)

const loaderTestProgram = "call greet loader\nlog loader integration\n"

type loaderFixture struct {
	rootPub  ed25519.PublicKey
	signPub  ed25519.PublicKey
	signPriv ed25519.PrivateKey
	server   *httptest.Server

	mu       sync.Mutex
	sessions map[string][]byte
	nonces   map[string]bool
	tamper   bool
	legacy   bool
	deleted  bool
}

func newLoaderFixture(t *testing.T) *loaderFixture {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &loaderFixture{
		rootPub:  rootPub,
		signPub:  signPub,
		signPriv: signPriv,
		sessions: make(map[string][]byte),
		nonces:   make(map[string]bool),
	}
	manifest := trust.SigningManifest{
		Version:    trust.SigningManifestVersion,
		Generation: 1,
		IssuedAt:   time.Now().Add(-time.Minute).Unix(),
		NotAfter:   time.Now().Add(time.Minute).Unix(),
		Kids: []trust.SigningManifestKid{{
			KID:       "signing-1",
			PublicKey: base64.RawURLEncoding.EncodeToString(signPub),
		}},
	}
	sig, err := trustsigning.SignManifest(rootPriv, manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Signature = base64.RawURLEncoding.EncodeToString(sig)

	mux := http.NewServeMux()
	mux.HandleFunc("/signing/keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"manifest": manifest})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]any{{
			"kid":   "session-program-v1",
			"epoch": 1,
			"state": "active",
		}}})
	})
	mux.HandleFunc("/issue", f.handleIssue)
	mux.HandleFunc("/program", f.handleProgram)
	mux.HandleFunc("/program/key", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "plaintext key delivery disabled"})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	t.Setenv("APP_TRUST_ROOT", base64.RawURLEncoding.EncodeToString(rootPub))
	t.Setenv("APP_TRUST_STATE", filepath.Join(t.TempDir(), "trust.json"))
	return f
}

func (f *loaderFixture) handleIssue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID  string `json:"device_id"`
		BuildID   string `json:"build_id"`
		ClientPub string `json:"client_pub"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	clientPub, err := base64.RawURLEncoding.DecodeString(req.ClientPub)
	if err != nil || len(clientPub) != session.PubKeyLen {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad client_pub"})
		return
	}
	serverPair, err := session.NewEphemeralPair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	shared, err := serverPair.DeriveShared(clientPub)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	salt := make([]byte, session.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	sid := lease.SubjectHash(req.DeviceID + req.ClientPub)
	keys, err := session.DeriveTranscriptKeys(shared, salt, session.Info{
		BuildID:     req.BuildID,
		ServerID:    "server-a",
		ComponentID: "app",
		SessionID:   sid,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	signer, err := lease.NewSignerFromKey("signing-1", f.signPriv)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	signed, err := signer.Issue(lease.Grant{
		BuildID:      req.BuildID,
		Subject:      lease.SubjectHash("demo-card-key"),
		DeviceID:     req.DeviceID,
		ServerID:     "server-a",
		Session:      sid,
		KeyVersion:   1,
		EphemeralPub: serverPair.Public[:],
		Salt:         salt,
		Capabilities: []string{"general", "chat"},
	}, time.Now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	f.mu.Lock()
	f.sessions[sid] = append([]byte(nil), keys.Enc...)
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"lease":      signed,
		"server_pub": base64.RawURLEncoding.EncodeToString(serverPair.Public[:]),
		"session_id": sid,
	})
}

func (f *loaderFixture) handleProgram(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID string   `json:"session_id"`
		DeviceID  string   `json:"device_id"`
		BuildID   string   `json:"build_id"`
		Nonce     string   `json:"nonce"`
		Caps      []string `json:"caps"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if f.legacy {
		writeJSON(w, http.StatusOK, map[string]any{
			"payload":   base64.RawURLEncoding.EncodeToString([]byte("legacy cipher")),
			"signature": base64.RawURLEncoding.EncodeToString([]byte("legacy signature")),
			"key_ref":   "program/main",
		})
		return
	}
	if f.deleted {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	f.mu.Lock()
	key := append([]byte(nil), f.sessions[req.SessionID]...)
	f.mu.Unlock()
	if len(key) != envelopev2.KeyLen {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown session"})
		return
	}
	now := time.Now()
	sealer, err := envelopev2.NewSealer(f.signPriv, key)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	sealer = sealer.WithNonceStore(f)
	capsDigest := sha256String(req.Caps)
	blob, err := sealer.Seal(r.Context(), []byte(loaderTestProgram), envelopev2.Context{
		SigningKID:   []byte("signing-1"),
		KeyKID:       []byte("session-program-v1"),
		KeyEpoch:     1,
		BuildID:      req.BuildID,
		ServerID:     "server-a",
		ComponentID:  "program",
		ArtifactID:   "main",
		SessionID:    req.SessionID,
		DeviceIDHash: []byte(lease.SubjectHash(req.DeviceID)),
		IssuedAt:     uint64(now.Unix()),
		NotAfter:     uint64(now.Add(time.Minute).Unix()),
		Seq:          1,
		PayloadKind:  "script",
		EngineID:     "goja/es",
		VMOpcodes:    1,
		CapsDigest:   capsDigest,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if f.tamper {
		blob[len(blob)-1] ^= 0xff
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"envelope": base64.RawURLEncoding.EncodeToString(blob),
	})
}

func (f *loaderFixture) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := id.SessionID + "/" + string(nonce)
	if f.nonces[key] {
		return envelopev2.ErrNonce
	}
	f.nonces[key] = true
	return nil
}

func runLoaderFixture(t *testing.T, f *loaderFixture) error {
	t.Helper()
	return run(loaderOptions{
		server:     f.server.URL,
		device:     "device-1",
		build:      "build-1",
		engineName: "fake",
		timeout:    time.Second,
	})
}

func TestLoaderExecutesServerEnvelopeFromIssuedSession(t *testing.T) {
	f := newLoaderFixture(t)
	if err := runLoaderFixture(t, f); err != nil {
		t.Fatalf("server issue -> envelope verify -> runtime execute: %v", err)
	}
}

func TestLoaderRejectsTamperedEnvelopeBeforeExecution(t *testing.T) {
	f := newLoaderFixture(t)
	f.tamper = true
	if err := runLoaderFixture(t, f); err == nil {
		t.Fatal("tampered envelope must block execution")
	}
}

func TestLoaderRejectsLegacyPayloadOnlyResponse(t *testing.T) {
	f := newLoaderFixture(t)
	f.legacy = true
	if err := runLoaderFixture(t, f); err == nil {
		t.Fatal("legacy payload fields must not drive execution")
	}
}

func TestLoaderRejectsDeletedEnvelope(t *testing.T) {
	f := newLoaderFixture(t)
	f.deleted = true
	if err := runLoaderFixture(t, f); err == nil {
		t.Fatal("missing envelope must block execution")
	}
}

func TestParseTrustRootValidation(t *testing.T) {
	if _, err := parseTrustRoot(""); err == nil {
		t.Fatal("empty root must fail")
	}
	if _, err := parseTrustRoot("!!!"); err == nil {
		t.Fatal("invalid base64 root must fail")
	}
	if _, err := parseTrustRoot(base64.RawURLEncoding.EncodeToString([]byte{1})); err == nil {
		t.Fatal("short root must fail")
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parseTrustRoot(base64.RawURLEncoding.EncodeToString(pub)); err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("valid root = %x, %v", got, err)
	}
}

func TestLoaderManifestStatePath(t *testing.T) {
	t.Setenv("APP_TRUST_STATE", "/tmp/loader-state.json")
	root := make(ed25519.PublicKey, ed25519.PublicKeySize)
	if got, err := loaderManifestStatePath(root); err != nil || got != "/tmp/loader-state.json" {
		t.Fatalf("state path = %q, %v", got, err)
	}
	t.Setenv("APP_TRUST_STATE", "")
	if got, err := loaderManifestStatePath(root); err != nil || !strings.Contains(got, "trust-") {
		t.Fatalf("default state path = %q, %v", got, err)
	}
}

func TestFetchActiveKeyVersionValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]any{
			{"epoch": 1, "state": "decrypt-only"},
			{"epoch": 2, "state": "active"},
		}})
	}))
	defer srv.Close()
	if got, err := fetchActiveKeyVersion(context.Background(), srv.URL); err != nil || got != 2 {
		t.Fatalf("active version = %d, %v", got, err)
	}

	noActive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]any{{"epoch": 1, "state": "revoked"}}})
	}))
	defer noActive.Close()
	if _, err := fetchActiveKeyVersion(context.Background(), noActive.URL); err == nil {
		t.Fatal("missing active key must fail")
	}

	badStatus := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer badStatus.Close()
	if _, err := fetchActiveKeyVersion(context.Background(), badStatus.URL); err == nil {
		t.Fatal("non-200 key metadata must fail")
	}

	overflow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"epoch":18446744073709551615,"state":"active"}]}`))
	}))
	defer overflow.Close()
	if _, err := fetchActiveKeyVersion(context.Background(), overflow.URL); err == nil {
		t.Fatal("overflowing active epoch must fail")
	}
}

func TestFetchResponseValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/issue":
			writeJSON(w, http.StatusOK, map[string]any{})
		case "/program":
			writeJSON(w, http.StatusOK, map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if _, err := issueSession(context.Background(), srv.URL, map[string]any{}); err == nil {
		t.Fatal("incomplete issue response must fail")
	}
	if _, err := fetchProgram(context.Background(), srv.URL, "sid", "device", "build", "nonce"); err == nil {
		t.Fatal("missing envelope must fail")
	}
}

func TestLoadAndFetchRejectMalformedResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/program":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"envelope": base64.RawURLEncoding.EncodeToString([]byte("not-envelope-v2")),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if _, err := fetchProgram(context.Background(), srv.URL, "sid", "device", "build", "nonce"); err == nil {
		t.Fatal("non-envelope bytes must fail")
	}

	badProgram := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"envelope": "!!!"})
	}))
	defer badProgram.Close()
	if _, err := fetchProgram(context.Background(), badProgram.URL, "sid", "device", "build", "nonce"); err == nil {
		t.Fatal("bad envelope encoding must fail")
	}

	t.Setenv("APP_TRUST_ROOT", "")
	if err := run(loaderOptions{server: srv.URL}); err == nil {
		t.Fatal("run without a pinned root must fail")
	}
}

func TestFetchSigningKeysRejectsInvalidManifest(t *testing.T) {
	root, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"manifest": trust.SigningManifest{}})
	}))
	defer srv.Close()
	t.Setenv("APP_TRUST_STATE", filepath.Join(t.TempDir(), "trust.json"))
	if _, _, err := fetchSigningKeys(srv.URL, root); err == nil {
		t.Fatal("invalid manifest must fail")
	}
}

func TestHostBridgeAndResolvers(t *testing.T) {
	h := &hostBridge{}
	if got, err := h.Call("greet", []runtime.Value{runtime.String("codex")}); err != nil || got.Str != "hello, codex" {
		t.Fatalf("greet = %+v, %v", got, err)
	}
	if got, err := h.Call("greet", nil); err != nil || got.Str != "hello" {
		t.Fatalf("default greet = %+v, %v", got, err)
	}
	if got, err := h.Call("sum", []runtime.Value{runtime.Int(1), runtime.Int(2)}); err != nil || got.Int != 3 {
		t.Fatalf("sum = %+v, %v", got, err)
	}
	if _, err := h.Call("sum", []runtime.Value{runtime.String("bad")}); err == nil {
		t.Fatal("sum type mismatch must fail")
	}
	if _, err := h.Call("missing", nil); err == nil {
		t.Fatal("unknown host capability must fail")
	}
	h.Log("info", "line\x00one")
	if h.Now().IsZero() || h.callCount() != 5 || len(h.logs) != 1 || strings.Contains(h.logs[0].msg, "\x00") {
		t.Fatal("host bridge state or sanitization is incomplete")
	}

	key := make([]byte, envelopev2.KeyLen)
	resolver := &sessionKeyResolver{key: key, epoch: 3}
	if _, err := resolver.State(context.Background(), nil, 2); err == nil {
		t.Fatal("wrong epoch state must fail")
	}
	if st, err := resolver.State(context.Background(), nil, 3); err != nil || st != envelopev2.KeyActive {
		t.Fatalf("state = %v, %v", st, err)
	}
	if _, err := resolver.Resolve(context.Background(), nil, 2); err == nil {
		t.Fatal("wrong epoch resolve must fail")
	}
	if got, err := resolver.Resolve(context.Background(), nil, 3); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("resolve = %x, %v", got, err)
	}
	if _, err := (&sessionKeyResolver{key: []byte("short"), epoch: 3}).Resolve(context.Background(), nil, 3); err == nil {
		t.Fatal("short session key must fail")
	}
}

func TestReplayStoreFailureAndCommitPaths(t *testing.T) {
	replay := newMemReplay()
	id := envelopev2.ReplayIdentity{KeyKID: []byte("kid"), KeyEpoch: 1, SessionID: "sid"}
	nonce := []byte("nonce")
	reservation, err := replay.Reserve(context.Background(), id, nonce, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Reserve(context.Background(), id, nonce, 2); err == nil {
		t.Fatal("duplicate nonce must fail")
	}
	if err := replay.Commit(context.Background(), reservation); err != nil {
		t.Fatal(err)
	}
	if err := replay.Rollback(context.Background(), reservation); err != nil {
		t.Fatal(err)
	}
}

func sha256String(values []string) []byte {
	sum := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return sum[:]
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
