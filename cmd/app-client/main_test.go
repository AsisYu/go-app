package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/lease"
	apprt "github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
	"github.com/AsisYu/go-app/pkg/session"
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

func TestVerifyCardDerivesKeyFromSignedSessionLease(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientPair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	serverPair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	clientPub := base64.RawURLEncoding.EncodeToString(clientPair.Public[:])
	sid := lease.SubjectHash("device-1" + clientPub)
	salt := make([]byte, session.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	shared, err := serverPair.DeriveShared(clientPair.Public[:])
	if err != nil {
		t.Fatal(err)
	}
	want, err := session.DeriveTranscriptKeys(shared, salt, session.Info{
		BuildID:     buildID,
		ServerID:    "demo-server",
		ComponentID: "app",
		SessionID:   sid,
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := lease.NewSignerFromKey("app-signing", priv)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Issue(lease.Grant{
		BuildID:      buildID,
		Subject:      lease.SubjectHash("card-1"),
		DeviceID:     "device-1",
		ServerID:     "demo-server",
		Session:      sid,
		KeyVersion:   1,
		EphemeralPub: serverPair.Public[:],
		Salt:         salt,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lease":      signed,
			"server_pub": base64.RawURLEncoding.EncodeToString(serverPair.Public[:]),
			"session_id": sid,
		})
	}))
	defer srv.Close()

	got, err := verifyCard(context.Background(), srv.URL, "card-1", "device-1", pub, clientPair)
	if err != nil {
		t.Fatal(err)
	}
	if got.SessionID != sid || string(got.decryptKey) != string(want.Enc) {
		t.Fatal("verifyCard did not derive the session key from the verified lease")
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
		SigningKID:   []byte("app-signing"),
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
		VerifyKeys: map[string]ed25519.PublicKey{"app-signing": pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			"app-signing": {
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

type appClientTestServer struct {
	mu       sync.Mutex
	pub      ed25519.PublicKey
	priv     ed25519.PrivateKey
	sessions map[string][]byte
	nonces   map[string]bool
}

func (s *appClientTestServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/pubkey":
		writeAppJSON(w, http.StatusOK, map[string]any{
			"public_key": base64.RawURLEncoding.EncodeToString(s.pub),
		})
	case "/api/v4/verify":
		var req struct {
			CardKey    string `json:"card_key"`
			DeviceID   string `json:"device_id"`
			BuildID    string `json:"build_id"`
			BindServer string `json:"bind_server"`
			ClientPub  string `json:"client_pub"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeAppJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		clientPub, err := base64.RawURLEncoding.DecodeString(req.ClientPub)
		if err != nil || len(clientPub) != session.PubKeyLen {
			writeAppJSON(w, http.StatusBadRequest, map[string]string{"error": "bad client_pub"})
			return
		}
		serverPair, err := session.NewEphemeralPair()
		if err != nil {
			writeAppJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		shared, err := serverPair.DeriveShared(clientPub)
		if err != nil {
			writeAppJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		salt := make([]byte, session.SaltLen)
		if _, err := rand.Read(salt); err != nil {
			writeAppJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		sid := lease.SubjectHash(req.DeviceID + req.ClientPub)
		keys, err := session.DeriveTranscriptKeys(shared, salt, session.Info{
			BuildID: req.BuildID, ServerID: req.BindServer, ComponentID: "app", SessionID: sid,
		})
		if err != nil {
			writeAppJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		signer, err := lease.NewSignerFromKey("app-signing", s.priv)
		if err != nil {
			writeAppJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		signed, err := signer.Issue(lease.Grant{
			BuildID: req.BuildID, Subject: lease.SubjectHash(req.CardKey),
			DeviceID: req.DeviceID, ServerID: req.BindServer, Session: sid,
			KeyVersion: 1, EphemeralPub: serverPair.Public[:], Salt: salt,
		}, time.Now())
		if err != nil {
			writeAppJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.mu.Lock()
		s.sessions[sid] = append([]byte(nil), keys.Enc...)
		s.mu.Unlock()
		writeAppJSON(w, http.StatusOK, map[string]any{
			"lease": signed, "server_pub": base64.RawURLEncoding.EncodeToString(serverPair.Public[:]),
			"session_id": sid,
		})
	case "/program":
		var req struct {
			SessionID string   `json:"session_id"`
			DeviceID  string   `json:"device_id"`
			BuildID   string   `json:"build_id"`
			Script    string   `json:"script_name"`
			Caps      []string `json:"caps"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeAppJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.mu.Lock()
		key := append([]byte(nil), s.sessions[req.SessionID]...)
		s.mu.Unlock()
		if len(key) != envelopev2.KeyLen {
			writeAppJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown session"})
			return
		}
		script, err := os.ReadFile("../../examples/app/script/chat.js")
		if err != nil {
			writeAppJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		now := time.Now()
		sealer, err := envelopev2.NewSealer(s.priv, key)
		if err != nil {
			writeAppJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		sealer = sealer.WithNonceStore(s)
		caps := sha256SumJSON(strings.Join(req.Caps, "\x00"))
		blob, err := sealer.Seal(r.Context(), script, envelopev2.Context{
			SigningKID: []byte("app-signing"), KeyKID: []byte("session-program-v1"), KeyEpoch: 1,
			BuildID: req.BuildID, ServerID: "demo-server", ComponentID: "app", ArtifactID: "chat.js",
			SessionID: req.SessionID, DeviceIDHash: []byte(lease.SubjectHash(req.DeviceID)),
			IssuedAt: uint64(now.Unix()), NotAfter: uint64(now.Add(time.Minute).Unix()), Seq: 1,
			PayloadKind: "script", EngineID: "goja/es", VMOpcodes: 1, CapsDigest: caps,
		})
		if err != nil {
			writeAppJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeAppJSON(w, http.StatusOK, map[string]any{
			"envelope": base64.RawURLEncoding.EncodeToString(blob),
		})
	case "/report":
		writeAppJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

func (s *appClientTestServer) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := id.SessionID + "/" + string(nonce)
	if s.nonces[key] {
		return envelopev2.ErrNonce
	}
	s.nonces[key] = true
	return nil
}

func TestRunClientEndToEnd(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler := &appClientTestServer{pub: pub, priv: priv, sessions: map[string][]byte{}, nonces: map[string]bool{}}
	srv := httptest.NewServer(handler)
	defer srv.Close()
	t.Setenv("APP_TRUST_ROOT", base64.RawURLEncoding.EncodeToString(pub))
	err = runClient(context.Background(), clientOptions{
		server: srv.URL, card: "card-1", device: "device-1", script: "chat.js",
	})
	if err != nil {
		t.Fatalf("runClient: %v", err)
	}
}

func TestRunClientFailures(t *testing.T) {
	t.Setenv("APP_TRUST_ROOT", "")
	if err := runClient(context.Background(), clientOptions{server: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("missing trust root must fail")
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeAppJSON(w, http.StatusOK, map[string]any{
			"public_key": base64.RawURLEncoding.EncodeToString(other),
		})
	}))
	defer srv.Close()
	t.Setenv("APP_TRUST_ROOT", base64.RawURLEncoding.EncodeToString(pub))
	if err := runClient(context.Background(), clientOptions{
		server: srv.URL, card: "card-1", device: "device-1",
	}); err == nil {
		t.Fatal("mismatched server public key must fail")
	}
}

func TestRunMainVersionAndMissingCard(t *testing.T) {
	if code := runMain([]string{"-version"}); code != 0 {
		t.Fatalf("version exit = %d", code)
	}
	t.Setenv("APP_CARD", "")
	if code := runMain(nil); code != 2 {
		t.Fatalf("missing card exit = %d, want 2", code)
	}
	if code := runMain([]string{"-unknown"}); code != 2 {
		t.Fatalf("bad flag exit = %d, want 2", code)
	}
}

func TestHostCapabilitiesAndReplay(t *testing.T) {
	h := newHost(nil)
	if h.Now().IsZero() {
		t.Fatal("host Now is zero")
	}
	tests := []struct {
		name string
		args []apprt.Value
		want apprt.Value
	}{
		{"get_session", nil, apprt.String("TestPlayer")},
		{"chat_cooldown_seconds", nil, apprt.Int(5)},
		{"chat_cooldown_remaining", nil, apprt.Int(3)},
		{"send_chat", []apprt.Value{apprt.String("hello")}, apprt.String("已发送: hello")},
		{"scan_region", []apprt.Value{apprt.Int(3)}, apprt.Int(7)},
		{"scan_region_ms", nil, apprt.Int(12)},
		{"report", []apprt.Value{apprt.Bool(true), apprt.Bool(true), apprt.Int(7)}, apprt.Bool(true)},
	}
	for _, tc := range tests {
		got, err := h.Call(tc.name, tc.args)
		if err != nil || got != tc.want {
			t.Fatalf("%s = %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
	if _, err := h.Call("send_chat", []apprt.Value{apprt.Int(1)}); err == nil {
		t.Fatal("send_chat type mismatch must fail")
	}
	if _, err := h.Call("scan_region", []apprt.Value{apprt.String("bad")}); err == nil {
		t.Fatal("scan_region type mismatch must fail")
	}
	if _, err := h.Call("missing", nil); err == nil {
		t.Fatal("unknown capability must fail")
	}

	replay := newMemReplay()
	id := envelopev2.ReplayIdentity{KeyKID: []byte("kid"), KeyEpoch: 1, SessionID: "sid"}
	reservation, err := replay.Reserve(context.Background(), id, []byte("nonce"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Reserve(context.Background(), id, []byte("nonce"), 2); err == nil {
		t.Fatal("duplicate replay nonce must fail")
	}
	if err := replay.Commit(context.Background(), reservation); err != nil {
		t.Fatal(err)
	}
	if err := replay.Rollback(context.Background(), reservation); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPHelpersAndFormatting(t *testing.T) {
	if got := hex.EncodeToString(sha256Sum([]byte("abc"))); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256Sum = %s", got)
	}
	if machineID() == "" {
		t.Fatal("machineID is empty")
	}
	if redact("short") != "***" || redact("0123456789abcdef") != "0123456789***" {
		t.Fatal("redact output is incorrect")
	}
	if shorten("short", 8) != "short" || shorten("0123456789", 4) != "0123..." {
		t.Fatal("shorten output is incorrect")
	}
	if pad("a", 3) != "a  " || sanitize("a\nb", 10) != "ab" {
		t.Fatal("pad or sanitize output is incorrect")
	}
	if nonce() == "" {
		t.Fatal("nonce is empty")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad-status":
			http.Error(w, "denied", http.StatusForbidden)
		case "/bad-json":
			_, _ = w.Write([]byte("{"))
		default:
			writeAppJSON(w, http.StatusOK, map[string]any{"ok": true})
		}
	}))
	defer srv.Close()
	var out map[string]any
	if err := getJSON(context.Background(), srv.URL+"/bad-status", &out); err == nil {
		t.Fatal("getJSON non-200 must fail")
	}
	if err := getJSON(context.Background(), srv.URL+"/bad-json", &out); err == nil {
		t.Fatal("getJSON malformed JSON must fail")
	}
	if err := postJSON(context.Background(), srv.URL+"/bad-status", map[string]any{}, &out); err == nil {
		t.Fatal("postJSON non-200 must fail")
	}
	if err := postJSON(context.Background(), srv.URL+"/bad-json", map[string]any{}, &out); err == nil {
		t.Fatal("postJSON malformed JSON must fail")
	}
}

func TestVerifyCardRejections(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientPair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	responses := []map[string]any{
		{},
		{
			"lease":      lease.Signed{Payload: "!!!", Signature: "!!!"},
			"server_pub": base64.RawURLEncoding.EncodeToString(make([]byte, session.PubKeyLen)),
			"session_id": "sid",
		},
		{
			"lease":      lease.Signed{Payload: "payload", Signature: "signature"},
			"server_pub": "???",
			"session_id": "sid",
		},
	}
	for i, response := range responses {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeAppJSON(w, http.StatusOK, response)
		}))
		if _, err := verifyCard(context.Background(), srv.URL, "card", "device", pub, clientPair); err == nil {
			srv.Close()
			t.Fatalf("invalid verify response %d was accepted", i)
		}
		srv.Close()
	}
}

func TestAdditionalClientBranches(t *testing.T) {
	shortResolver := &leaseKeyResolver{key: []byte("short")}
	if _, err := shortResolver.Resolve(context.Background(), nil, 1); err == nil {
		t.Fatal("short lease key must fail")
	}
	h := newHost(nil)
	if _, err := h.Call("greet", make([]apprt.Value, apprt.MaxHostArgs+1)); !strings.Contains(err.Error(), "limit") {
		t.Fatalf("host arg limit error = %v", err)
	}
	if got, err := h.Call("report", nil); err != nil || !got.Bool {
		t.Fatalf("empty report = %+v, %v", got, err)
	}

	emptyPubKey := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeAppJSON(w, http.StatusOK, map[string]any{})
	}))
	defer emptyPubKey.Close()
	if _, err := fetchPubKey(context.Background(), emptyPubKey.URL); err == nil {
		t.Fatal("empty public key response must fail")
	}
	pinned, _, _ := ed25519.GenerateKey(rand.Reader)
	invalidPubKey := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeAppJSON(w, http.StatusOK, map[string]any{"public_key": "!!!"})
	}))
	defer invalidPubKey.Close()
	if err := checkServerPubKey(context.Background(), invalidPubKey.URL, pinned); err == nil {
		t.Fatal("invalid server public key encoding must fail")
	}
}

func writeAppJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func sha256SumJSON(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
