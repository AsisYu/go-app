package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/envelope"
	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
)

const testAdminToken = "test-admin-token"

func newTestServer(t *testing.T) *server {
	t.Helper()

	seed, err := lease.RandomSeed()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := lease.NewSigner(seed)
	if err != nil {
		t.Fatal(err)
	}

	ks := keystore.NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate(encryptionKID, 1, now, 0); err != nil {
		t.Fatal(err)
	}
	active, err := ks.Active(encryptionKID, now)
	if err != nil {
		t.Fatal(err)
	}

	signingStore := keystore.NewSigningStore()
	if _, err := signingStore.Generate(signingKID); err != nil {
		t.Fatal(err)
	}

	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	// 重置包级下发记录，避免多个测试之间串扰。
	storedPrograms = sync.Map{}

	s := &server{
		signer:        signer,
		keys:          ks,
		signing:       signingStore,
		rootPriv:      rootPriv,
		rootPub:       rootPub,
		programNonces: newEnvelopeNonceStore(),
		adminToken:    testAdminToken,
		activeKey:     active,
		sessions:      make(map[string]*sessionState),
		bindings:      make(map[string]string),
	}
	s.programSealer, err = s.newProgramSealer(active.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func doRequest(t *testing.T, s *server, path string, body any, admin bool) *httptest.ResponseRecorder {
	t.Helper()

	method := http.MethodGet
	var rdr *strings.Reader
	if body != nil {
		method = http.MethodPost
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = strings.NewReader(string(b))
	} else {
		rdr = strings.NewReader("")
	}

	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if admin {
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
	}
	rec := httptest.NewRecorder()

	switch path {
	case "/pubkey":
		s.handlePubKey(rec, req)
	case "/keys":
		s.handleKeys(rec, req)
	case "/issue":
		s.handleIssue(rec, req)
	case "/bundle":
		s.handleBundle(rec, req)
	case "/program":
		s.handleProgram(rec, req)
	case "/program/key":
		s.handleProgramKey(rec, req)
	case "/rotate":
		s.handleRotate(rec, req)
	case "/signing/rotate":
		s.handleSigningRotate(rec, req)
	case "/signing/revoke":
		s.handleSigningRevoke(rec, req)
	case "/signing/keys":
		s.handleSigningKeys(rec, req)
	case "/trust/root":
		s.handleTrustRoot(rec, req)
	default:
		t.Fatalf("unhandled test path %s", path)
	}
	return rec
}

func TestDiscoveryIssueAndBundle(t *testing.T) {
	s := newTestServer(t)

	pubKey := doJSON(t, s, "/pubkey", nil, false)["public_key"].(string)
	if pubKey == "" {
		t.Fatal("missing public key")
	}
	keys := doJSON(t, s, "/keys", nil, false)["keys"]
	if keys == nil {
		t.Fatal("missing key metadata")
	}

	clientPair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	issue := doJSON(t, s, "/issue", map[string]any{
		"subject":        "demo-card-key",
		"device_id":      "device-1",
		"bind_server":    "server-a",
		"build_id":       "build-1",
		"client_version": "1.0",
		"client_pub":     base64.RawURLEncoding.EncodeToString(clientPair.Public[:]),
		"capabilities":   []string{"general"},
	}, false)
	sid, _ := issue["session_id"].(string)
	if sid == "" {
		t.Fatalf("missing session id: %v", issue)
	}

	bundle := doJSON(t, s, "/bundle", map[string]any{"session_id": sid}, false)
	wire, _ := bundle["envelope"].(string)
	if wire == "" {
		t.Fatalf("missing bundle envelope: %v", bundle)
	}
	s.mu.RLock()
	st := s.sessions[sid]
	s.mu.RUnlock()
	opener, err := envelope.NewOpener(st.SessionKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := opener.OpenString(wire, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("empty decrypted bundle")
	}
}

func TestNewDemoServerAndRoutes(t *testing.T) {
	s, err := newDemoServer(testAdminToken)
	if err != nil {
		t.Fatal(err)
	}
	if s.signer == nil || s.programSealer == nil || s.programNonces == nil {
		t.Fatal("demo server dependencies are not wired")
	}
	req := httptest.NewRequest(http.MethodGet, "/keys", nil)
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /keys status = %d", rec.Code)
	}
}

func TestBoundServerIsAuthoritative(t *testing.T) {
	s := newTestServer(t)
	got, err := s.resolveBoundServer("subject-1", "server-a")
	if err != nil || got != "server-a" {
		t.Fatalf("first binding = %q, %v", got, err)
	}
	if got, err := s.resolveBoundServer("subject-1", "server-a"); err != nil || got != "server-a" {
		t.Fatalf("repeat binding = %q, %v", got, err)
	}
	if _, err := s.resolveBoundServer("subject-1", "server-b"); !errors.Is(err, lease.ErrBindMismatch) {
		t.Fatalf("conflicting binding: got %v, want ErrBindMismatch", err)
	}
}

func TestIssueRejections(t *testing.T) {
	s := newTestServer(t)
	tests := []struct {
		name string
		body string
		code int
	}{
		{"method", "", http.StatusMethodNotAllowed},
		{"malformed", "{", http.StatusBadRequest},
		{"missing fields", `{}`, http.StatusBadRequest},
		{"invalid client pub", `{"subject":"s","device_id":"d","client_pub":"!!!"}`, http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			method := http.MethodPost
			if tc.name == "method" {
				method = http.MethodGet
			}
			rec := invokeRaw(t, s, method, "/issue", tc.body, false)
			if rec.Code != tc.code {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tc.code, rec.Body.String())
			}
		})
	}
}

func TestBundleRejections(t *testing.T) {
	s := newTestServer(t)
	if rec := invokeRaw(t, s, http.MethodGet, "/bundle", "", false); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/bundle", "{", false); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/bundle", `{"session_id":"missing"}`, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown session status = %d", rec.Code)
	}

	s.mu.Lock()
	s.sessions["expired"] = &sessionState{ExpiresAt: time.Now().Add(-time.Minute)}
	s.mu.Unlock()
	if rec := invokeRaw(t, s, http.MethodPost, "/bundle", `{"session_id":"expired"}`, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired session status = %d", rec.Code)
	}
}

func TestProgramRejections(t *testing.T) {
	s := newTestServer(t)
	if rec := invokeRaw(t, s, http.MethodGet, "/program", "", false); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/program", "{", false); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/program", `{}`, false); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing fields status = %d", rec.Code)
	}

	doJSON(t, s, "/signing/revoke", map[string]any{"kid": signingKID}, true)
	if rec := invokeRaw(t, s, http.MethodPost, "/program", `{"device_id":"d","nonce":"n"}`, false); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("revoked signer status = %d", rec.Code)
	}
}

func TestProgramKeyRejections(t *testing.T) {
	s := newTestServer(t)
	if rec := invokeRaw(t, s, http.MethodGet, "/program/key", "", false); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/program/key", "{", false); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/program/key", `{"key_ref":"missing"}`, false); rec.Code != http.StatusForbidden {
		t.Fatalf("unissued payload status = %d", rec.Code)
	}
}

func TestSigningRevokeRejections(t *testing.T) {
	s := newTestServer(t)
	if rec := invokeRaw(t, s, http.MethodGet, "/signing/revoke", "", true); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/signing/revoke", "{", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/signing/revoke", `{}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing kid status = %d", rec.Code)
	}
	if rec := invokeRaw(t, s, http.MethodPost, "/signing/revoke", `{"kid":"missing"}`, true); rec.Code != http.StatusInternalServerError {
		t.Fatalf("unknown kid status = %d", rec.Code)
	}
}

func TestDiscoveryAndSealerFailureBranches(t *testing.T) {
	s := newTestServer(t)
	noStore := &server{signing: s.signing, programNonces: nil}
	if _, err := noStore.newProgramSealer(s.activeKey.Key[:]); err == nil {
		t.Fatal("sealer without a shared nonce store must fail")
	}
	doJSON(t, s, "/signing/revoke", map[string]any{"kid": signingKID}, true)
	if rec := doRequest(t, s, "/pubkey", nil, false); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("pubkey without active signer status = %d", rec.Code)
	}
	if rec := doRequest(t, s, "/signing/keys", nil, false); rec.Code != http.StatusOK {
		t.Fatalf("signing keys status = %d", rec.Code)
	}
	if _, err := s.newProgramSealer(s.activeKey.Key[:]); err == nil {
		t.Fatal("sealer without an active signing key must fail")
	}
	if token := randomAdminToken(); token == "" {
		t.Fatal("random admin token must not be empty")
	}
}

func TestRotateFailsIfProgramSealerCannotBeRebuilt(t *testing.T) {
	s := newTestServer(t)
	doJSON(t, s, "/signing/revoke", map[string]any{"kid": signingKID}, true)
	rec := doRequest(t, s, "/rotate", nil, true)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("rotate without signing key status = %d, want 500", rec.Code)
	}
}

func doJSON(t *testing.T, s *server, path string, body any, admin bool) map[string]any {
	t.Helper()
	rec := doRequest(t, s, path, body, admin)
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s response: %v (body %q)", path, err, rec.Body.String())
		}
	}
	return out
}

func invokeRaw(t *testing.T, s *server, method, path, body string, admin bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if admin {
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
	}
	rec := httptest.NewRecorder()
	switch path {
	case "/issue":
		s.handleIssue(rec, req)
	case "/bundle":
		s.handleBundle(rec, req)
	case "/program":
		s.handleProgram(rec, req)
	case "/program/key":
		s.handleProgramKey(rec, req)
	case "/signing/revoke":
		s.handleSigningRevoke(rec, req)
	default:
		t.Fatalf("unhandled raw path %s", path)
	}
	return rec
}

// trustedSigningKeys walks the demo's root + root-signed-kid endpoints through
// pkg/trust, returning the verified kid -> public key map.  This is exactly the
// client-side trust bootstrap the demo is meant to exercise.
func trustedSigningKeys(t *testing.T, s *server) map[string]ed25519.PublicKey {
	t.Helper()

	rootB64, _ := doJSON(t, s, "/trust/root", nil, false)["root"].(string)
	rootRaw, err := base64.RawURLEncoding.DecodeString(rootB64)
	if err != nil {
		t.Fatal(err)
	}

	st := trust.NewSigningTrust()
	if err := st.PinRoot(ed25519.PublicKey(rootRaw)); err != nil {
		t.Fatal(err)
	}

	kids, _ := doJSON(t, s, "/signing/keys", nil, false)["signed_kids"].([]any)
	for _, k := range kids {
		m := k.(map[string]any)
		pubRaw, _ := base64.RawURLEncoding.DecodeString(m["public_key"].(string))
		sigRaw, _ := base64.RawURLEncoding.DecodeString(m["root_signature"].(string))
		if err := st.AddSignedKid(trust.SignedKid{
			KID:           m["kid"].(string),
			PublicKey:     ed25519.PublicKey(pubRaw),
			RootSignature: sigRaw,
		}); err != nil {
			t.Fatalf("AddSignedKid(%v): %v", m["kid"], err)
		}
	}
	keys, err := st.VerifyKeys()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestProgramKeyDeliversSignedKeyLeaseAndBindsEpoch(t *testing.T) {
	s := newTestServer(t)

	// 下发第一个程序，绑定到 epoch 1。
	issue := doJSON(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-1",
		"caps":      []string{"general"},
	}, false)
	if issue["key_kid"] != encryptionKID {
		t.Fatalf("key_kid = %v, want %s", issue["key_kid"], encryptionKID)
	}
	if issue["key_epoch"] != float64(1) {
		t.Fatalf("key_epoch = %v, want 1", issue["key_epoch"])
	}
	payload, _ := issue["payload"].(string)
	keyRef, _ := issue["key_ref"].(string)
	if payload == "" || keyRef == "" {
		t.Fatalf("missing payload/key_ref in issue response: %v", issue)
	}
	envelopeText, _ := issue["envelope"].(string)
	envelopeBytes, err := base64.RawURLEncoding.DecodeString(envelopeText)
	if err != nil || !bytes.HasPrefix(envelopeBytes, []byte(envelopev2.Magic)) {
		t.Fatalf("missing envelope/v2 program artifact: %v", err)
	}

	// /program/key 的响应顶层不得出现密钥本体；密钥只能出现在已签名租约里。
	keyResp := doJSON(t, s, "/program/key", map[string]any{
		"key_ref":   keyRef,
		"payload":   payload,
		"device_id": "device-1",
		"build_id":  "build-1",
	}, false)
	if v, ok := keyResp["key"]; ok {
		t.Fatalf("/program/key must not return key material, got %v", v)
	}
	if keyResp["key_kid"] != encryptionKID {
		t.Fatalf("key_kid = %v, want %s", keyResp["key_kid"], encryptionKID)
	}
	if keyResp["key_epoch"] != float64(1) {
		t.Fatalf("key_epoch = %v, want 1", keyResp["key_epoch"])
	}
	key := verifyProgramKeyLease(t, s, keyResp)
	wantKey, err := s.keys.Open(encryptionKID, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, wantKey.Key[:]) {
		t.Fatal("signed lease contains the wrong encryption key")
	}

	// 轮换到 epoch 2（需管理 token）。
	rot := doJSON(t, s, "/rotate", nil, true)
	if rot["rotated_to"] != float64(2) {
		t.Fatalf("rotated_to = %v, want 2", rot["rotated_to"])
	}

	// 轮换期间旧 epoch 保持 decrypt-only，仍可解密历史密文。
	oldEpoch, err := s.keys.Open(encryptionKID, 1, time.Now())
	if err != nil {
		t.Fatalf("old epoch must remain decryptable, got %v", err)
	}
	if oldEpoch.State != keystore.EncryptionDecryptOnly {
		t.Fatalf("old epoch state = %v, want decrypt-only", oldEpoch.State)
	}

	// 用旧程序再请求一次 key，必须仍指向 epoch 1，而不是当前 active epoch 2。
	keyResp2 := doJSON(t, s, "/program/key", map[string]any{
		"key_ref":   keyRef,
		"payload":   payload,
		"device_id": "device-1",
		"build_id":  "build-1",
	}, false)
	if keyResp2["key_epoch"] != float64(1) {
		t.Fatalf("old program key_epoch = %v, want 1 (bound to the epoch it was sealed with)", keyResp2["key_epoch"])
	}
	verifyProgramKeyLease(t, s, keyResp2)

	// 轮换之后新下发的程序绑定到 epoch 2。
	issue2 := doJSON(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-2",
		"caps":      []string{"general"},
	}, false)
	if issue2["key_epoch"] != float64(2) {
		t.Fatalf("new program key_epoch = %v, want 2", issue2["key_epoch"])
	}
}

func verifyProgramKeyLease(t *testing.T, s *server, response map[string]any) []byte {
	t.Helper()
	rawLease, ok := response["lease"].(map[string]any)
	if !ok {
		t.Fatalf("missing signed lease: %v", response)
	}
	payloadText, _ := rawLease["payload"].(string)
	signatureText, _ := rawLease["signature"].(string)
	payload, err := base64.RawURLEncoding.DecodeString(payloadText)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(signatureText)
	if err != nil {
		t.Fatal(err)
	}
	signingEntry, err := s.signing.Active()
	if err != nil {
		t.Fatal(err)
	}
	signingPub := ed25519.PrivateKey(signingEntry.Key).Public().(ed25519.PublicKey)
	if !ed25519.Verify(signingPub, payload, signature) {
		t.Fatal("key lease signature is invalid")
	}
	var lease struct {
		KeyKID   string `json:"key_kid"`
		KeyEpoch uint64 `json:"key_epoch"`
		Key      string `json:"key"`
		NotAfter int64  `json:"not_after"`
	}
	if err := json.Unmarshal(payload, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.KeyKID != encryptionKID || lease.KeyEpoch != 1 {
		t.Fatalf("lease key identity = %s/%d", lease.KeyKID, lease.KeyEpoch)
	}
	if lease.NotAfter <= time.Now().Unix() {
		t.Fatal("key lease is already expired")
	}
	key, err := base64.RawURLEncoding.DecodeString(lease.Key)
	if err != nil || len(key) != 32 {
		t.Fatalf("lease key encoding invalid: %v", err)
	}
	return key
}

func TestProgramSealersShareNonceStoreAcrossInstances(t *testing.T) {
	s := newTestServer(t)
	s.programNonces = newEnvelopeNonceStore()

	s1, err := s.newProgramSealer(s.activeKey.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	s2, err := s.newProgramSealer(s.activeKey.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	sameRandom := func(dst []byte) error {
		for i := range dst {
			dst[i] = byte(i + 1)
		}
		return nil
	}
	s1 = s1.WithRand(sameRandom)
	s2 = s2.WithRand(sameRandom)
	c := envelopev2.Context{
		SigningKID:   s.signer.PublicKey(),
		KeyKID:       []byte(encryptionKID),
		KeyEpoch:     1,
		BuildID:      "build-1",
		ServerID:     "server-a",
		ComponentID:  "program",
		ArtifactID:   "main",
		SessionID:    "session-1",
		DeviceIDHash: []byte("device-1"),
		IssuedAt:     uint64(time.Now().Add(-time.Minute).Unix()),
		NotAfter:     uint64(time.Now().Add(time.Minute).Unix()),
		Seq:          1,
		PayloadKind:  "script",
		EngineID:     "goja",
		VMOpcodes:    1,
		CapsDigest:   []byte("caps"),
	}
	if _, err := s1.Seal(context.Background(), []byte("one"), c); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Seal(context.Background(), []byte("two"), c); !errors.Is(err, envelopev2.ErrNonce) {
		t.Fatalf("cross-Sealer nonce reuse: got %v, want ErrNonce", err)
	}
}

func TestRotateRequiresAdminToken(t *testing.T) {
	s := newTestServer(t)

	rec := doRequest(t, s, "/rotate", nil, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized /rotate status = %d, want 401", rec.Code)
	}

	out := doJSON(t, s, "/rotate", nil, true)
	if out["rotated_to"] != float64(2) {
		t.Fatalf("authorized /rotate = %v, want rotated_to 2", out)
	}
}

func TestSigningRotationChangesProgramSignature(t *testing.T) {
	s := newTestServer(t)

	issue := doJSON(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-1",
		"caps":      []string{"general"},
	}, false)
	kid1, _ := issue["signing_kid"].(string)
	payload1, _ := issue["payload"].(string)
	sig1, _ := issue["signature"].(string)
	if kid1 == "" || payload1 == "" || sig1 == "" {
		t.Fatalf("missing signing fields in issue: %v", issue)
	}
	raw1, _ := base64.RawURLEncoding.DecodeString(payload1)
	sig1Raw, _ := base64.RawURLEncoding.DecodeString(sig1)

	keys1 := trustedSigningKeys(t, s)
	pub1 := keys1[kid1]
	if pub1 == nil {
		t.Fatalf("no trusted key for signing kid %s", kid1)
	}
	if !ed25519.Verify(pub1, raw1, sig1Raw) {
		t.Fatal("program signature must verify under the trusted kid")
	}

	// 轮换签名密钥：旧 kid 吊销，新 kid 成为 active。
	rot := doJSON(t, s, "/signing/rotate", nil, true)
	kid2, _ := rot["signing_kid"].(string)
	if kid2 == "" || kid2 == kid1 {
		t.Fatalf("signing rotate = %v, want a new kid", rot)
	}

	// 新下发的程序用新 kid 签名。
	issue2 := doJSON(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-2",
		"caps":      []string{"general"},
	}, false)
	if issue2["signing_kid"] != kid2 {
		t.Fatalf("signing_kid = %v, want %s", issue2["signing_kid"], kid2)
	}
	raw2, _ := base64.RawURLEncoding.DecodeString(issue2["payload"].(string))
	sig2Raw, _ := base64.RawURLEncoding.DecodeString(issue2["signature"].(string))

	keys2 := trustedSigningKeys(t, s)
	pub2 := keys2[kid2]
	if pub2 == nil {
		t.Fatalf("no trusted key for rotated kid %s", kid2)
	}
	if !ed25519.Verify(pub2, raw2, sig2Raw) {
		t.Fatal("new program must verify under the rotated kid")
	}
	// 吊销后的旧 kid 不得再出现在信任集合里，也不能验过新信封。
	if _, ok := keys2[kid1]; ok {
		t.Fatal("revoked signing kid must not appear in trusted keys")
	}
	if ed25519.Verify(pub1, raw2, sig2Raw) {
		t.Fatal("old signing key must not verify the new program signature")
	}
}

func TestSigningRevokeAffectsProgramIssuance(t *testing.T) {
	s := newTestServer(t)

	rev := doJSON(t, s, "/signing/revoke", map[string]any{"kid": signingKID}, true)
	if rev["revoked"] != signingKID {
		t.Fatalf("revoke = %v, want %s", rev, signingKID)
	}

	// 唯一签名密钥被吊销后，/program 无法再签发信封。
	rec := doRequest(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-1",
		"caps":      []string{"general"},
	}, false)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/program after revoke status = %d, want 503", rec.Code)
	}
}
