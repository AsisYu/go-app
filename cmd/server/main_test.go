package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/envelope"
	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/payload"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
)

const testAdminToken = "test-admin-token"

func newTestServer(t *testing.T) *server {
	t.Helper()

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

	return &server{
		keys:       ks,
		signing:    signingStore,
		rootPriv:   rootPriv,
		rootPub:    rootPub,
		adminToken: testAdminToken,
		activeKey:  active,
		sessions:   make(map[string]*sessionState),
		bindings:   make(map[string]string),
	}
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
	newMux(s).ServeHTTP(rec, req)
	return rec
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

// trustedSigningKeys walks the demo's root + root-signed-kid endpoints through
// pkg/trust, returning the verified kid -> public key map.  This is exactly the
// client-side trust bootstrap the demo is meant to exercise.
func trustedSigningKeys(t *testing.T, s *server, pinnedRoot ed25519.PublicKey) map[string]ed25519.PublicKey {
	t.Helper()
	keys, err := trustSigningKeys(s, pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestProgramKeyDoesNotLeakKeyMaterialAndBindsEpoch(t *testing.T) {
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

	// /program/key 不得返回密钥本体，只能返回标识。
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

	keys1 := trustedSigningKeys(t, s, s.rootPub)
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

	keys2 := trustedSigningKeys(t, s, s.rootPub)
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

func validIssueRequest(t *testing.T, subject string) (issueReq, *session.Pair) {
	t.Helper()
	pair, err := session.NewEphemeralPair()
	if err != nil {
		t.Fatal(err)
	}
	return issueReq{
		Subject:      subject,
		DeviceID:     "device-1",
		BindServer:   "server-a",
		BuildID:      "build-1",
		ClientVer:    "1.0.0",
		ClientPub:    base64.RawURLEncoding.EncodeToString(pair.Public[:]),
		Capabilities: []string{"general", "chat"},
	}, pair
}

func postJSONAt(t *testing.T, url string, body any, out any) int {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode %s: %v", url, err)
		}
	}
	return resp.StatusCode
}

func TestIssueHTTPRouteAndMissingFields(t *testing.T) {
	s := newTestServer(t)
	ts := httptest.NewServer(newMux(s))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/issue")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /issue status = %d, want 405", resp.StatusCode)
	}

	cases := []struct {
		name string
		mut  func(*issueReq)
	}{
		{"subject", func(r *issueReq) { r.Subject = "" }},
		{"device", func(r *issueReq) { r.DeviceID = "" }},
		{"bind server", func(r *issueReq) { r.BindServer = "" }},
		{"build", func(r *issueReq) { r.BuildID = "" }},
		{"client pub", func(r *issueReq) { r.ClientPub = "" }},
	}
	for _, tc := range cases {
		req, _ := validIssueRequest(t, "missing-"+tc.name)
		tc.mut(&req)
		if code := postJSONAt(t, ts.URL+"/issue", req, nil); code != http.StatusBadRequest {
			t.Fatalf("missing %s status = %d, want 400", tc.name, code)
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.bindings) != 0 || len(s.sessions) != 0 {
		t.Fatalf("invalid requests mutated state: bindings=%v sessions=%d", s.bindings, len(s.sessions))
	}
}

func TestIssueHTTPRejectsInvalidBeforeCommitAndRunsFullChain(t *testing.T) {
	s := newTestServer(t)
	ts := httptest.NewServer(newMux(s))
	defer ts.Close()

	req, _ := validIssueRequest(t, "transaction-retry")
	req.BindServer = ""
	if rec := doRequest(t, s, "/issue", req, false); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing bind_server status = %d, want 400", rec.Code)
	}
	subjectHash := lease.SubjectHash(req.Subject)
	s.mu.RLock()
	_, bound := s.bindings[subjectHash]
	sessionCount := len(s.sessions)
	s.mu.RUnlock()
	if bound || sessionCount != 0 {
		t.Fatalf("failed /issue mutated state: bound=%v sessions=%d", bound, sessionCount)
	}

	req, pair := validIssueRequest(t, "transaction-retry")
	var issued issueResp
	if code := postJSONAt(t, ts.URL+"/issue", req, &issued); code != http.StatusOK {
		t.Fatalf("valid retry status = %d, want 200", code)
	}
	if issued.Lease.Payload == "" || issued.Lease.Signature == "" || issued.SessionID == "" {
		t.Fatalf("incomplete /issue response: %+v", issued)
	}

	keys := trustedSigningKeys(t, s, s.rootPub)
	verifier, err := lease.NewVerifierWithKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	serverPub, err := base64.RawURLEncoding.DecodeString(issued.ServerPub)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := verifier.Verify(issued.Lease, lease.Expect{
		BuildID:      req.BuildID,
		SubjectHash:  lease.SubjectHash(req.Subject),
		ServerID:     req.BindServer,
		DeviceID:     req.DeviceID,
		Session:      issued.SessionID,
		KeyVersion:   1,
		EphemeralPub: serverPub,
	}, time.Now())
	if err != nil {
		t.Fatalf("verify issued lease: %v", err)
	}
	if grant.SigningKID != signingKID {
		t.Fatalf("lease signing kid = %q, want %q", grant.SigningKID, signingKID)
	}

	shared, err := pair.DeriveShared(grant.EphemeralPub)
	if err != nil {
		t.Fatal(err)
	}
	clientKeys, err := session.DeriveTranscriptKeys(shared, grant.Salt, session.Info{
		BuildID:     grant.BuildID,
		ServerID:    grant.ServerID,
		ComponentID: "app",
		SessionID:   grant.Session,
	})
	if err != nil {
		t.Fatal(err)
	}
	opener, err := envelope.NewOpener(clientKeys.Enc)
	if err != nil {
		t.Fatal(err)
	}
	var bundleResp struct {
		Envelope string `json:"envelope"`
	}
	if code := postJSONAt(t, ts.URL+"/bundle", map[string]any{"session_id": issued.SessionID}, &bundleResp); code != http.StatusOK {
		t.Fatalf("/bundle status = %d, want 200", code)
	}
	plain, err := opener.OpenString(bundleResp.Envelope, time.Now().Unix())
	if err != nil {
		t.Fatalf("open issued session response: %v", err)
	}
	bundle, err := payload.UnmarshalBundle(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Artifacts) == 0 {
		t.Fatal("issued session must authorize payload artifacts")
	}

	tooManyReq, _ := validIssueRequest(t, "too-many-caps")
	tooManyReq.Capabilities = make([]string, lease.MaxCaps+1)
	if code := postJSONAt(t, ts.URL+"/issue", tooManyReq, nil); code != http.StatusBadRequest {
		t.Fatalf("1025 caps status = %d, want 400", code)
	}
	s.mu.RLock()
	_, tooManyBound := s.bindings[lease.SubjectHash(tooManyReq.Subject)]
	afterCount := len(s.sessions)
	s.mu.RUnlock()
	if tooManyBound || afterCount != sessionCount+1 {
		t.Fatalf("1025-cap request mutated state: bound=%v sessions=%d want=%d", tooManyBound, afterCount, sessionCount+1)
	}
}

func TestIssueHTTPRejectsOldLeaseAfterSigningRotationAndRevocation(t *testing.T) {
	s := newTestServer(t)
	ts := httptest.NewServer(newMux(s))
	defer ts.Close()

	req, _ := validIssueRequest(t, "rotation-card")
	var oldIssued issueResp
	if code := postJSONAt(t, ts.URL+"/issue", req, &oldIssued); code != http.StatusOK {
		t.Fatalf("initial /issue status = %d, want 200", code)
	}
	oldKeys := trustedSigningKeys(t, s, s.rootPub)
	oldVerifier, err := lease.NewVerifierWithKeys(oldKeys)
	if err != nil {
		t.Fatal(err)
	}
	serverPub, _ := base64.RawURLEncoding.DecodeString(oldIssued.ServerPub)
	expect := lease.Expect{
		BuildID: req.BuildID, SubjectHash: lease.SubjectHash(req.Subject),
		ServerID: req.BindServer, DeviceID: req.DeviceID, Session: oldIssued.SessionID,
		KeyVersion: 1, EphemeralPub: serverPub,
	}
	if _, err := oldVerifier.Verify(oldIssued.Lease, expect, time.Now()); err != nil {
		t.Fatalf("old lease before rotation: %v", err)
	}

	rot := doJSON(t, s, "/signing/rotate", map[string]any{}, true)
	newKID, _ := rot["signing_kid"].(string)
	if newKID == "" || newKID == signingKID {
		t.Fatalf("rotation response = %v", rot)
	}
	rotatedKeys := trustedSigningKeys(t, s, s.rootPub)
	if _, ok := rotatedKeys[signingKID]; ok {
		t.Fatal("revoked pre-rotation kid must be absent from refreshed trust set")
	}
	rotatedVerifier, err := lease.NewVerifierWithKeys(rotatedKeys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotatedVerifier.Verify(oldIssued.Lease, expect, time.Now()); err == nil {
		t.Fatal("old lease must be rejected after signing-key rotation")
	}

	var newIssued issueResp
	if code := postJSONAt(t, ts.URL+"/issue", req, &newIssued); code != http.StatusOK {
		t.Fatalf("post-rotation /issue status = %d, want 200", code)
	}
	newVerifier, err := lease.NewVerifierWithKeys(rotatedKeys)
	if err != nil {
		t.Fatal(err)
	}
	newServerPub, _ := base64.RawURLEncoding.DecodeString(newIssued.ServerPub)
	newExpect := expect
	newExpect.Session = newIssued.SessionID
	newExpect.EphemeralPub = newServerPub
	newGrant, err := newVerifier.Verify(newIssued.Lease, newExpect, time.Now())
	if err != nil {
		t.Fatalf("new lease after rotation: %v", err)
	}
	if newGrant.SigningKID != newKID {
		t.Fatalf("new lease signing kid = %q, want %q", newGrant.SigningKID, newKID)
	}

	if rec := doRequest(t, s, "/signing/revoke", map[string]any{"kid": newKID}, true); rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200", rec.Code)
	}
	if _, err := trustSigningKeys(s, s.rootPub); err == nil {
		t.Fatal("refreshed trust set must have no keys after revoking the last signing kid")
	}
	afterRevokeReq, _ := validIssueRequest(t, "after-revoke")
	if code := postJSONAt(t, ts.URL+"/issue", afterRevokeReq, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("/issue after revoke status = %d, want 503", code)
	}
}

func trustSigningKeys(s *server, pinnedRoot ed25519.PublicKey) (map[string]ed25519.PublicKey, error) {
	st := trust.NewSigningTrust()
	if err := st.PinRoot(pinnedRoot); err != nil {
		return nil, err
	}
	req := httptest.NewRequest(http.MethodGet, "/signing/keys", nil)
	rec := httptest.NewRecorder()
	s.handleSigningKeys(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		return nil, err
	}
	kids, _ := out["signed_kids"].([]any)
	for _, k := range kids {
		m := k.(map[string]any)
		pubRaw, _ := base64.RawURLEncoding.DecodeString(m["public_key"].(string))
		sigRaw, _ := base64.RawURLEncoding.DecodeString(m["root_signature"].(string))
		if err := st.AddSignedKid(trust.SignedKid{
			KID: m["kid"].(string), PublicKey: ed25519.PublicKey(pubRaw), RootSignature: sigRaw,
		}); err != nil {
			return nil, err
		}
	}
	return st.VerifyKeys()
}
