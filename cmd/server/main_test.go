package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/envelope"
	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/payload"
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

	s := &server{
		signer:        signer,
		keys:          ks,
		signing:       signingStore,
		rootPriv:      rootPriv,
		rootPub:       rootPub,
		adminToken:    testAdminToken,
		activeKey:     active,
		programNonces: newMemNonceStore(),
		sessions:      make(map[string]*sessionState),
		bindings:      make(map[string]string),
	}
	s.programSealer, err = s.newProgramSealer(active.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	signingEntry, err := s.signing.Active()
	if err != nil {
		t.Fatal(err)
	}
	s.programSealerSigningKID = signingEntry.KID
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

func fetchSigningManifest(t *testing.T, s *server) (trust.SigningManifest, map[string]ed25519.PublicKey) {
	t.Helper()
	rec := doRequest(t, s, "/signing/keys", nil, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("/signing/keys status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var out struct {
		Manifest trust.SigningManifest `json:"manifest"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	keys, err := trust.VerifySigningManifest(s.rootPub, out.Manifest, time.Now())
	if err != nil {
		t.Fatalf("verify signing manifest: %v", err)
	}
	return out.Manifest, keys
}

func TestSigningKeysServeFreshSignedManifestAndPropagateRevocation(t *testing.T) {
	s := newTestServer(t)

	first, keys := fetchSigningManifest(t, s)
	if first.Generation == 0 {
		t.Fatal("manifest generation must be positive")
	}
	if _, ok := keys[signingKID]; !ok {
		t.Fatalf("initial manifest keys = %v, want %s", keys, signingKID)
	}

	rot := doJSON(t, s, "/signing/rotate", nil, true)
	newKID, _ := rot["signing_kid"].(string)
	if newKID == "" {
		t.Fatalf("rotation response = %v", rot)
	}
	second, keys := fetchSigningManifest(t, s)
	if second.Generation <= first.Generation {
		t.Fatalf("manifest generation did not advance: first=%d second=%d", first.Generation, second.Generation)
	}
	if _, ok := keys[signingKID]; ok {
		t.Fatal("revoked kid must be absent from the next signed manifest")
	}
	if _, ok := keys[newKID]; !ok {
		t.Fatalf("rotated kid %s missing from manifest keys %v", newKID, keys)
	}

	if rec := doRequest(t, s, "/signing/revoke", map[string]any{"kid": newKID}, true); rec.Code != http.StatusOK {
		t.Fatalf("revoke final kid status = %d, want 200", rec.Code)
	}
	third, finalKeys := fetchSigningManifest(t, s)
	if third.Generation <= second.Generation {
		t.Fatalf("manifest generation did not advance after final revoke: second=%d third=%d", second.Generation, third.Generation)
	}
	if len(finalKeys) != 0 {
		t.Fatalf("final revocation manifest keys = %v, want none", finalKeys)
	}
}

type blockingResponseWriter struct {
	header  http.Header
	started chan struct{}
	release chan struct{}
	once    sync.Once
	body    bytes.Buffer
}

func newBlockingResponseWriter() *blockingResponseWriter {
	return &blockingResponseWriter{
		header:  make(http.Header),
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (w *blockingResponseWriter) Header() http.Header { return w.header }

func (w *blockingResponseWriter) WriteHeader(int) {}

func (w *blockingResponseWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	<-w.release
	return w.body.Write(p)
}

func TestSigningManifestResponseWriteDoesNotBlockRevoke(t *testing.T) {
	s := newTestServer(t)
	w := newBlockingResponseWriter()
	manifestDone := make(chan struct{})
	go func() {
		defer close(manifestDone)
		s.handleSigningKeys(w, httptest.NewRequest(http.MethodGet, "/signing/keys", nil))
	}()

	select {
	case <-w.started:
	case <-time.After(5 * time.Second):
		t.Fatal("manifest handler did not produce a response")
	}

	revokeDone := make(chan struct{})
	go func() {
		defer close(revokeDone)
		rec := doRequest(t, s, "/signing/revoke", map[string]any{"kid": signingKID}, true)
		if rec.Code != http.StatusOK {
			t.Errorf("revoke status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
		}
	}()

	revokeReturnedWhileManifestWriteBlocked := false
	select {
	case <-revokeDone:
		revokeReturnedWhileManifestWriteBlocked = true
	case <-time.After(time.Second):
	}

	close(w.release)
	<-manifestDone
	<-revokeDone

	var current struct {
		Manifest trust.SigningManifest `json:"manifest"`
	}
	if err := json.Unmarshal(w.body.Bytes(), &current); err != nil {
		t.Fatal(err)
	}
	if !revokeReturnedWhileManifestWriteBlocked {
		t.Fatal("revoke waited for a blocked signing-manifest response write")
	}
	if !manifestContainsKID(current.Manifest, signingKID) {
		t.Fatalf("in-flight manifest snapshot lost kid %q before revocation", signingKID)
	}

	for i := 0; i < 32; i++ {
		manifest, keys := fetchSigningManifest(t, s)
		if manifestContainsKID(manifest, signingKID) {
			t.Fatalf("new manifest %d still contains revoked kid %q", i, signingKID)
		}
		if _, ok := keys[signingKID]; ok {
			t.Fatalf("new verified manifest %d still trusts revoked kid %q", i, signingKID)
		}
	}
}

func manifestContainsKID(manifest trust.SigningManifest, kid string) bool {
	for _, manifestKid := range manifest.Kids {
		if manifestKid.KID == kid {
			return true
		}
	}
	return false
}

// trustedSigningKeys verifies the root-signed manifest returned by the demo's
// /signing/keys endpoint through pkg/trust.
func trustedSigningKeys(t *testing.T, s *server, pinnedRoot ed25519.PublicKey) map[string]ed25519.PublicKey {
	t.Helper()
	keys, err := trustSigningKeys(s, pinnedRoot)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// testKeyResolver 把 envelope/v2 的加密密钥解析锚定到本服务端的
// EncryptionStore，按 epoch 取历史密钥，轮换后仍能解密旧密文。
type testKeyResolver struct{ s *server }

func (r testKeyResolver) State(_ context.Context, _ []byte, keyEpoch uint64) (envelopev2.KeyState, error) {
	st, err := r.s.keys.State(encryptionKID, keyEpoch, time.Now())
	if err != nil {
		return 0, err
	}
	switch st {
	case keystore.EncryptionActive:
		return envelopev2.KeyActive, nil
	case keystore.EncryptionDecryptOnly:
		return envelopev2.KeyDecryptOnly, nil
	case keystore.EncryptionRevoked:
		return envelopev2.KeyRevoked, nil
	default:
		return 0, fmt.Errorf("unknown encryption state %d", st)
	}
}

func (r testKeyResolver) Resolve(_ context.Context, _ []byte, keyEpoch uint64) ([]byte, error) {
	e, err := r.s.keys.Open(encryptionKID, keyEpoch, time.Now())
	if err != nil {
		return nil, err
	}
	return e.Key[:], nil
}

type testReplay struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (r *testReplay) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte, _ uint64) (envelopev2.ReplayReservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	k := string(id.KeyKID) + "/" + id.SessionID + "/" + string(nonce)
	if r.seen[k] {
		return envelopev2.ReplayReservation{}, envelopev2.ErrReplay
	}
	r.seen[k] = true
	return envelopev2.ReplayReservation{}, nil
}

func (r *testReplay) Commit(_ context.Context, _ envelopev2.ReplayReservation) error   { return nil }
func (r *testReplay) Rollback(_ context.Context, _ envelopev2.ReplayReservation) error { return nil }

func verifyProgram(t *testing.T, envelopeB64 string, keys map[string]ed25519.PublicKey, key []byte) envelopev2.VerifiedPayload {
	t.Helper()
	blob, err := base64.RawURLEncoding.DecodeString(envelopeB64)
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	scopes := make(map[string]envelopev2.SigningScope, len(keys))
	for kid := range keys {
		scopes[kid] = envelopev2.SigningScope{
			ComponentIDs: []string{"program"},
			ArtifactIDs:  []string{"main", "chat"},
			EngineIDs:    []string{"goja/es", "goja"},
			PayloadKinds: []string{"script"},
		}
	}
	v := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys:    keys,
		SigningScopes: scopes,
		Resolver:      sessionProgramResolver{key: key, epoch: 1},
		Replay:        &testReplay{},
	})
	vp, err := v.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatalf("VerifyAndOpen: %v", err)
	}
	return vp
}

func TestProgramKeyRequiresAdminToken(t *testing.T) {
	s := newTestServer(t)
	rec := doRequest(t, s, "/program/key", map[string]any{"key_kid": "program-v1", "key_epoch": 1}, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized /program/key status = %d, want 401", rec.Code)
	}
	if strings.Contains(rec.Body.String(), base64.RawURLEncoding.EncodeToString(s.activeKey.Key[:])) {
		t.Fatal("unauthorized response must not return key material")
	}
}

func TestProgramKeyAuthenticatedStillReturnsNoMaterial(t *testing.T) {
	s := newTestServer(t)
	rec := doRequest(t, s, "/program/key", map[string]any{"key_kid": "program-v1", "key_epoch": 1}, true)
	if rec.Code != http.StatusGone {
		t.Fatalf("authenticated /program/key status = %d, want 410", rec.Code)
	}
	activeKey := base64.RawURLEncoding.EncodeToString(s.activeKey.Key[:])
	if strings.Contains(rec.Body.String(), activeKey) {
		t.Fatal("authenticated /program/key response must not contain encryption key material")
	}
}

type sessionProgramResolver struct {
	key   []byte
	epoch uint64
}

func (r sessionProgramResolver) State(_ context.Context, _ []byte, keyEpoch uint64) (envelopev2.KeyState, error) {
	if keyEpoch != r.epoch {
		return 0, fmt.Errorf("unexpected key epoch %d", keyEpoch)
	}
	return envelopev2.KeyActive, nil
}

func (r sessionProgramResolver) Resolve(_ context.Context, _ []byte, keyEpoch uint64) ([]byte, error) {
	if keyEpoch != r.epoch {
		return nil, fmt.Errorf("unexpected key epoch %d", keyEpoch)
	}
	return append([]byte(nil), r.key...), nil
}

func issueProgramSession(t *testing.T, s *server, seed string) (string, []byte) {
	t.Helper()
	ts := httptest.NewServer(newMux(s))
	defer ts.Close()
	req, _ := validIssueRequest(t, seed)
	var issued issueResp
	if code := postJSONAt(t, ts.URL+"/issue", req, &issued); code != http.StatusOK {
		t.Fatalf("/issue status = %d, want 200", code)
	}
	s.mu.RLock()
	st := s.sessions[issued.SessionID]
	s.mu.RUnlock()
	if st == nil {
		t.Fatalf("issued session %q was not stored", issued.SessionID)
	}
	return issued.SessionID, append([]byte(nil), st.SessionKey...)
}

func TestProgramRequiresIssuedSessionAndUsesDerivedSessionKey(t *testing.T) {
	s := newTestServer(t)
	sid, sessionKey := issueProgramSession(t, s, "program-session-card")

	missing := doRequest(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-1",
		"caps":      []string{"general"},
	}, false)
	if missing.Code != http.StatusBadRequest {
		t.Fatalf("/program without session_id status = %d, want 400", missing.Code)
	}

	program := doJSON(t, s, "/program", map[string]any{
		"session_id": sid,
		"device_id":  "device-1",
		"build_id":   "build-1",
		"nonce":      "nonce-1",
		"caps":       []string{"general"},
	}, false)
	if len(program) != 1 {
		t.Fatalf("/program response must contain only envelope, got %v", program)
	}
	envelopeB64, _ := program["envelope"].(string)
	blob, err := base64.RawURLEncoding.DecodeString(envelopeB64)
	if err != nil {
		t.Fatal(err)
	}
	keys := trustedSigningKeys(t, s, s.rootPub)
	scopes := make(map[string]envelopev2.SigningScope, len(keys))
	for kid := range keys {
		scopes[kid] = envelopev2.SigningScope{
			ComponentIDs: []string{"program"},
			ArtifactIDs:  []string{"main", "chat"},
			EngineIDs:    []string{"goja/es", "goja"},
			PayloadKinds: []string{"script"},
		}
	}
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys:    keys,
		SigningScopes: scopes,
		Resolver:      sessionProgramResolver{key: sessionKey, epoch: 1},
		Replay:        &testReplay{},
	})
	vp, err := verifier.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatalf("VerifyAndOpen with issued session key: %v", err)
	}
	if string(vp.Plaintext()) != programSource {
		t.Fatal("verified program plaintext mismatch")
	}
	if vp.Header().SessionID != sid {
		t.Fatalf("program session binding = %q, want %q", vp.Header().SessionID, sid)
	}
}

func TestTamperedOrMissingEnvelopeCannotProduceVerifiedPayload(t *testing.T) {
	s := newTestServer(t)
	sid, sessionKey := issueProgramSession(t, s, "program-tamper-card")
	program := doJSON(t, s, "/program", map[string]any{
		"session_id": sid,
		"device_id":  "device-1",
		"build_id":   "build-1",
		"nonce":      "nonce-1",
		"caps":       []string{"general"},
	}, false)
	blob, err := base64.RawURLEncoding.DecodeString(program["envelope"].(string))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0xff

	keys := trustedSigningKeys(t, s, s.rootPub)
	scopes := make(map[string]envelopev2.SigningScope, len(keys))
	for kid := range keys {
		scopes[kid] = envelopev2.SigningScope{
			ComponentIDs: []string{"program"},
			ArtifactIDs:  []string{"main", "chat"},
			EngineIDs:    []string{"goja/es", "goja"},
			PayloadKinds: []string{"script"},
		}
	}
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys:    keys,
		SigningScopes: scopes,
		Resolver:      sessionProgramResolver{key: sessionKey, epoch: 1},
		Replay:        &testReplay{},
	})
	if _, err := verifier.VerifyAndOpen(context.Background(), tampered); err == nil {
		t.Fatal("tampered envelope produced an executable VerifiedPayload")
	}
	if _, err := verifier.VerifyAndOpen(context.Background(), nil); err == nil {
		t.Fatal("missing envelope produced an executable VerifiedPayload")
	}
}

func TestNonActiveSigningRevocationDoesNotBlockProgramIssuance(t *testing.T) {
	s := newTestServer(t)
	sid, sessionKey := issueProgramSession(t, s, "program-revoke-card")
	rot := doJSON(t, s, "/signing/rotate", nil, true)
	newKID, _ := rot["signing_kid"].(string)
	if newKID == "" {
		t.Fatalf("missing rotated signing kid: %v", rot)
	}
	if rec := doRequest(t, s, "/signing/revoke", map[string]any{"kid": signingKID}, true); rec.Code != http.StatusOK {
		t.Fatalf("revoke non-active signing kid status = %d, want 200", rec.Code)
	}
	s.mu.RLock()
	cachedAfterOldRevoke := s.programSealer
	s.mu.RUnlock()
	if cachedAfterOldRevoke == nil {
		t.Fatal("revoking a non-active signing kid must not clear the active program sealer")
	}

	program := doJSON(t, s, "/program", map[string]any{
		"session_id": sid,
		"device_id":  "device-1",
		"build_id":   "build-1",
		"nonce":      "nonce-after-revoke",
		"caps":       []string{"general"},
	}, false)
	blob, err := base64.RawURLEncoding.DecodeString(program["envelope"].(string))
	if err != nil {
		t.Fatal(err)
	}
	keys := trustedSigningKeys(t, s, s.rootPub)
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: keys,
		SigningScopes: map[string]envelopev2.SigningScope{
			newKID: {
				ComponentIDs: []string{"program"},
				ArtifactIDs:  []string{"main", "chat"},
				EngineIDs:    []string{"goja/es", "goja"},
				PayloadKinds: []string{"script"},
			},
		},
		Resolver: sessionProgramResolver{key: sessionKey, epoch: 1},
		Replay:   &testReplay{},
	})
	if _, err := verifier.VerifyAndOpen(context.Background(), blob); err != nil {
		t.Fatalf("program after non-active signing revocation: %v", err)
	}

	if rec := doRequest(t, s, "/signing/revoke", map[string]any{"kid": newKID}, true); rec.Code != http.StatusOK {
		t.Fatalf("revoke active signing kid status = %d, want 200", rec.Code)
	}
	s.mu.RLock()
	cachedAfterActiveRevoke := s.programSealer
	s.mu.RUnlock()
	if cachedAfterActiveRevoke != nil {
		t.Fatal("revoking the active signing kid must clear the cached program sealer")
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

// TestProgramSealedAndVerifiable 覆盖 envelope/v2 程序下发链路：/program 返回
// 的 envelope 必须能被预置信任根派生出的签名公钥验签，且解密后正是下发的
// programSource。
func TestProgramSealedAndVerifiable(t *testing.T) {
	s := newTestServer(t)
	keys := trustedSigningKeys(t, s, s.rootPub)
	sid, key := issueProgramSession(t, s, "program-sealed-card")

	envB64, _ := doJSON(t, s, "/program", map[string]any{
		"session_id": sid,
		"device_id":  "device-1",
		"build_id":   "build-1",
		"nonce":      "nonce-1",
		"caps":       []string{"general"},
	}, false)["envelope"].(string)
	if envB64 == "" {
		t.Fatal("missing envelope in /program response")
	}

	vp := verifyProgram(t, envB64, keys, key)
	if got := string(vp.Plaintext()); got != programSource {
		t.Fatalf("decrypted program mismatch: got %d bytes, want %d bytes", len(got), len(programSource))
	}
}

// TestSigningRotationChangesProgramSignature 验证签名密钥轮换真实作用于
// envelope/v2 程序载荷：轮换后新 envelope 用新 kid 签名，旧 kid 从信任集合
// 消失且不能再验过新 envelope。
func TestSigningRotationChangesProgramSignature(t *testing.T) {
	s := newTestServer(t)
	keys1 := trustedSigningKeys(t, s, s.rootPub)
	sid, key := issueProgramSession(t, s, "program-rotation-card")

	env1, _ := doJSON(t, s, "/program", map[string]any{
		"session_id": sid,
		"device_id":  "device-1",
		"build_id":   "build-1",
		"nonce":      "nonce-1",
		"caps":       []string{"general"},
	}, false)["envelope"].(string)

	vp1 := verifyProgram(t, env1, keys1, key)
	kid1 := string(vp1.Header().SigningKID)
	if kid1 == "" {
		t.Fatal("empty signing kid in first envelope")
	}

	rot := doJSON(t, s, "/signing/rotate", nil, true)
	kid2, _ := rot["signing_kid"].(string)
	if kid2 == "" || kid2 == kid1 {
		t.Fatalf("signing rotate = %v, want a new kid", rot)
	}

	env2, _ := doJSON(t, s, "/program", map[string]any{
		"session_id": sid,
		"device_id":  "device-1",
		"build_id":   "build-1",
		"nonce":      "nonce-2",
		"caps":       []string{"general"},
	}, false)["envelope"].(string)

	keys2 := trustedSigningKeys(t, s, s.rootPub)
	vp2 := verifyProgram(t, env2, keys2, key)
	if got := string(vp2.Header().SigningKID); got != kid2 {
		t.Fatalf("second envelope signing kid = %q, want %q", got, kid2)
	}
	if _, ok := keys2[kid1]; ok {
		t.Fatal("revoked signing kid must not appear in trusted keys")
	}
}

func TestSigningRevokeAffectsProgramIssuance(t *testing.T) {
	s := newTestServer(t)
	sid, _ := issueProgramSession(t, s, "program-revoke-active-card")

	rev := doJSON(t, s, "/signing/revoke", map[string]any{"kid": signingKID}, true)
	if rev["revoked"] != signingKID {
		t.Fatalf("revoke = %v, want %s", rev, signingKID)
	}

	// 唯一签名密钥被吊销后，/program 无法再签发信封。
	rec := doRequest(t, s, "/program", map[string]any{
		"session_id": sid,
		"device_id":  "device-1",
		"build_id":   "build-1",
		"nonce":      "nonce-1",
		"caps":       []string{"general"},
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
	req := httptest.NewRequest(http.MethodGet, "/signing/keys", nil)
	rec := httptest.NewRecorder()
	s.handleSigningKeys(rec, req)
	if rec.Code != http.StatusOK {
		return nil, fmt.Errorf("signing manifest status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Manifest trust.SigningManifest `json:"manifest"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		return nil, err
	}
	keys, err := trust.VerifySigningManifest(pinnedRoot, out.Manifest, time.Now())
	if err == nil && len(keys) == 0 {
		return nil, trust.ErrNoSigningKeys
	}
	return keys, err
}

func TestMetadataAndBundleNegativePaths(t *testing.T) {
	s := newTestServer(t)
	demo, err := newDemoServer(testAdminToken)
	if err != nil || demo.programSealer == nil {
		t.Fatalf("newDemoServer = %v, %v", demo, err)
	}
	if rec := doRequest(t, s, "/keys", nil, false); rec.Code != http.StatusOK {
		t.Fatalf("/keys status = %d", rec.Code)
	}
	if rec := doRequest(t, s, "/trust/root", nil, false); rec.Code != http.StatusOK {
		t.Fatalf("/trust/root status = %d", rec.Code)
	}
	if token := randomAdminToken(); token == "" {
		t.Fatal("random admin token is empty")
	}
	if rec := doRequest(t, s, "/bundle", map[string]any{"session_id": "missing"}, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown bundle session status = %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/bundle", nil)
	rec := httptest.NewRecorder()
	s.handleBundle(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /bundle status = %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/bundle", strings.NewReader("{"))
	rec = httptest.NewRecorder()
	s.handleBundle(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed /bundle status = %d", rec.Code)
	}

	sid, _ := issueProgramSession(t, s, "expired-bundle-card")
	s.mu.Lock()
	s.sessions[sid].ExpiresAt = time.Now().Add(-time.Minute)
	s.mu.Unlock()
	if rec := doRequest(t, s, "/bundle", map[string]any{"session_id": sid}, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired bundle session status = %d", rec.Code)
	}
}

func TestIssueNegativePaths(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/issue", nil)
	rec := httptest.NewRecorder()
	s.handleIssue(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /issue status = %d", rec.Code)
	}
	for _, body := range []string{"{", `{}`, `{"subject":"s","device_id":"d","bind_server":"b","build_id":"x","client_pub":"!!!"}`} {
		req := httptest.NewRequest(http.MethodPost, "/issue", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.handleIssue(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("/issue body %q status = %d", body, rec.Code)
		}
	}
}

func TestProgramNegativePathsAndSealerValidation(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/program", nil)
	rec := httptest.NewRecorder()
	s.handleProgram(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /program status = %d", rec.Code)
	}
	for _, body := range []string{"{", `{}`, `{"session_id":"missing","device_id":"d","nonce":"n"}`} {
		req := httptest.NewRequest(http.MethodPost, "/program", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.handleProgram(rec, req)
		want := http.StatusBadRequest
		if strings.Contains(body, "missing") {
			want = http.StatusUnauthorized
		}
		if rec.Code != want {
			t.Fatalf("/program body %q status = %d, want %d", body, rec.Code, want)
		}
	}

	sid, _ := issueProgramSession(t, s, "program-negative-card")
	if rec := doRequest(t, s, "/program", map[string]any{
		"session_id": sid, "device_id": "other", "build_id": "build-1", "nonce": "n",
	}, false); rec.Code != http.StatusForbidden {
		t.Fatalf("binding mismatch status = %d", rec.Code)
	}
	s.mu.Lock()
	s.sessions[sid].ExpiresAt = time.Now().Add(-time.Minute)
	s.mu.Unlock()
	if rec := doRequest(t, s, "/program", map[string]any{
		"session_id": sid, "device_id": "device-1", "build_id": "build-1", "nonce": "n",
	}, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired program session status = %d", rec.Code)
	}

	s.programNonces = nil
	if _, err := s.newProgramSealer(make([]byte, envelopev2.KeyLen)); err == nil {
		t.Fatal("newProgramSealer without nonce store must fail")
	}
}

func TestSigningRevokeValidationAndNonceCollision(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/signing/revoke", nil)
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	rec := httptest.NewRecorder()
	s.handleSigningRevoke(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /signing/revoke status = %d", rec.Code)
	}
	for _, body := range []string{"{", `{}`, `{"kid":"missing"}`} {
		req := httptest.NewRequest(http.MethodPost, "/signing/revoke", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
		rec := httptest.NewRecorder()
		s.handleSigningRevoke(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatalf("invalid revoke %q unexpectedly succeeded", body)
		}
	}

	nonces := newMemNonceStore()
	id := envelopev2.ReplayIdentity{KeyKID: []byte("kid"), KeyEpoch: 1, SessionID: "sid"}
	if err := nonces.Reserve(context.Background(), id, []byte("nonce")); err != nil {
		t.Fatal(err)
	}
	if err := nonces.Reserve(context.Background(), id, []byte("nonce")); !errors.Is(err, envelopev2.ErrNonce) {
		t.Fatalf("duplicate nonce error = %v", err)
	}
}

func TestRealServerLoaderEnvelopeExecution(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	s, err := newDemoServer(testAdminToken)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(newMux(s))
	defer ts.Close()

	cmd := exec.Command(goBin, "run", "../../examples/loader",
		"-server", ts.URL,
		"-trust-root", base64.RawURLEncoding.EncodeToString(s.rootPub),
		"-device", "dev-01",
		"-build", "build-20260101",
		"-subject", "demo-card-key",
		"-bind", "server-a",
		"-engine", "fake",
	)
	cmd.Env = append(os.Environ(),
		"APP_TRUST_STATE="+filepath.Join(t.TempDir(), "loader-trust.json"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("real server -> loader execution failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("[done] 执行完成")) {
		t.Fatalf("loader did not execute the verified payload:\n%s", out)
	}
}
