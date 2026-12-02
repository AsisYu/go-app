package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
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

	return &server{
		signer:     signer,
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

	switch path {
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
