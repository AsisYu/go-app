package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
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

	return &server{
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

func verifyProgram(t *testing.T, s *server, envelopeB64 string, keys map[string]ed25519.PublicKey) envelopev2.VerifiedPayload {
	t.Helper()
	blob, err := base64.RawURLEncoding.DecodeString(envelopeB64)
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	v := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: keys,
		Resolver:   testKeyResolver{s: s},
		Replay:     &testReplay{},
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
	keys := trustedSigningKeys(t, s)

	envB64, _ := doJSON(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-1",
		"caps":      []string{"general"},
	}, false)["envelope"].(string)
	if envB64 == "" {
		t.Fatal("missing envelope in /program response")
	}

	vp := verifyProgram(t, s, envB64, keys)
	if got := string(vp.Plaintext()); got != programSource {
		t.Fatalf("decrypted program mismatch: got %d bytes, want %d bytes", len(got), len(programSource))
	}
}

// TestSigningRotationChangesProgramSignature 验证签名密钥轮换真实作用于
// envelope/v2 程序载荷：轮换后新 envelope 用新 kid 签名，旧 kid 从信任集合
// 消失且不能再验过新 envelope。
func TestSigningRotationChangesProgramSignature(t *testing.T) {
	s := newTestServer(t)
	keys1 := trustedSigningKeys(t, s)

	env1, _ := doJSON(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-1",
		"caps":      []string{"general"},
	}, false)["envelope"].(string)

	vp1 := verifyProgram(t, s, env1, keys1)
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
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-2",
		"caps":      []string{"general"},
	}, false)["envelope"].(string)

	keys2 := trustedSigningKeys(t, s)
	vp2 := verifyProgram(t, s, env2, keys2)
	if got := string(vp2.Header().SigningKID); got != kid2 {
		t.Fatalf("second envelope signing kid = %q, want %q", got, kid2)
	}
	if _, ok := keys2[kid1]; ok {
		t.Fatal("revoked signing kid must not appear in trusted keys")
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
