package main

import (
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
)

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
	sealer, err := envelope.NewSealer(active.Key[:])
	if err != nil {
		t.Fatal(err)
	}
	opener, err := envelope.NewOpener(active.Key[:])
	if err != nil {
		t.Fatal(err)
	}

	// 重置包级下发记录，避免多个测试之间串扰。
	storedPrograms = sync.Map{}

	return &server{
		signer:    signer,
		keys:      ks,
		sealer:    sealer,
		opener:    opener,
		activeKey: active,
		sessions:  make(map[string]*sessionState),
		bindings:  make(map[string]string),
	}
}

func doHandler(t *testing.T, s *server, path string, body any) map[string]any {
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
	rec := httptest.NewRecorder()

	switch path {
	case "/program":
		s.handleProgram(rec, req)
	case "/program/key":
		s.handleProgramKey(rec, req)
	case "/rotate":
		s.handleRotate(rec, req)
	default:
		t.Fatalf("unhandled test path %s", path)
	}

	out := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s response: %v (body %q)", path, err, rec.Body.String())
		}
	}
	return out
}

func TestProgramKeyDoesNotLeakKeyMaterialAndBindsEpoch(t *testing.T) {
	s := newTestServer(t)

	// 下发第一个程序，绑定到 epoch 1。
	issue := doHandler(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-1",
		"caps":      []string{"general"},
	})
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
	keyResp := doHandler(t, s, "/program/key", map[string]any{
		"key_ref":   keyRef,
		"payload":   payload,
		"device_id": "device-1",
		"build_id":  "build-1",
	})
	if v, ok := keyResp["key"]; ok {
		t.Fatalf("/program/key must not return key material, got %v", v)
	}
	if keyResp["key_kid"] != encryptionKID {
		t.Fatalf("key_kid = %v, want %s", keyResp["key_kid"], encryptionKID)
	}
	if keyResp["key_epoch"] != float64(1) {
		t.Fatalf("key_epoch = %v, want 1", keyResp["key_epoch"])
	}

	// 轮换到 epoch 2。
	rot := doHandler(t, s, "/rotate", nil)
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
	keyResp2 := doHandler(t, s, "/program/key", map[string]any{
		"key_ref":   keyRef,
		"payload":   payload,
		"device_id": "device-1",
		"build_id":  "build-1",
	})
	if keyResp2["key_epoch"] != float64(1) {
		t.Fatalf("old program key_epoch = %v, want 1 (bound to the epoch it was sealed with)", keyResp2["key_epoch"])
	}

	// 轮换之后新下发的程序绑定到 epoch 2。
	issue2 := doHandler(t, s, "/program", map[string]any{
		"device_id": "device-1",
		"build_id":  "build-1",
		"nonce":     "nonce-2",
		"caps":      []string{"general"},
	})
	if issue2["key_epoch"] != float64(2) {
		t.Fatalf("new program key_epoch = %v, want 2", issue2["key_epoch"])
	}
}
