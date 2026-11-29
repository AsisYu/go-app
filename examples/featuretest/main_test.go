package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
	protoa "github.com/AsisYu/go-app/pkg/protect/a"
)

// build 组装一套完整的下发 + 加载配置。
func build(t *testing.T, script []byte) (runtime.Config, ed25519.PublicKey, []byte, runtime.SignedPayload) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	rand.Read(master)

	packed, err := protoa.New().PackWith(master, script, "feature/test", nil)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, packed.Cipher)
	body := runtime.SignedPayload{
		Payload:   base64.RawURLEncoding.EncodeToString(packed.Cipher),
		Signature: base64.RawURLEncoding.EncodeToString(sig),
		KeyRef:    packed.KeyRef,
		NotAfter:  time.Now().Add(10 * time.Minute).Unix(),
		SessionID: "sess_test",
	}
	host := newFeatureHost()
	cfg := runtime.Config{
		Engine:   runtimejs.New(),
		Fetcher:  &staticFetcher{payload: body, key: master},
		Verifier: &ed25519Verifier{pub: pub},
		Host:     host,
		Strict:   true,
	}
	return cfg, pub, master, body
}

func TestFullChain(t *testing.T) {
	script, err := osReadFile("script.js")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, _, _ := build(t, script)
	l := runtime.New(cfg)
	if err := l.Boot(context.Background(), runtime.FetchRequest{DeviceID: "d"}); err != nil {
		t.Fatalf("全链路应通过: %v", err)
	}
	host := cfg.Host.(*featureHost)
	if host.total == 0 {
		t.Fatal("宿主应被调用")
	}
	if host.callCount["send_chat"] != 1 {
		t.Fatalf("send_chat 应调用 1 次，实际 %d", host.callCount["send_chat"])
	}
}

func TestTamperedCipherRejected(t *testing.T) {
	script, _ := osReadFile("script.js")
	cfg, _, _, body := build(t, script)

	// 篡改密文的一个字节
	raw, _ := base64.RawURLEncoding.DecodeString(body.Payload)
	raw[len(raw)/2] ^= 0xFF
	body.Payload = base64.RawURLEncoding.EncodeToString(raw)
	cfg.Fetcher = &staticFetcher{payload: body, key: cfg.Fetcher.(*staticFetcher).key}

	l := runtime.New(cfg)
	err := l.Boot(context.Background(), runtime.FetchRequest{})
	if !errors.Is(err, runtime.ErrSignature) && !errors.Is(err, runtime.ErrDecrypt) {
		t.Fatalf("篡改密文必须被拒，实际: %v", err)
	}
}

func TestWrongKeyRejected(t *testing.T) {
	script, _ := osReadFile("script.js")
	cfg, _, _, _ := build(t, script)

	wrong := make([]byte, 32)
	rand.Read(wrong)
	cfg.Fetcher = &staticFetcher{
		payload: cfg.Fetcher.(*staticFetcher).payload,
		key:     wrong,
	}

	l := runtime.New(cfg)
	if err := l.Boot(context.Background(), runtime.FetchRequest{}); !errors.Is(err, runtime.ErrDecrypt) {
		t.Fatalf("错误密钥必须被拒，实际: %v", err)
	}
}

func TestExpiredPayloadRejected(t *testing.T) {
	script, _ := osReadFile("script.js")
	cfg, _, _, body := build(t, script)

	body.NotAfter = time.Now().Add(-time.Hour).Unix()
	cfg.Fetcher = &staticFetcher{payload: body, key: cfg.Fetcher.(*staticFetcher).key}

	l := runtime.New(cfg)
	if err := l.Boot(context.Background(), runtime.FetchRequest{}); !errors.Is(err, runtime.ErrDenied) {
		t.Fatalf("过期载荷必须被拒，实际: %v", err)
	}
}

func TestScriptErrorPropagates(t *testing.T) {
	// 脚本语法错误：引擎应报错，且包装成 ErrEngineFailure
	cfg, _, _, _ := build(t, []byte(`this is not valid javascript {{{`))
	l := runtime.New(cfg)
	err := l.Boot(context.Background(), runtime.FetchRequest{})
	if !errors.Is(err, runtime.ErrEngineFailure) {
		t.Fatalf("脚本错误应包装为 ErrEngineFailure，实际: %v", err)
	}
}

func TestHostUnknownFunctionFails(t *testing.T) {
	cfg, _, _, _ := build(t, []byte(`hostCall("no_such_function", 1);`))
	l := runtime.New(cfg)
	err := l.Boot(context.Background(), runtime.FetchRequest{})
	if err == nil {
		t.Fatal("调用未注册的宿主函数应失败")
	}
}

// osReadFile 避免与 runtime 包内的 import 冲突。
func osReadFile(p string) ([]byte, error) {
	return readFile(p)
}
