package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
)

type testEnvelope struct {
	blob []byte
	pub  ed25519.PublicKey
	key  []byte
}

func buildEnvelope(t *testing.T, script []byte, mutate func(*envelopev2.Context)) testEnvelope {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, envelopev2.KeyLen)
	rand.Read(key)

	sealer, err := envelopev2.NewSealer(priv, key)
	if err != nil {
		t.Fatal(err)
	}
	sealer = sealer.WithNonceStore(newMemNonceStore())

	capsDigest := sha256.Sum256([]byte("dig\x00scan\x00chat"))
	now := time.Now()
	ctx := envelopev2.Context{
		SigningKID:   pub,
		KeyKID:       []byte("feature-test-v1"),
		KeyEpoch:     1,
		BuildID:      "build-test",
		ServerID:     "server-demo",
		ComponentID:  "featuretest",
		ArtifactID:   "script.js",
		SessionID:    "sess_test",
		DeviceIDHash: []byte("device-test"),
		IssuedAt:     uint64(now.Unix()),
		NotAfter:     uint64(now.Add(10 * time.Minute).Unix()),
		Seq:          1,
		PayloadKind:  "script",
		EngineID:     "goja/es",
		VMOpcodes:    1,
		CapsDigest:   capsDigest[:],
	}
	if mutate != nil {
		mutate(&ctx)
	}
	blob, err := sealer.Seal(context.Background(), script, ctx)
	if err != nil {
		t.Fatal(err)
	}
	return testEnvelope{blob: blob, pub: pub, key: key}
}

func newLoader(t *testing.T) (*runtime.Loader, *featureHost) {
	t.Helper()
	host := newFeatureHost()
	loader := runtime.New(runtime.Config{Engine: runtimejs.New(), Host: host})
	return loader, host
}

func verify(t *testing.T, env testEnvelope, key []byte, replay *memReplay) (envelopev2.VerifiedPayload, error) {
	t.Helper()
	resolver := &staticResolver{key: key}
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(env.pub): env.pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			string(env.pub): {
				ComponentIDs: []string{"featuretest"},
				ArtifactIDs:  []string{"script.js"},
				EngineIDs:    []string{"goja/es"},
				PayloadKinds: []string{"script"},
			},
		},
		Resolver: resolver,
		Replay:   replay,
	})
	return verifier.VerifyAndOpen(context.Background(), env.blob)
}

func TestFullChain(t *testing.T) {
	script, err := osReadFile("script.js")
	if err != nil {
		t.Fatal(err)
	}
	env := buildEnvelope(t, script, nil)
	vp, err := verify(t, env, env.key, newMemReplay())
	if err != nil {
		t.Fatalf("envelope 应通过: %v", err)
	}
	loader, host := newLoader(t)
	if err := loader.Execute(context.Background(), vp); err != nil {
		t.Fatalf("全链路应通过: %v", err)
	}
	if host.total == 0 {
		t.Fatal("宿主应被调用")
	}
	if host.callCount["send_chat"] != 1 {
		t.Fatalf("send_chat 应调用 1 次，实际 %d", host.callCount["send_chat"])
	}
}

func TestTamperedEnvelopeRejected(t *testing.T) {
	script, _ := osReadFile("script.js")
	env := buildEnvelope(t, script, nil)
	raw := append([]byte(nil), env.blob...)
	raw[len(raw)/2] ^= 0xFF
	env.blob = raw
	if _, err := verify(t, env, env.key, newMemReplay()); err == nil {
		t.Fatal("篡改 envelope 必须被拒")
	}
}

func TestWrongKeyRejected(t *testing.T) {
	script, _ := osReadFile("script.js")
	env := buildEnvelope(t, script, nil)
	wrong := make([]byte, envelopev2.KeyLen)
	rand.Read(wrong)
	if _, err := verify(t, env, wrong, newMemReplay()); !errors.Is(err, envelopev2.ErrAEAD) {
		t.Fatalf("错误密钥应返回 ErrAEAD，实际: %v", err)
	}
}

func TestExpiredEnvelopeRejected(t *testing.T) {
	script, _ := osReadFile("script.js")
	env := buildEnvelope(t, script, func(c *envelopev2.Context) {
		c.IssuedAt = uint64(time.Now().Add(-2 * time.Hour).Unix())
		c.NotAfter = uint64(time.Now().Add(-time.Hour).Unix())
	})
	if _, err := verify(t, env, env.key, newMemReplay()); !errors.Is(err, envelopev2.ErrStale) {
		t.Fatalf("过期 envelope 应返回 ErrStale，实际: %v", err)
	}
}

func TestScriptErrorPropagates(t *testing.T) {
	env := buildEnvelope(t, []byte(`this is not valid javascript {{{`), nil)
	vp, err := verify(t, env, env.key, newMemReplay())
	if err != nil {
		t.Fatal(err)
	}
	loader, _ := newLoader(t)
	if err := loader.Execute(context.Background(), vp); !errors.Is(err, runtime.ErrEngineFailure) {
		t.Fatalf("脚本错误应包装为 ErrEngineFailure，实际: %v", err)
	}
}

func TestHostUnknownFunctionFails(t *testing.T) {
	env := buildEnvelope(t, []byte(`hostCall("no_such_function", 1);`), nil)
	vp, err := verify(t, env, env.key, newMemReplay())
	if err != nil {
		t.Fatal(err)
	}
	loader, _ := newLoader(t)
	if err := loader.Execute(context.Background(), vp); err == nil {
		t.Fatal("调用未注册的宿主函数应失败")
	}
}

// osReadFile 避免与 runtime 包内的 import 冲突。
func osReadFile(p string) ([]byte, error) {
	return readFile(p)
}
