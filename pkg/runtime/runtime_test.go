package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
)

type fakeEngine struct {
	ran        bool
	source     []byte
	err        error
	panicNow   bool
	waitForCTX bool
}

func (e *fakeEngine) Name() string { return "fake" }
func (e *fakeEngine) Execute(ctx context.Context, src []byte, h HostBridge) error {
	e.ran = true
	e.source = append([]byte(nil), src...)
	if e.panicNow {
		panic("engine panic")
	}
	if e.waitForCTX {
		<-ctx.Done()
		return ctx.Err()
	}
	return e.err
}

type fakeHost struct {
	logs []string
}

func (h *fakeHost) Call(name string, args []Value) (Value, error) { return Null(), nil }
func (h *fakeHost) Log(level, msg string)                         { h.logs = append(h.logs, msg) }
func (h *fakeHost) Now() time.Time                                { return time.Unix(0, 0) }

// ---- envelope/v2 端到端构造（真实 Seal -> VerifyAndOpen，不可伪造） ----

type rtKeyResolver struct{ key []byte }

func (r rtKeyResolver) State(_ context.Context, _ []byte, _ uint64) (envelopev2.KeyState, error) {
	return envelopev2.KeyActive, nil
}
func (r rtKeyResolver) Resolve(_ context.Context, _ []byte, _ uint64) ([]byte, error) {
	return r.key, nil
}

type rtNonceStore struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (s *rtNonceStore) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := string(id.KeyKID) + "/" + id.SessionID + "/" + string(nonce)
	if s.seen[k] {
		return envelopev2.ErrNonce
	}
	s.seen[k] = true
	return nil
}

type rtReplay struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (r *rtReplay) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte, _ uint64) (envelopev2.ReplayReservation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := string(id.KeyKID) + "/" + id.SessionID + "/" + string(nonce)
	if r.seen[k] {
		return envelopev2.ReplayReservation{}, envelopev2.ErrReplay
	}
	r.seen[k] = true
	return envelopev2.ReplayReservation{}, nil
}

func (r *rtReplay) Commit(_ context.Context, _ envelopev2.ReplayReservation) error   { return nil }
func (r *rtReplay) Rollback(_ context.Context, _ envelopev2.ReplayReservation) error { return nil }

// mustVerified 走完整 Seal -> VerifyAndOpen 路径，得到真正验签通过的载荷。
// 测试里不能直接构造 VerifiedPayload（那正是要防的伪造），所以每个需要
// 「已验签载荷」的用例都从这里来。
func mustVerified(t *testing.T, kind string, plain []byte) envelopev2.VerifiedPayload {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ek [envelopev2.KeyLen]byte
	for i := range ek {
		ek[i] = byte(i + 1)
	}
	now := time.Now().Unix()
	c := envelopev2.Context{
		SigningKID:   []byte("signing-kid-1"),
		KeyKID:       []byte("key-kid-1"),
		KeyEpoch:     1,
		BuildID:      "build-1",
		ServerID:     "server-1",
		ComponentID:  "component-1",
		ArtifactID:   "artifact-1",
		SessionID:    "session-1",
		DeviceIDHash: []byte{0xde, 0xad, 0xbe, 0xef},
		IssuedAt:     uint64(now - 60),
		NotAfter:     uint64(now + 3600),
		Seq:          1,
		PayloadKind:  kind,
		EngineID:     "engine-1",
		VMOpcodes:    1,
		CapsDigest:   []byte{1, 2, 3},
	}
	s, err := envelopev2.NewSealer(priv, ek[:])
	if err != nil {
		t.Fatal(err)
	}
	s = s.WithNonceStore(&rtNonceStore{seen: map[string]bool{}})
	blob, err := s.Seal(context.Background(), plain, c)
	if err != nil {
		t.Fatal(err)
	}
	v := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(c.SigningKID): pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			string(c.SigningKID): {
				ComponentIDs: []string{c.ComponentID},
				ArtifactIDs:  []string{c.ArtifactID},
				EngineIDs:    []string{c.EngineID},
				PayloadKinds: []string{c.PayloadKind},
			},
		},
		Resolver: rtKeyResolver{key: ek[:]},
		Replay:   &rtReplay{seen: map[string]bool{}},
	})
	vp, err := v.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		t.Fatal(err)
	}
	return vp
}

func TestExecuteRequiresEngineAndHost(t *testing.T) {
	p := mustVerified(t, "script", []byte("x"))
	if err := New(Config{}).Execute(context.Background(), p); !errors.Is(err, ErrNoEngine) {
		t.Fatalf("want ErrNoEngine, got %v", err)
	}
	if err := New(Config{Engine: &fakeEngine{}}).Execute(context.Background(), p); !errors.Is(err, ErrNoHost) {
		t.Fatalf("want ErrNoHost, got %v", err)
	}
}

// TestVerifyAndOpenThenExecute 是 B1 的正向用例：只有走完整 Seal -> VerifyAndOpen
// 得到的载荷能进入执行引擎。
func TestVerifyAndOpenThenExecute(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})
	p := mustVerified(t, "script", []byte(`hostCall("echo", "x");`))
	if err := l.Execute(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !eng.ran {
		t.Fatal("verified payload must run")
	}
}

// TestExecuteRejectsForgedPayload 是 B1 的负向用例：未经过 VerifyAndOpen 的
// VerifiedPayload（零值即未验签）在旧实现里能直接执行，修复后必须在入口被
// 拒绝。修复后 Plaintext/Header 已未导出，外部包连伪造可执行载荷的字段都
// 碰不到，这里用零值代表“未验签”载荷。
func TestExecuteRejectsForgedPayload(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})
	forged := envelopev2.VerifiedPayload{}
	if err := l.Execute(context.Background(), forged); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("forged payload: want ErrNotAuthenticated, got %v", err)
	}
	if eng.ran {
		t.Fatal("forged payload must not run")
	}
}

func TestExecuteRunsScript(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})
	src := []byte("hello script")
	p := mustVerified(t, "script", src)
	if err := l.Execute(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !eng.ran {
		t.Fatal("engine should run")
	}
	if !bytes.Equal(eng.source, []byte("hello script")) {
		t.Fatalf("engine got %q", eng.source)
	}
}

// TestVerifiedPayloadImmutableAfterVerify 覆盖 BLOCKER：验签通过后，通过任何
// 公开路径（Plaintext()/Header() 访问器返回的副本）改写明文或 Header，都
// 不能改变本次真正被执行的内容。修复前 Plaintext/Header 是导出字段，改写后
// 会直接进入引擎；修复后访问器返回副本，改写只影响调用方手里的快照。
func TestVerifiedPayloadImmutableAfterVerify(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})

	original := []byte(`hostCall("echo", "original");`)
	p := mustVerified(t, "script", original)

	// 改写明文访问器返回的副本。
	pt := p.Plaintext()
	if len(pt) < len(original) {
		t.Fatalf("plaintext copy too short: %d", len(pt))
	}
	copy(pt, []byte(`hostCall("echo", "EVIL!!!");`))

	// 改写 Header 访问器返回的副本：把 PayloadKind 降级为 config，并改写
	// 一个 []byte 字段，模拟“把合法 config 换成 script / 篡改绑定字段”。
	hdr := p.Header()
	hdr.PayloadKind = "config"
	hdr.KeyKID[0] = 0xff

	if err := l.Execute(context.Background(), p); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !bytes.Equal(eng.source, original) {
		t.Fatalf("mutated plaintext reached engine: got %q, want %q", eng.source, original)
	}
}

// TestVerifiedPayloadAccessorsReturnIsolatedCopies 验证访问器每次都返回全新
// 副本：改一次返回值不影响后续读取，也不影响 payload 本身。
func TestVerifiedPayloadAccessorsReturnIsolatedCopies(t *testing.T) {
	p := mustVerified(t, "script", []byte(`hostCall("echo", "x");`))

	first := p.Plaintext()
	first[0] = 'X'
	second := p.Plaintext()
	if bytes.Equal(first, second) {
		t.Fatal("Plaintext() must return a fresh copy each call")
	}

	hdr := p.Header()
	hdr.PayloadKind = "config"
	if got := p.Header().PayloadKind; got != "script" {
		t.Fatalf("Header() must return a fresh copy: got %q, want %q", got, "script")
	}
}

func TestConfigRulesDoNotRunEngine(t *testing.T) {
	for _, kind := range []string{"config", "rules"} {
		t.Run(kind, func(t *testing.T) {
			eng := &fakeEngine{}
			host := &fakeHost{}
			l := New(Config{Engine: eng, Host: host})
			p := mustVerified(t, kind, []byte(`{"k":"v"}`))
			if err := l.Execute(context.Background(), p); err != nil {
				t.Fatalf("valid %s payload should parse: %v", kind, err)
			}
			if eng.ran {
				t.Fatalf("%s payload must not enter engine", kind)
			}
		})
	}
}

func TestConfigInvalidJSONRejected(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})
	if err := l.Execute(context.Background(), mustVerified(t, "config", []byte("not json"))); err == nil {
		t.Fatal("invalid config should be rejected")
	}
	if eng.ran {
		t.Fatal("engine must not run for invalid config")
	}
}

func TestUnknownPayloadKindRejected(t *testing.T) {
	eng := &fakeEngine{}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	if err := l.Execute(context.Background(), mustVerified(t, "wasm", []byte("x"))); !errors.Is(err, ErrPayloadKind) {
		t.Fatalf("want ErrPayloadKind, got %v", err)
	}
	if eng.ran {
		t.Fatal("engine must not run for unknown kind")
	}
}

func TestSourceTooLargeRejected(t *testing.T) {
	eng := &fakeEngine{}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	if err := l.Execute(context.Background(), mustVerified(t, "script", make([]byte, MaxSourceBytes+1))); !errors.Is(err, ErrSourceTooLarge) {
		t.Fatalf("want ErrSourceTooLarge, got %v", err)
	}
	if eng.ran {
		t.Fatal("engine must not run for oversized source")
	}
}

func TestEngineFailureWrapped(t *testing.T) {
	eng := &fakeEngine{err: errors.New("boom")}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	if err := l.Execute(context.Background(), mustVerified(t, "script", []byte("x"))); !errors.Is(err, ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
}

func TestEnginePanicIsRejected(t *testing.T) {
	eng := &fakeEngine{panicNow: true}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	err := l.Execute(context.Background(), mustVerified(t, "script", []byte("x")))
	if !errors.Is(err, ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
	if !eng.ran {
		t.Fatal("engine should have been entered before panicking")
	}
}

func TestExecuteRejectsCancelledContextBeforeEngine(t *testing.T) {
	eng := &fakeEngine{}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := l.Execute(ctx, mustVerified(t, "script", []byte("x")))
	if !errors.Is(err, ErrEngineFailure) || !errors.Is(err, context.Canceled) {
		t.Fatalf("want wrapped context.Canceled, got %v", err)
	}
	if eng.ran {
		t.Fatal("cancelled execution must not enter the engine")
	}
}

func TestExecutePropagatesEngineTimeout(t *testing.T) {
	eng := &fakeEngine{waitForCTX: true}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := l.Execute(ctx, mustVerified(t, "script", []byte("x")))
	if !errors.Is(err, ErrEngineFailure) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want wrapped context.DeadlineExceeded, got %v", err)
	}
	if !eng.ran {
		t.Fatal("engine should receive the bounded context")
	}
}

func TestBridgeDefaultDeny(t *testing.T) {
	b := NewBridge(nil, nil)
	if _, err := b.Call("any", nil); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("want ErrUnknownCapability, got %v", err)
	}
}

func TestBridgeTypedWhitelistAndBounds(t *testing.T) {
	b := NewBridge(nil, nil)
	called := false
	b.Register("ok", func(args []Value) (Value, error) {
		called = true
		return String("fine"), nil
	})
	if _, err := b.Call("ok", []Value{String("x")}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("capability should be called")
	}
	if _, err := b.Call("missing", nil); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("want ErrUnknownCapability, got %v", err)
	}

	tooMany := make([]Value, MaxHostArgs+1)
	if _, err := b.Call("ok", tooMany); !errors.Is(err, ErrHostArgLimit) {
		t.Fatalf("want ErrHostArgLimit, got %v", err)
	}
	if _, err := b.Call("ok", []Value{{Kind: 99}}); !errors.Is(err, ErrHostArgType) {
		t.Fatalf("want ErrHostArgType, got %v", err)
	}
}

func TestValueConstructors(t *testing.T) {
	if got := String("x"); got.Kind != KindString || got.Str != "x" {
		t.Fatalf("String = %+v", got)
	}
	if got := Int(42); got.Kind != KindInt || got.Int != 42 {
		t.Fatalf("Int = %+v", got)
	}
	if got := Bool(true); got.Kind != KindBool || !got.Bool {
		t.Fatalf("Bool = %+v", got)
	}
	if got := Null(); got.Kind != KindNull {
		t.Fatalf("Null = %+v", got)
	}
}

func TestBridgeLogSanitizesAndBounds(t *testing.T) {
	var level, msg string
	now := time.Unix(123, 0)
	b := NewBridge(func(gotLevel, gotMsg string) {
		level, msg = gotLevel, gotMsg
	}, func() time.Time { return now })
	b.Log("bad\nlevel", "hello\x00world"+strings.Repeat("x", MaxLogBytes))
	if strings.ContainsAny(level, "\n\x00") || strings.ContainsRune(msg, '\x00') {
		t.Fatalf("log was not sanitized: level=%q msg=%q", level, msg)
	}
	if len(msg) > MaxLogBytes {
		t.Fatalf("log length = %d, want <= %d", len(msg), MaxLogBytes)
	}
	if got := b.Now(); !got.Equal(now) {
		t.Fatalf("Now = %v, want %v", got, now)
	}
}

func TestBridgeRejectsOversizedNamesAndBadResults(t *testing.T) {
	b := NewBridge(nil, nil)
	if _, err := b.Call(strings.Repeat("n", MaxHostStringBytes+1), nil); !errors.Is(err, ErrHostArgLimit) {
		t.Fatalf("oversized capability name error = %v", err)
	}
	b.Register("bad-result", func([]Value) (Value, error) {
		return Value{Kind: 99}, nil
	})
	if _, err := b.Call("bad-result", nil); !errors.Is(err, ErrHostArgType) {
		t.Fatalf("bad capability result error = %v", err)
	}
}

func TestBridgeRegisterNilPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Register(nil) must panic")
		}
	}()
	NewBridge(nil, nil).Register("nil", nil)
}
