// Command featuretest 演示完整的功能测试链路：
//
//	服务端签发 envelope/v2 → 客户端验签解密 → 执行 → 上报
//
// 所有宿主能力都是模拟实现，不触碰任何真实进程或游戏。
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
)

func main() {
	fmt.Println("╔══════════════════════════════════════════════════════╗")
	fmt.Println("║  功能测试：服务端下发 → 加载器解密 → 执行 → 上报      ║")
	fmt.Println("╚══════════════════════════════════════════════════════╝")

	// ── 1. 服务端侧：准备密钥与签名 ──
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	key := make([]byte, envelopev2.KeyLen)
	rand.Read(key)
	fmt.Printf("[服务端] 公钥:   %s...\n", base64.RawURLEncoding.EncodeToString(pub)[:16])

	// ── 2. 服务端侧：读取脚本并组装 envelope/v2 Context ──
	script, err := os.ReadFile("examples/featuretest/script.js")
	if err != nil {
		log.Fatalf("读脚本: %v", err)
	}
	sealer, err := envelopev2.NewSealer(priv, key)
	if err != nil {
		log.Fatalf("构造 sealer: %v", err)
	}
	sealer = sealer.WithNonceStore(newMemNonceStore())

	capsDigest := sha256.Sum256([]byte("dig\x00scan\x00chat"))
	now := time.Now()
	ctx := envelopev2.Context{
		SigningKID:   pub,
		KeyKID:       []byte("feature-test-v1"),
		KeyEpoch:     1,
		BuildID:      "build-20261129",
		ServerID:     "server-demo",
		ComponentID:  "featuretest",
		ArtifactID:   "script.js",
		SessionID:    "sess_demo",
		DeviceIDHash: []byte("device-demo"),
		IssuedAt:     uint64(now.Unix()),
		NotAfter:     uint64(now.Add(10 * time.Minute).Unix()),
		Seq:          1,
		PayloadKind:  "script",
		EngineID:     "goja/es",
		VMOpcodes:    1,
		CapsDigest:   capsDigest[:],
	}
	blob, err := sealer.Seal(context.Background(), script, ctx)
	if err != nil {
		log.Fatalf("seal: %v", err)
	}
	fmt.Printf("[服务端] 脚本 %d 字节 → envelope %d 字节\n", len(script), len(blob))

	// ── 3. 客户端侧：envelope/v2 验签 + 解密 ──
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{string(pub): pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			string(pub): {
				ComponentIDs: []string{"featuretest"},
				ArtifactIDs:  []string{"script.js"},
				EngineIDs:    []string{"goja/es"},
				PayloadKinds: []string{"script"},
			},
		},
		Resolver: &staticResolver{key: key},
		Replay:   newMemReplay(),
	})
	vp, err := verifier.VerifyAndOpen(context.Background(), blob)
	if err != nil {
		log.Fatalf("[客户端] envelope/v2 校验失败: %v", err)
	}

	// ── 4. 客户端侧：执行已验证明文 ──
	host := newFeatureHost()
	engine := runtimejs.New()
	engine.Timeout = 10 * time.Second

	loader := runtime.New(runtime.Config{Engine: engine, Host: host})
	start := time.Now()
	if err := loader.Execute(context.Background(), vp); err != nil {
		log.Fatalf("[客户端] 启动失败: %v", err)
	}
	elapsed := time.Since(start)

	fmt.Println()
	fmt.Println("╔══════════════════════════════════════════════════════╗")
	fmt.Println("║  执行日志                                            ║")
	fmt.Println("╚══════════════════════════════════════════════════════╝")
	for _, l := range host.logs {
		fmt.Printf("  [%-5s] %s\n", l.level, l.msg)
	}

	fmt.Println()
	fmt.Println("╔══════════════════════════════════════════════════════╗")
	fmt.Println("║  宿主调用统计                                        ║")
	fmt.Println("╚══════════════════════════════════════════════════════╝")
	for name, n := range host.callCount {
		if n > 0 {
			fmt.Printf("  %-20s %d 次\n", name, n)
		}
	}
	fmt.Printf("  %-20s %d 次\n", "总计", host.total)

	fmt.Println()
	fmt.Printf("[统计] 全链路耗时 %v\n", elapsed)
	fmt.Println("[结果] 全部环节通过")
}

// ────────────────────────────────────────────────────────
// 宿主能力（全是模拟，不碰真实进程）
// ────────────────────────────────────────────────────────

type logLine struct{ level, msg string }

type featureHost struct {
	logs      []logLine
	callCount map[string]int
	total     int
	drills    int
}

func newFeatureHost() *featureHost {
	return &featureHost{callCount: map[string]int{}}
}

func (h *featureHost) Log(level, msg string) {
	h.logs = append(h.logs, logLine{level: sanitize(level, 32), msg: sanitize(msg, runtime.MaxLogBytes)})
}

func (h *featureHost) Now() time.Time { return time.Now() }

func (h *featureHost) Call(name string, args []runtime.Value) (runtime.Value, error) {
	h.total++
	h.callCount[name]++
	if len(args) > runtime.MaxHostArgs {
		return runtime.Value{}, runtime.ErrHostArgLimit
	}

	switch name {
	case "get_session":
		return runtime.String("sess_demo123"), nil
	case "get_server":
		return runtime.String("demo-server"), nil
	case "get_player":
		return runtime.String("TestPlayer"), nil
	case "list_capabilities":
		return runtime.String("dig,scan,chat"), nil
	case "simulate_dig":
		h.drills++
		return runtime.String("stone @ 10,64,-20"), nil
	case "scan_region":
		return runtime.Int(7), nil
	case "chat_cooldown":
		return runtime.Int(5), nil
	case "send_chat":
		text := ""
		if len(args) > 0 && args[0].Kind == runtime.KindString {
			text = args[0].Str
		}
		return runtime.String("已发送: " + text), nil
	case "report_state":
		return runtime.Bool(true), nil
	default:
		return runtime.Value{}, fmt.Errorf("%w: %q", runtime.ErrUnknownCapability, name)
	}
}

func sanitize(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

// ────────────────────────────────────────────────────────
// envelope/v2 本地测试替身
// ────────────────────────────────────────────────────────

type staticResolver struct {
	key []byte
}

func (r *staticResolver) State(context.Context, []byte, uint64) (envelopev2.KeyState, error) {
	return envelopev2.KeyActive, nil
}

func (r *staticResolver) Resolve(context.Context, []byte, uint64) ([]byte, error) {
	out := make([]byte, len(r.key))
	copy(out, r.key)
	return out, nil
}

type memNonceStore struct {
	mu   sync.Mutex
	seen map[string]bool
}

func newMemNonceStore() *memNonceStore {
	return &memNonceStore{seen: map[string]bool{}}
}

func (m *memNonceStore) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := string(id.KeyKID) + "/" + fmt.Sprint(id.KeyEpoch) + "/" + id.SessionID + "/" + string(nonce)
	if m.seen[k] {
		return envelopev2.ErrNonce
	}
	m.seen[k] = true
	return nil
}

type memReplay struct {
	mu        sync.Mutex
	nonceSeen map[string]bool
	maxSeq    map[string]uint64
}

func newMemReplay() *memReplay {
	return &memReplay{nonceSeen: map[string]bool{}, maxSeq: map[string]uint64{}}
}

func (m *memReplay) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte, seq uint64) (envelopev2.ReplayReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ik := string(id.KeyKID) + "/" + fmt.Sprint(id.KeyEpoch) + "/" + id.SessionID
	nk := ik + "/" + string(nonce)
	if m.nonceSeen[nk] {
		return envelopev2.ReplayReservation{}, envelopev2.ErrReplay
	}
	if prev, ok := m.maxSeq[ik]; ok && seq <= prev {
		return envelopev2.ReplayReservation{}, envelopev2.ErrSeq
	}
	m.nonceSeen[nk] = true
	m.maxSeq[ik] = seq
	return envelopev2.ReplayReservation{}, nil
}

func (m *memReplay) Commit(_ context.Context, r envelopev2.ReplayReservation) error {
	// 内存实现里 Reserve 已经把 nonce/seq 记为已占用，提交无需额外动作。
	return nil
}

func (m *memReplay) Rollback(_ context.Context, r envelopev2.ReplayReservation) error {
	// 刻意不回滚（过度保留）：失败信封的 nonce/seq 仍保留，防重放方向保守取舍。
	return nil
}
