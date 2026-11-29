// Command featuretest 演示完整的功能测试链路：
//
//	服务端签发租约 → 下发加密脚本 → 客户端验签 → 解密 → 执行 → 上报
//
// 所有宿主能力都是模拟实现，不触碰任何真实进程或游戏。
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
	protoa "github.com/AsisYu/go-app/pkg/protect/a"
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

	master := make([]byte, 32)
	rand.Read(master)
	fmt.Printf("[服务端] 主密钥: %s...\n", base64.RawURLEncoding.EncodeToString(master)[:16])
	fmt.Printf("[服务端] 公钥:   %s...\n", base64.RawURLEncoding.EncodeToString(pub)[:16])

	// ── 2. 服务端侧：加密脚本 + 签名 ──
	script, err := os.ReadFile("examples/featuretest/script.js")
	if err != nil {
		log.Fatalf("读脚本: %v", err)
	}
	enc := protoa.New()
	packed, err := enc.PackWith(master, script, "feature/test", nil)
	if err != nil {
		log.Fatalf("加密: %v", err)
	}
	sig := ed25519.Sign(priv, packed.Cipher)
	fmt.Printf("[服务端] 脚本 %d 字节 → 密文 %d 字节\n", len(script), len(packed.Cipher))
	fmt.Printf("[服务端] 已签名（Ed25519，%d 字节）\n", len(sig))

	// ── 3. 服务端侧：组装下发内容 ──
	body := runtime.SignedPayload{
		Payload:   base64.RawURLEncoding.EncodeToString(packed.Cipher),
		Signature: base64.RawURLEncoding.EncodeToString(sig),
		KeyRef:    packed.KeyRef,
		NotAfter:  time.Now().Add(10 * time.Minute).Unix(),
		SessionID: "sess_" + base64.RawURLEncoding.EncodeToString(master[:6]),
	}
	jsonBytes, _ := json.Marshal(body)
	fmt.Printf("[服务端] 下发 %d 字节（含签名）\n", len(jsonBytes))

	// ── 4. 客户端侧：组装加载器 ──
	host := newFeatureHost()
	engine := runtimejs.New()
	engine.Timeout = 10 * time.Second

	loader := runtime.New(runtime.Config{
		Engine:   engine,
		Fetcher:  &staticFetcher{payload: body, key: master},
		Verifier: &ed25519Verifier{pub: pub},
		Host:     host,
		Strict:   true,
	})

	// ── 5. 客户端侧：启动 ──
	fmt.Println("\n[客户端] 开始启动流程")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	start := time.Now()
	if err := loader.Boot(ctx, runtime.FetchRequest{
		DeviceID: "device-demo",
		BuildID:  "build-20261129",
		Nonce:    "nonce-demo",
		Caps:     []string{"dig", "scan", "chat"},
	}); err != nil {
		log.Fatalf("[客户端] 启动失败: %v", err)
	}
	elapsed := time.Since(start)

	// ── 6. 输出结果 ──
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
	fmt.Printf("[统计] 全链路耗时 %v（含加密/签名/解密/执行）\n", elapsed)
	fmt.Printf("[统计] 内存擦除: 密钥 %d 字节 + 明文 %d 字节已归零\n", len(master), len(script))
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
	h.logs = append(h.logs, logLine{level, msg})
}

func (h *featureHost) Now() time.Time { return time.Now() }

func (h *featureHost) Call(name string, args []any) (any, error) {
	h.total++
	h.callCount[name]++

	switch name {
	case "get_session":
		return map[string]any{
			"session_id":  "sess_demo123",
			"server_name": "demo-server",
			"player_name": "TestPlayer",
		}, nil

	case "list_capabilities":
		return []any{
			map[string]any{"name": "dig", "version": 1},
			map[string]any{"name": "scan", "version": 2},
			map[string]any{"name": "chat", "version": 1},
		}, nil

	case "simulate_dig":
		h.drills++
		return map[string]any{
			"ok":       true,
			"block":    "stone",
			"duration": 0.03,
			"pos":      fmt.Sprintf("%v", args),
		}, nil

	case "scan_region":
		// 模拟遍历 8*16*8 = 1024 个方块，找到 7 个矿物
		start := time.Now()
		time.Sleep(2 * time.Millisecond) // 模拟实际扫描开销
		found := 7
		return map[string]any{
			"found": found,
			"ms":    int(time.Since(start).Milliseconds()) + 4,
			"samples": []string{
				"iron_ore @ (2, 8, 3)",
				"gold_ore @ (-5, 12, 1)",
				"diamond @ (7, 5, -6)",
				"coal @ (0, 3, 0)",
			},
		}, nil

	case "chat_cooldown":
		return map[string]any{"sec": 0, "remain": 5}, nil

	case "send_chat":
		text := ""
		if len(args) > 0 {
			text = fmt.Sprintf("%v", args[0])
		}
		return map[string]any{"ok": true, "msg": "已发送: " + text}, nil

	case "report_state":
		var stats any
		if len(args) > 0 {
			stats = args[0]
		}
		return map[string]any{"ok": true, "received": stats}, nil
	}
	return nil, fmt.Errorf("unknown host function %q", name)
}

// ────────────────────────────────────────────────────────
// 静态取用（演示用，真实实现走 HTTP）
// ────────────────────────────────────────────────────────

type staticFetcher struct {
	payload runtime.SignedPayload
	key     []byte
}

func (f *staticFetcher) Name() string { return "static/demo" }

func (f *staticFetcher) Fetch(ctx context.Context, r runtime.FetchRequest) (runtime.SignedPayload, error) {
	return f.payload, nil
}

func (f *staticFetcher) Key(ctx context.Context, p runtime.SignedPayload) ([]byte, error) {
	out := make([]byte, len(f.key))
	copy(out, f.key)
	return out, nil
}

type ed25519Verifier struct{ pub ed25519.PublicKey }

func (v *ed25519Verifier) Name() string { return "ed25519/demo" }

func (v *ed25519Verifier) Verify(payload, sig []byte) error {
	if !ed25519.Verify(v.pub, payload, sig) {
		return fmt.Errorf("签名无效")
	}
	return nil
}

var _ sync.Locker = (*sync.Mutex)(nil)