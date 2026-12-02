// Command app-client 是真实用户会拿到的 exe。
//
// 这个二进制里【没有任何业务逻辑】。它只做五件事：
//  1. 向服务端取验签公钥
//  2. 用卡密换租约
//  3. 请求加密脚本
//  4. 验签 → 解密 → 交给 JS 引擎执行
//  5. 把执行结果上报
//
// 业务逻辑（喊话、扫描、挖掘……）全部在服务端，每次启动时才下发。
// 反编译这个 exe 拿不到任何功能实现。
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	goruntime "runtime"
	"strings"
	"time"

	apprt "github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
)

var (
	version = "dev"
	buildID = "local"
)

func main() {
	server := flag.String("server", "http://127.0.0.1:8443", "服务端地址")
	card := flag.String("card", "", "卡密")
	device := flag.String("device", "", "设备 ID（留空则用机器指纹）")
	script := flag.String("script", "chat.js", "要执行的脚本")
	verbose := flag.Bool("v", false, "详细日志")
	showVer := flag.Bool("version", false, "显示版本")
	flag.Parse()

	if *showVer {
		fmt.Printf("app-client %s (build %s, %s/%s)\n", version, buildID, goruntime.GOOS, goruntime.GOARCH)
		return
	}
	if *card == "" {
		*card = os.Getenv("APP_CARD")
	}
	if *card == "" {
		fmt.Println("用法: app-client -card <卡密> [-server <地址>]")
		fmt.Println("  或设置环境变量 APP_CARD")
		os.Exit(2)
	}
	if *device == "" {
		*device = machineID()
	}

	fmt.Println("╔══════════════════════════════════════════════╗")
	fmt.Println("║  应用加载器                                   ║")
	fmt.Println("╚══════════════════════════════════════════════╝")
	fmt.Printf("  版本:   %s (%s)\n", version, buildID)
	fmt.Printf("  平台:   %s/%s\n", goruntime.GOOS, goruntime.GOARCH)
	fmt.Printf("  服务端: %s\n", *server)
	fmt.Printf("  设备:   %s\n", shorten(*device, 16))
	fmt.Printf("  卡密:   %s\n\n", redact(*card))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. 加载预置的签名信任根。启动时绝不再从网络取信任根：APP_TRUST_ROOT
	//    必须由带外渠道（配置/本地信任文件）预置，缺失或非法即拒绝启动。
	pub, err := loadTrustRoot(os.Getenv("APP_TRUST_ROOT"))
	if err != nil {
		fatalf("信任根不可用: %v", err)
	}
	fmt.Printf("[1/5] 信任根已预置: %s...\n", base64.RawURLEncoding.EncodeToString(pub)[:16])

	// /pubkey 仅作诊断：若服务端返回的公钥与预置信任根不一致，立即拒绝。
	if err := checkServerPubKey(ctx, *server, pub); err != nil {
		fatalf("服务端公钥与预置信任根不一致: %v", err)
	}

	// 2. 卡密换租约（租约签名同样用预置信任根验签）
	lease, err := verifyCard(ctx, *server, *card, *device, pub)
	if err != nil {
		fatalf("卡密验证失败: %v", err)
	}
	fmt.Printf("[2/5] 卡密验证通过，会话: %s\n", shorten(lease.SessionID, 12))

	// 3. 请求脚本
	progress := "正在下发业务逻辑"
	if *verbose {
		progress += " (" + *script + ")"
	}
	fmt.Printf("[3/5] %s...\n", progress)

	// 4. 组装加载器
	host := newHost(newReporter(*server, *device))
	engine := runtimejs.New()
	engine.Timeout = 30 * time.Second

	loader := apprt.New(apprt.Config{
		Engine: engine,
		Fetcher: &httpFetcher{
			base: *server, card: *card, device: *device, script: *script,
			lease: lease,
		},
		Verifier: &ed25519Verifier{pub: pub},
		Host:     host,
		Strict:   true,
	})

	start := time.Now()
	if err := loader.Boot(ctx, apprt.FetchRequest{
		DeviceID: *device,
		BuildID:  buildID,
		Nonce:    nonce(),
	}); err != nil {
		fatalf("启动失败: %v", err)
	}
	elapsed := time.Since(start)

	fmt.Printf("\n[4/5] 业务执行完成\n")
	fmt.Println("┌──────────────────────────────────────────────┐")
	for _, l := range host.logs {
		fmt.Printf("│ [%-5s] %s\n", pad(l.level, 5), l.msg)
	}
	fmt.Println("└──────────────────────────────────────────────┘")

	fmt.Printf("\n[5/5] 统计\n")
	fmt.Printf("  耗时:   %v\n", elapsed)
	fmt.Printf("  调用:   %d 次宿主函数\n", host.calls)
	fmt.Printf("  上报:   %d 条\n", host.reports)
	fmt.Println("\n完成。")
}

// ────────────────────────────────────────────────────────
// HTTP 交互
// ────────────────────────────────────────────────────────

type leaseResp struct {
	Payload    string
	Signature  string
	SessionID  string
	decryptKey []byte // 从已验签租约中取出的 32 字节解密密钥
}

func fetchPubKey(ctx context.Context, base string) (string, error) {
	var out struct {
		PublicKey string `json:"public_key"`
	}
	if err := getJSON(ctx, base+"/pubkey", &out); err != nil {
		return "", err
	}
	return out.PublicKey, nil
}

// loadTrustRoot 从带外预置的 base64url 公钥解析签名信任根。空值或非法值都
// 直接拒绝，绝不在运行时从网络兜底。
func loadTrustRoot(b64 string) (ed25519.PublicKey, error) {
	if b64 == "" {
		return nil, fmt.Errorf("APP_TRUST_ROOT 未设置：必须预置签名根公钥")
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("APP_TRUST_ROOT 不是合法 base64url: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("APP_TRUST_ROOT 必须是 %d 字节 Ed25519 公钥", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// checkServerPubKey 把服务端 /pubkey 当作诊断信息与预置信任根比对。取不到
// 只提示不阻塞（信任仍以 pin 为准）；取到但不匹配则拒绝，防 MITM 下发自签
// 公钥。
func checkServerPubKey(ctx context.Context, base string, pinned ed25519.PublicKey) error {
	pubB64, err := fetchPubKey(ctx, base)
	if err != nil {
		fmt.Printf("[诊断] /pubkey 不可用（忽略，信任根已 pin）: %v\n", err)
		return nil
	}
	pubRaw, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("服务端公钥格式错误")
	}
	if !bytes.Equal(pubRaw, pinned) {
		return fmt.Errorf("服务端公钥与预置信任根不一致")
	}
	return nil
}

func verifyCard(ctx context.Context, base, card, device string, pub ed25519.PublicKey) (*leaseResp, error) {
	body := map[string]any{
		"card_key":    card,
		"device_id":   device,
		"nonce":       nonce(),
		"build_id":    buildID,
		"bind_server": "demo-server",
	}
	var out struct {
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
		SessionID string `json:"session_id"`
		Code      string `json:"code"`
		Message   string `json:"message"`
	}
	if err := postJSON(ctx, base+"/api/v4/verify", body, &out); err != nil {
		return nil, err
	}
	if out.Payload == "" {
		return nil, fmt.Errorf("%s: %s", out.Code, out.Message)
	}

	// 租约签名必须与预置信任根一致，防止 MITM 用自签租约替换。
	payload, err := base64.RawURLEncoding.DecodeString(out.Payload)
	if err != nil {
		return nil, fmt.Errorf("租约 payload 编码错误")
	}
	sig, err := base64.RawURLEncoding.DecodeString(out.Signature)
	if err != nil {
		return nil, fmt.Errorf("租约签名编码错误")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return nil, fmt.Errorf("租约签名无效（信任根不匹配）")
	}
	key, err := decryptKeyFromLeasePayload(payload)
	if err != nil {
		return nil, err
	}
	return &leaseResp{Payload: out.Payload, Signature: out.Signature, SessionID: out.SessionID, decryptKey: key}, nil
}

// decryptKeyFromLeasePayload 从已验签的租约 payload 中取出 32 字节解密密钥。
// 该密钥只能来自签名校验通过后的租约，绝不再走无鉴权的 /program/key。
func decryptKeyFromLeasePayload(payload []byte) ([]byte, error) {
	var grant struct {
		Services []struct {
			DecryptKey string `json:"decrypt_key"`
		} `json:"services"`
	}
	if err := json.Unmarshal(payload, &grant); err != nil {
		return nil, fmt.Errorf("租约 payload 解析失败")
	}
	if len(grant.Services) == 0 || grant.Services[0].DecryptKey == "" {
		return nil, fmt.Errorf("租约未包含解密密钥")
	}
	key, err := base64.RawURLEncoding.DecodeString(grant.Services[0].DecryptKey)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("租约解密密钥格式错误")
	}
	return key, nil
}

// httpFetcher 实现 apprt.Fetcher。
type httpFetcher struct {
	base   string
	card   string
	device string
	script string
	lease  *leaseResp
}

func (f *httpFetcher) Name() string { return "http/app-v1" }

func (f *httpFetcher) Fetch(ctx context.Context, _ apprt.FetchRequest) (apprt.SignedPayload, error) {
	var out apprt.SignedPayload
	body := map[string]any{
		"script_name": f.script,
		"device_id":   f.device,
	}
	if err := postJSON(ctx, f.base+"/program", body, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (f *httpFetcher) Key(ctx context.Context, p apprt.SignedPayload) ([]byte, error) {
	// 解密密钥来自已验签的租约，不再调用无鉴权的 /program/key 取密钥。
	if len(f.lease.decryptKey) != 32 {
		return nil, fmt.Errorf("租约未包含 32 字节解密密钥")
	}
	return f.lease.decryptKey, nil
}

// ────────────────────────────────────────────────────────
// 验签
// ────────────────────────────────────────────────────────

type ed25519Verifier struct{ pub ed25519.PublicKey }

func (v *ed25519Verifier) Name() string { return "ed25519/v1" }

func (v *ed25519Verifier) Verify(payload, sig []byte) error {
	if !ed25519.Verify(v.pub, payload, sig) {
		return fmt.Errorf("签名无效")
	}
	return nil
}

// ────────────────────────────────────────────────────────
// 宿主能力（这里只做日志与上报，不含业务逻辑）
// ────────────────────────────────────────────────────────

type logLine struct{ level, msg string }

type host struct {
	logs     []logLine
	calls    int
	reports  int
	reporter *reporter
}

func newHost(r *reporter) *host { return &host{reporter: r} }

func (h *host) Now() time.Time { return time.Now() }

func (h *host) Log(level, msg string) {
	h.logs = append(h.logs, logLine{level, msg})
}

// Call 是脚本能触达的全部能力。每个函数都只是模拟实现 ——
// 真实版本应替换为对目标进程的操作。
func (h *host) Call(name string, args []any) (any, error) {
	h.calls++
	switch name {
	case "get_session":
		return map[string]any{
			"player_name": "DemoPlayer",
			"server":      "demo-server",
		}, nil
	case "chat_cooldown":
		return map[string]any{"sec": 0, "remain": 5}, nil
	case "send_chat":
		text := argString(args, 0)
		return map[string]any{"ok": true, "msg": "已发送: " + text}, nil
	case "scan_region":
		return map[string]any{"found": 7, "ms": 6}, nil
	case "report":
		h.reports++
		if h.reporter != nil {
			var data any
			if len(args) > 0 {
				data = args[0]
			}
			h.reporter.Send(data)
		}
		return map[string]any{"ok": true}, nil
	}
	return nil, fmt.Errorf("未知宿主函数: %s", name)
}

func argString(args []any, i int) string {
	if i >= len(args) {
		return ""
	}
	if s, ok := args[i].(string); ok {
		return s
	}
	return fmt.Sprintf("%v", args[i])
}

// reporter 把脚本结果发回服务端。
type reporter struct {
	base   string
	device string
}

func newReporter(base, device string) *reporter {
	return &reporter{base: base, device: device}
}

func (r *reporter) Send(data any) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	postJSON(ctx, r.base+"/report", map[string]any{"device": r.device, "data": data}, nil)
}

// ────────────────────────────────────────────────────────
// 工具
// ────────────────────────────────────────────────────────

func getJSON(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func postJSON(ctx context.Context, url string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

// machineID 生成稳定的机器指纹（不含任何个人信息）。
func machineID() string {
	var parts []string
	if h, err := os.Hostname(); err == nil {
		parts = append(parts, h)
	}
	parts = append(parts, goruntime.GOOS, goruntime.GOARCH)
	seed := strings.Join(parts, "|")
	// 简单确定性哈希
	sum := sha256Sum([]byte(seed))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func nonce() string {
	b := make([]byte, 16)
	if _, err := randRead(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func redact(s string) string {
	if len(s) <= 10 {
		return "***"
	}
	return s[:10] + "***"
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func pad(s string, n int) string {
	for len(s) < n {
		s += " "
	}
	return s
}

func fatalf(format string, args ...any) {
	fmt.Printf("\n[错误] "+format+"\n", args...)
	os.Exit(1)
}
