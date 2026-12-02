// Command app-client 是真实用户会拿到的 exe。
//
// 这个二进制里【没有任何业务逻辑】。它只做：
//  1. 预置验签信任根
//  2. 用卡密换租约
//  3. 请求 envelope/v2 加密程序
//  4. envelope/v2 验签 + 解密
//  5. 交给受控的 JS 引擎执行并上报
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
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/lease"
	apprt "github.com/AsisYu/go-app/pkg/runtime"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
	"github.com/AsisYu/go-app/pkg/session"
)

var (
	version = "dev"
	buildID = "local"
)

func main() {
	os.Exit(runMain(os.Args[1:]))
}

func runMain(args []string) int {
	flags := flag.NewFlagSet("app-client", flag.ContinueOnError)
	server := flags.String("server", "http://127.0.0.1:8443", "服务端地址")
	card := flags.String("card", "", "卡密")
	device := flags.String("device", "", "设备 ID（留空则用机器指纹）")
	script := flags.String("script", "chat.js", "要执行的脚本")
	verbose := flags.Bool("v", false, "详细日志")
	showVer := flags.Bool("version", false, "显示版本")
	maxmem := flags.Int("maxmem", 0, "限制进程地址空间上限（MiB，0=不限制；仅 Linux 生效）")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *showVer {
		fmt.Printf("app-client %s (build %s, %s/%s)\n", version, buildID, goruntime.GOOS, goruntime.GOARCH)
		return 0
	}

	// -maxmem 用 RLIMIT_AS 给进程设一个粗粒度地址空间上限，作为 goja 无硬堆上限
	// 的兜底。它不是完整内存隔离：脚本触顶后通常是分配失败导致进程终止，而不是
	// 一个可恢复的拒绝错误。
	if *maxmem > 0 {
		if err := applyMemoryLimit(int64(*maxmem) << 20); err != nil {
			fmt.Printf("[警告] 无法应用内存上限: %v\n", err)
		}
	}

	if *card == "" {
		*card = os.Getenv("APP_CARD")
	}
	if *card == "" {
		fmt.Fprintln(os.Stderr, "用法: app-client -card <卡密> [-server <地址>]")
		fmt.Fprintln(os.Stderr, "  或设置环境变量 APP_CARD")
		return 2
	}
	if *device == "" {
		*device = machineID()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := runClient(ctx, clientOptions{
		server:  *server,
		card:    *card,
		device:  *device,
		script:  *script,
		verbose: *verbose,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	return 0
}

type clientOptions struct {
	server  string
	card    string
	device  string
	script  string
	verbose bool
}

func runClient(ctx context.Context, opts clientOptions) error {
	fmt.Println("╔══════════════════════════════════════════════╗")
	fmt.Println("║  应用加载器                                   ║")
	fmt.Println("╚══════════════════════════════════════════════╝")
	fmt.Printf("  版本:   %s (%s)\n", version, buildID)
	fmt.Printf("  平台:   %s/%s\n", goruntime.GOOS, goruntime.GOARCH)
	fmt.Printf("  服务端: %s\n", opts.server)
	fmt.Printf("  设备:   %s\n", shorten(opts.device, 16))
	fmt.Printf("  卡密:   %s\n\n", redact(opts.card))

	// 1. 加载预置的签名信任根。启动时绝不再从网络取信任根：APP_TRUST_ROOT
	//    必须由带外渠道（配置/本地信任文件）预置，缺失或非法即拒绝启动。
	pub, err := loadTrustRoot(os.Getenv("APP_TRUST_ROOT"))
	if err != nil {
		return fmt.Errorf("信任根不可用: %w", err)
	}
	fmt.Printf("[1/5] 信任根已预置: %s...\n", base64.RawURLEncoding.EncodeToString(pub)[:16])

	// /pubkey 仅作诊断：若服务端返回的公钥与预置信任根不一致，立即拒绝。
	if err := checkServerPubKey(ctx, opts.server, pub); err != nil {
		return fmt.Errorf("服务端公钥与预置信任根不一致: %w", err)
	}

	// 2. 卡密换取带会话公钥的签名租约；解密密钥由双方 ECDH 派生。
	clientPair, err := session.NewEphemeralPair()
	if err != nil {
		return fmt.Errorf("生成临时会话密钥失败: %w", err)
	}
	sessionLease, err := verifyCard(ctx, opts.server, opts.card, opts.device, pub, clientPair)
	if err != nil {
		return fmt.Errorf("卡密验证失败: %w", err)
	}
	fmt.Printf("[2/5] 卡密验证通过，会话: %s\n", shorten(sessionLease.SessionID, 12))

	// 3. 请求 envelope/v2 程序
	progress := "正在下发业务逻辑"
	if opts.verbose {
		progress += " (" + opts.script + ")"
	}
	fmt.Printf("[3/5] %s...\n", progress)

	blob, err := fetchProgram(ctx, opts.server, sessionLease.SessionID, opts.device, buildID, nonce(), []string{"general", "chat"}, opts.script)
	if err != nil {
		return fmt.Errorf("获取程序失败: %w", err)
	}

	// 4. envelope/v2 验签 + 解密；只有 VerifiedPayload 能进入执行路径。
	//    解密密钥来自已验签的租约，绝不再走无鉴权的 /program/key。
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: map[string]ed25519.PublicKey{"app-signing": pub},
		SigningScopes: map[string]envelopev2.SigningScope{
			"app-signing": {
				ComponentIDs: []string{"app"},
				ArtifactIDs:  []string{"chat.js"},
				EngineIDs:    []string{"goja/es"},
				PayloadKinds: []string{"script"},
			},
		},
		Resolver: &leaseKeyResolver{key: sessionLease.decryptKey},
		Replay:   newMemReplay(),
	})
	vp, err := verifier.VerifyAndOpen(ctx, blob)
	if err != nil {
		return fmt.Errorf("envelope/v2 校验失败: %w", err)
	}

	host := newHost(newReporter(opts.server, opts.device))
	engine := runtimejs.New()
	engine.Timeout = 30 * time.Second

	loader := apprt.New(apprt.Config{Engine: engine, Host: host})
	start := time.Now()
	if err := loader.Execute(ctx, vp); err != nil {
		return fmt.Errorf("启动失败: %w", err)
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
	return nil
}

// ────────────────────────────────────────────────────────
// HTTP 交互
// ────────────────────────────────────────────────────────

type sessionResp struct {
	SessionID  string
	decryptKey []byte
}

func fetchPubKey(ctx context.Context, base string) (string, error) {
	var out struct {
		PublicKey string `json:"public_key"`
	}
	if err := getJSON(ctx, base+"/pubkey", &out); err != nil {
		return "", err
	}
	if out.PublicKey == "" {
		return "", fmt.Errorf("empty public key")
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

func verifyCard(
	ctx context.Context,
	base, card, device string,
	pub ed25519.PublicKey,
	clientPair *session.Pair,
) (*sessionResp, error) {
	clientPub := base64.RawURLEncoding.EncodeToString(clientPair.Public[:])
	body := map[string]any{
		"card_key":    card,
		"device_id":   device,
		"nonce":       nonce(),
		"build_id":    buildID,
		"bind_server": "demo-server",
		"client_pub":  clientPub,
	}
	var out struct {
		Lease     lease.Signed `json:"lease"`
		ServerPub string       `json:"server_pub"`
		SessionID string       `json:"session_id"`
		Code      string       `json:"code"`
		Message   string       `json:"message"`
	}
	if err := postJSON(ctx, base+"/api/v4/verify", body, &out); err != nil {
		return nil, err
	}
	if out.Lease.Payload == "" || out.ServerPub == "" || out.SessionID == "" {
		return nil, fmt.Errorf("%s: %s", out.Code, out.Message)
	}

	serverPub, err := base64.RawURLEncoding.DecodeString(out.ServerPub)
	if err != nil {
		return nil, fmt.Errorf("服务端临时公钥编码错误")
	}
	sid := lease.SubjectHash(device + clientPub)
	verifier, err := lease.NewVerifier(pub)
	if err != nil {
		return nil, err
	}
	grant, err := verifier.Verify(out.Lease, lease.Expect{
		BuildID:      buildID,
		SubjectHash:  lease.SubjectHash(card),
		ServerID:     "demo-server",
		DeviceID:     device,
		Session:      sid,
		KeyVersion:   1,
		EphemeralPub: serverPub,
	}, time.Now())
	if err != nil {
		return nil, fmt.Errorf("租约校验失败: %w", err)
	}
	if out.SessionID != sid || grant.Session != sid {
		return nil, fmt.Errorf("会话标识不一致")
	}
	shared, err := clientPair.DeriveShared(grant.EphemeralPub)
	if err != nil {
		return nil, err
	}
	transcript, err := session.DeriveTranscriptKeys(shared, grant.Salt, session.Info{
		BuildID:     buildID,
		ServerID:    "demo-server",
		ComponentID: "app",
		SessionID:   sid,
	})
	if err != nil {
		return nil, err
	}
	return &sessionResp{SessionID: sid, decryptKey: transcript.Enc}, nil
}

func fetchProgram(ctx context.Context, base, sessionID, device, build, nonce string, caps []string, script string) ([]byte, error) {
	var out struct {
		Envelope string `json:"envelope"`
	}
	body := map[string]any{
		"session_id":  sessionID,
		"device_id":   device,
		"build_id":    build,
		"nonce":       nonce,
		"caps":        caps,
		"script_name": script,
	}
	if err := postJSON(ctx, base+"/program", body, &out); err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(out.Envelope)
}

// leaseKeyResolver 把 envelope/v2 的解密密钥解析锚定到已验签租约里的密钥。
// 不再调用无鉴权的 /program/key，因此不存在「用别人载荷换密钥」的攻击面。
type leaseKeyResolver struct {
	key []byte
}

func (r *leaseKeyResolver) State(context.Context, []byte, uint64) (envelopev2.KeyState, error) {
	return envelopev2.KeyActive, nil
}

func (r *leaseKeyResolver) Resolve(context.Context, []byte, uint64) ([]byte, error) {
	if len(r.key) != envelopev2.KeyLen {
		return nil, fmt.Errorf("租约解密密钥长度 %d", len(r.key))
	}
	return append([]byte(nil), r.key...), nil
}

// ────────────────────────────────────────────────────────
// 宿主能力（只暴露受控白名单，默认拒绝）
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
	h.logs = append(h.logs, logLine{level: sanitize(level, 32), msg: sanitize(msg, 4<<10)})
}

func (h *host) Call(name string, args []apprt.Value) (apprt.Value, error) {
	h.calls++
	if len(args) > apprt.MaxHostArgs {
		return apprt.Value{}, apprt.ErrHostArgLimit
	}
	switch name {
	case "greet":
		if len(args) > 0 && args[0].Kind == apprt.KindString {
			return apprt.String("hello, " + args[0].Str), nil
		}
		return apprt.String("hello"), nil
	case "sum":
		var total int64
		for _, a := range args {
			if a.Kind != apprt.KindInt {
				return apprt.Value{}, apprt.ErrHostArgType
			}
			total += a.Int
		}
		return apprt.Int(total), nil
	case "get_session":
		return apprt.String("TestPlayer"), nil
	case "chat_cooldown_seconds":
		return apprt.Int(5), nil
	case "chat_cooldown_remaining":
		return apprt.Int(3), nil
	case "send_chat":
		if len(args) != 1 || args[0].Kind != apprt.KindString {
			return apprt.Value{}, apprt.ErrHostArgType
		}
		return apprt.String("已发送: " + args[0].Str), nil
	case "scan_region":
		if len(args) != 1 || args[0].Kind != apprt.KindInt {
			return apprt.Value{}, apprt.ErrHostArgType
		}
		return apprt.Int(7), nil
	case "scan_region_ms":
		return apprt.Int(12), nil
	case "report":
		h.reports++
		if h.reporter != nil {
			data := make(map[string]any, 3)
			if len(args) > 0 && args[0].Kind == apprt.KindBool {
				data["ok"] = args[0].Bool
			}
			if len(args) > 1 && args[1].Kind == apprt.KindBool {
				data["chat"] = args[1].Bool
			}
			if len(args) > 2 && args[2].Kind == apprt.KindInt {
				data["ores"] = args[2].Int
			}
			h.reporter.Send(data)
		}
		return apprt.Bool(true), nil
	default:
		return apprt.Value{}, fmt.Errorf("%w: %s", apprt.ErrUnknownCapability, name)
	}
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

func machineID() string {
	var parts []string
	if h, err := os.Hostname(); err == nil {
		parts = append(parts, h)
	}
	parts = append(parts, goruntime.GOOS, goruntime.GOARCH)
	seed := strings.Join(parts, "|")
	return base64.RawURLEncoding.EncodeToString(sha256Sum([]byte(seed))[:16])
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

// memReplay 是 envelope/v2 的进程内 ReplayStore。
type memReplay struct {
	mu        sync.Mutex
	nonceSeen map[string]bool
	maxSeq    map[string]uint64
}

func newMemReplay() *memReplay {
	return &memReplay{nonceSeen: make(map[string]bool), maxSeq: make(map[string]uint64)}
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
	// 刻意不回滚（过度保留）：校验失败的 nonce/seq 不释放，后续同名 nonce/seq
	// 会被拒绝。这是防重放方向的保守取舍，并非重放风险。
	return nil
}
