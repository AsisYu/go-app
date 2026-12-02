// Command loader 演示「exe 只是加载器」架构。
//
// 磁盘上的这个 exe 里没有任何业务逻辑，只有：
//   - 服务端 Ed25519 公钥（可公开）
//   - 一个受控的 JS 引擎
//   - 请求 / 验签 / 解密 / 执行 的骨架
//
// 业务逻辑由服务端每次启动时下发，加密 + 签名。
//
// 运行：
//
//	# 1. 启动下发服务（另一个终端）
//	server -addr :8443
//
//	# 2. 取公钥并配给加载器
//	loader -server http://127.0.0.1:8443 -device dev-01
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/runtime"
	runtimefake "github.com/AsisYu/go-app/pkg/runtime/fake"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
)

func main() {
	server := flag.String("server", "http://127.0.0.1:8443", "下发服务地址")
	device := flag.String("device", "dev-01", "设备标识")
	build := flag.String("build", "build-20260101", "客户端构建标识")
	engineName := flag.String("engine", "goja", "脚本引擎：goja | fake")
	timeout := flag.Duration("timeout", 10*time.Second, "单次执行超时")
	flag.Parse()

	if err := run(loaderOptions{
		server:     *server,
		device:     *device,
		build:      *build,
		engineName: *engineName,
		timeout:    *timeout,
	}); err != nil {
		log.Fatal(err)
	}
}

type loaderOptions struct {
	server     string
	device     string
	build      string
	engineName string
	timeout    time.Duration
}

func run(opts loaderOptions) error {
	// 1. 取服务端公钥（这一步是唯一信任传递：公钥本身可公开）
	pubB64, err := fetchPubKey(opts.server)
	if err != nil {
		return fmt.Errorf("[boot] 取公钥失败: %w", err)
	}
	pubRaw, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("[boot] 公钥格式无效")
	}
	pub := ed25519.PublicKey(pubRaw)
	verifier, err := lease.NewVerifierB64(pubB64)
	if err != nil {
		return fmt.Errorf("[boot] 公钥无效: %w", err)
	}
	fmt.Printf("[boot] 服务端公钥: %s...\n", pubB64[:16])

	// 2. 选择引擎
	var engine runtime.Engine
	switch opts.engineName {
	case "fake":
		engine = runtimefake.New()
	default:
		e := runtimejs.New()
		e.Timeout = opts.timeout
		engine = e
	}
	fmt.Printf("[boot] 引擎: %s\n", engine.Name())

	// 3. 组装加载器
	host := &hostBridge{}
	loader := runtime.New(runtime.Config{
		Engine:   engine,
		Fetcher:  &httpFetcher{base: opts.server, device: opts.device, build: opts.build, pub: pub},
		Verifier: &verifierAdapter{v: verifier},
		Host:     host,
		Strict:   true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := runtime.FetchRequest{
		DeviceID: opts.device,
		BuildID:  opts.build,
		Nonce:    randomNonce(),
		Caps:     []string{"general", "chat"},
	}

	fmt.Println("[boot] 开始启动流程")
	if err := loader.Boot(ctx, req); err != nil {
		return fmt.Errorf("[fail] %w", err)
	}

	fmt.Printf("[done] 执行完成，宿主调用 %d 次，日志 %d 条\n",
		host.callCount(), len(host.logs))
	for _, l := range host.logs {
		fmt.Printf("       [%s] %s\n", l.level, l.msg)
	}
	return nil
}

// hostBridge 是脚本可见的宿主能力实现。
type hostBridge struct {
	logs  []logLine
	calls int
}

type logLine struct{ level, msg string }

func (h *hostBridge) Call(name string, args []any) (any, error) {
	h.calls++
	switch name {
	case "greet":
		if len(args) > 0 {
			return fmt.Sprintf("hello, %v", args[0]), nil
		}
		return "hello", nil
	case "sum":
		// goja 的数字可能以 int64 或 float64 导出，两种都要处理
		var total float64
		for _, a := range args {
			switch v := a.(type) {
			case float64:
				total += v
			case int64:
				total += float64(v)
			case int:
				total += float64(v)
			}
		}
		return total, nil
	default:
		return nil, fmt.Errorf("unknown host function %q", name)
	}
}

func (h *hostBridge) Log(level, msg string) {
	h.logs = append(h.logs, logLine{level, msg})
}

func (h *hostBridge) Now() time.Time { return time.Now() }

func (h *hostBridge) callCount() int { return h.calls }

// verifierAdapter 把 lease.Verifier 适配到 runtime.Verifier。
type verifierAdapter struct {
	v *lease.Verifier
}

func (a *verifierAdapter) Name() string { return "ed25519/lease" }

func (a *verifierAdapter) Verify(payload, signature []byte) error {
	// 复用 lease 的签名语义：对原始字节验签
	return a.v.VerifyRaw(payload, signature)
}

// ────────────────────────────────────────────────────────────────
// HTTP 实现
// ────────────────────────────────────────────────────────────────

// httpFetcher 通过 HTTP 向服务端请求载荷与密钥。
type httpFetcher struct {
	base   string
	device string
	build  string
	pub    ed25519.PublicKey
}

func (f *httpFetcher) Name() string { return "http/v1" }

// Fetch 请求本次启动应下发的载荷。
func (f *httpFetcher) Fetch(ctx context.Context, req runtime.FetchRequest) (runtime.SignedPayload, error) {
	var out runtime.SignedPayload
	body := map[string]any{
		"device_id": req.DeviceID,
		"build_id":  req.BuildID,
		"nonce":     req.Nonce,
		"caps":      req.Caps,
	}
	if err := postJSON(ctx, f.base+"/program", body, &out); err != nil {
		return out, err
	}
	return out, nil
}

// Key 请求由服务端签名的短期密钥租约。
func (f *httpFetcher) Key(ctx context.Context, p runtime.SignedPayload) ([]byte, error) {
	var resp struct {
		Lease struct {
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		} `json:"lease"`
		Error string `json:"error"`
	}
	body := map[string]any{
		"key_ref":   p.KeyRef,
		"payload":   p.Payload,
		"device_id": f.device,
		"build_id":  f.build,
	}
	if err := postJSON(ctx, f.base+"/program/key", body, &resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, fmt.Errorf("key denied: %s", resp.Error)
	}
	payload, err := base64.RawURLEncoding.DecodeString(resp.Lease.Payload)
	if err != nil {
		return nil, fmt.Errorf("key lease payload decode: %w", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(resp.Lease.Signature)
	if err != nil {
		return nil, fmt.Errorf("key lease signature decode: %w", err)
	}
	if !ed25519.Verify(f.pub, payload, signature) {
		return nil, fmt.Errorf("key lease signature invalid")
	}
	var grant struct {
		KeyKID   string `json:"key_kid"`
		KeyEpoch uint64 `json:"key_epoch"`
		KeyRef   string `json:"key_ref"`
		DeviceID string `json:"device_id"`
		BuildID  string `json:"build_id"`
		Key      string `json:"key"`
		NotAfter int64  `json:"not_after"`
	}
	if err := json.Unmarshal(payload, &grant); err != nil {
		return nil, fmt.Errorf("key lease parse: %w", err)
	}
	if grant.KeyKID != p.KeyKID || grant.KeyEpoch != p.KeyEpoch {
		return nil, fmt.Errorf("key lease identity mismatch")
	}
	if grant.KeyRef != p.KeyRef || grant.DeviceID != f.device || grant.BuildID != f.build {
		return nil, fmt.Errorf("key lease binding mismatch")
	}
	if time.Now().Unix() > grant.NotAfter {
		return nil, fmt.Errorf("key lease expired")
	}
	key, err := base64.RawURLEncoding.DecodeString(grant.Key)
	if err != nil {
		return nil, fmt.Errorf("key decode: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("key length %d", len(key))
	}
	return key, nil
}

func postJSON(ctx context.Context, url string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %s", resp.StatusCode, string(data))
	}
	return json.Unmarshal(data, out)
}

// fetchPubKey 从服务端取验签公钥。
func fetchPubKey(base string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/pubkey", nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var out struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&out); err != nil {
		return "", err
	}
	if out.PublicKey == "" {
		return "", fmt.Errorf("empty public key")
	}
	return out.PublicKey, nil
}

// randomNonce 生成请求绑定随机数。
func randomNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("nonce: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
