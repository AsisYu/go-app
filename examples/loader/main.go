// Command loader 演示「exe 只是加载器」架构。
//
// 磁盘上的这个 exe 里没有任何业务逻辑，只有：
//   - 带外预置的 Ed25519 信任根（可公开）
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
//	# 2. 把服务端启动日志里的 PINNED_TRUST_ROOT 配给加载器
//	loader -server http://127.0.0.1:8443 -device dev-01 -trust-root <root>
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
	"os"
	"time"

	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/runtime"
	runtimefake "github.com/AsisYu/go-app/pkg/runtime/fake"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
	"github.com/AsisYu/go-app/pkg/trust"
)

func main() {
	server := flag.String("server", "http://127.0.0.1:8443", "下发服务地址")
	device := flag.String("device", "dev-01", "设备标识")
	build := flag.String("build", "build-20260101", "客户端构建标识")
	engineName := flag.String("engine", "goja", "脚本引擎：goja | fake")
	timeout := flag.Duration("timeout", 10*time.Second, "单次执行超时")
	trustRoot := flag.String("trust-root", os.Getenv("APP_TRUST_ROOT"), "pinned base64url Ed25519 signing root")
	flag.Parse()

	// 1. 只从带外预置的 root 建立信任，再校验 root-signed signing kids。
	rootPub, err := parseTrustRoot(*trustRoot)
	if err != nil {
		log.Fatalf("[boot] 信任根无效: %v", err)
	}
	verifier, err := fetchLeaseVerifier(*server, rootPub)
	if err != nil {
		log.Fatalf("[boot] 租约签名公钥校验失败: %v", err)
	}
	fmt.Printf("[boot] 信任根: %s...\n", base64.RawURLEncoding.EncodeToString(rootPub)[:16])

	// 2. 选择引擎
	var engine runtime.Engine
	switch *engineName {
	case "fake":
		engine = runtimefake.New()
	default:
		e := runtimejs.New()
		e.Timeout = *timeout
		engine = e
	}
	fmt.Printf("[boot] 引擎: %s\n", engine.Name())

	// 3. 组装加载器
	host := &hostBridge{}
	loader := runtime.New(runtime.Config{
		Engine:   engine,
		Fetcher:  &httpFetcher{base: *server, device: *device, build: *build},
		Verifier: &verifierAdapter{v: verifier},
		Host:     host,
		Strict:   true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := runtime.FetchRequest{
		DeviceID: *device,
		BuildID:  *build,
		Nonce:    randomNonce(),
		Caps:     []string{"general", "chat"},
	}

	fmt.Println("[boot] 开始启动流程")
	if err := loader.Boot(ctx, req); err != nil {
		log.Fatalf("[fail] %v", err)
	}

	fmt.Printf("[done] 执行完成，宿主调用 %d 次，日志 %d 条\n",
		host.callCount(), len(host.logs))
	for _, l := range host.logs {
		fmt.Printf("       [%s] %s\n", l.level, l.msg)
	}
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

// Key 请求解密密钥。
func (f *httpFetcher) Key(ctx context.Context, p runtime.SignedPayload) ([]byte, error) {
	var resp struct {
		Key   string `json:"key"`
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
	key, err := base64.RawURLEncoding.DecodeString(resp.Key)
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

func parseTrustRoot(encoded string) (ed25519.PublicKey, error) {
	if encoded == "" {
		return nil, fmt.Errorf("pass -trust-root or set APP_TRUST_ROOT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("root must be %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func fetchLeaseVerifier(base string, pinnedRoot ed25519.PublicKey) (*lease.Verifier, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/signing/keys", nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		SignedKids []struct {
			KID           string `json:"kid"`
			PublicKey     string `json:"public_key"`
			RootSignature string `json:"root_signature"`
		} `json:"signed_kids"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&out); err != nil {
		return nil, err
	}

	st := trust.NewSigningTrust()
	if err := st.PinRoot(pinnedRoot); err != nil {
		return nil, err
	}
	for _, kid := range out.SignedKids {
		pub, err := base64.RawURLEncoding.DecodeString(kid.PublicKey)
		if err != nil {
			return nil, err
		}
		sig, err := base64.RawURLEncoding.DecodeString(kid.RootSignature)
		if err != nil {
			return nil, err
		}
		if err := st.AddSignedKid(trust.SignedKid{
			KID: kid.KID, PublicKey: ed25519.PublicKey(pub), RootSignature: sig,
		}); err != nil {
			return nil, err
		}
	}
	keys, err := st.VerifyKeys()
	if err != nil {
		return nil, err
	}
	return lease.NewVerifierWithKeys(keys)
}

// randomNonce 生成请求绑定随机数。
func randomNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("nonce: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
