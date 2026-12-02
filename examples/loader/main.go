// Command loader 演示「exe 只是加载器」架构。
//
// 磁盘上的这个 exe 里没有任何业务逻辑。业务逻辑由服务端每次启动时下发，
// 客户端只用带外预置的 Ed25519 root 校验签名 manifest，再通过 envelope/v2
// 验签解密后进入受控引擎执行。
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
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

	// 1. 只从带外预置的 root 建立信任，并通过签名 manifest 发现 signing kids。
	rootPub, err := parseTrustRoot(*trustRoot)
	if err != nil {
		log.Fatalf("[boot] 信任根无效: %v", err)
	}
	signingKeys, err := fetchSigningKeys(*server, rootPub)
	if err != nil {
		log.Fatalf("[boot] 签名 manifest 校验失败: %v", err)
	}
	fmt.Printf("[boot] 信任根: %s...\n", base64.RawURLEncoding.EncodeToString(rootPub)[:16])

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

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

	// 3. 请求并验证 envelope/v2 程序
	blob, err := fetchProgram(ctx, *server, *device, *build, randomNonce())
	if err != nil {
		log.Fatalf("[fail] 获取程序: %v", err)
	}
	verifier := envelopev2.NewVerifier(envelopev2.TrustBundle{
		VerifyKeys: signingKeys,
		SigningScopes: func() map[string]envelopev2.SigningScope {
			scopes := make(map[string]envelopev2.SigningScope, len(signingKeys))
			for kid := range signingKeys {
				scopes[kid] = envelopev2.SigningScope{
					ComponentIDs: []string{"program"},
					ArtifactIDs:  []string{"main", "chat"},
					EngineIDs:    []string{"goja", "goja/es"},
					PayloadKinds: []string{"script"},
				}
			}
			return scopes
		}(),
		Resolver: &programKeyResolver{base: *server},
		Replay:   newMemReplay(),
	})
	vp, err := verifier.VerifyAndOpen(ctx, blob)
	if err != nil {
		log.Fatalf("[fail] envelope/v2: %v", err)
	}

	// 4. 执行已验证的明文
	host := &hostBridge{}
	loader := runtime.New(runtime.Config{Engine: engine, Host: host})

	fmt.Println("[boot] 开始启动流程")
	if err := loader.Execute(ctx, vp); err != nil {
		log.Fatalf("[fail] %v", err)
	}

	fmt.Printf("[done] 执行完成，宿主调用 %d 次，日志 %d 条\n",
		host.callCount(), len(host.logs))
	for _, l := range host.logs {
		fmt.Printf("       [%s] %s\n", l.level, l.msg)
	}
}

type logLine struct{ level, msg string }

// hostBridge 是脚本可见的宿主能力实现。未注册能力默认拒绝。
type hostBridge struct {
	logs  []logLine
	calls int
}

func (h *hostBridge) Call(name string, args []runtime.Value) (runtime.Value, error) {
	h.calls++
	if len(args) > runtime.MaxHostArgs {
		return runtime.Value{}, runtime.ErrHostArgLimit
	}
	switch name {
	case "greet":
		if len(args) > 0 && args[0].Kind == runtime.KindString {
			return runtime.String("hello, " + args[0].Str), nil
		}
		return runtime.String("hello"), nil
	case "sum":
		var total int64
		for _, a := range args {
			if a.Kind != runtime.KindInt {
				return runtime.Value{}, runtime.ErrHostArgType
			}
			total += a.Int
		}
		return runtime.Int(total), nil
	default:
		return runtime.Value{}, fmt.Errorf("%w: %q", runtime.ErrUnknownCapability, name)
	}
}

func (h *hostBridge) Log(level, msg string) {
	h.logs = append(h.logs, logLine{level: sanitize(level, 32), msg: sanitize(msg, runtime.MaxLogBytes)})
}

func (h *hostBridge) Now() time.Time { return time.Now() }
func (h *hostBridge) callCount() int { return h.calls }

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

func fetchSigningKeys(base string, pinnedRoot ed25519.PublicKey) (map[string]ed25519.PublicKey, error) {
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
		Manifest trust.SigningManifest `json:"manifest"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&out); err != nil {
		return nil, err
	}

	statePath, err := loaderManifestStatePath(pinnedRoot)
	if err != nil {
		return nil, err
	}
	return trust.NewManifestState(statePath).Accept(pinnedRoot, out.Manifest, time.Now())
}

func loaderManifestStatePath(root ed25519.PublicKey) (string, error) {
	if path := os.Getenv("APP_TRUST_STATE"); path != "" {
		return path, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("trust manifest state directory: %w", err)
	}
	sum := sha256.Sum256(root)
	return filepath.Join(dir, "go-app", fmt.Sprintf("trust-%x.json", sum[:8])), nil
}

func fetchProgram(ctx context.Context, base, device, build, nonce string) ([]byte, error) {
	var out struct {
		Envelope string `json:"envelope"`
	}
	body := map[string]any{
		"device_id": device,
		"build_id":  build,
		"nonce":     nonce,
		"caps":      []string{"general", "chat"},
	}
	if err := postJSON(ctx, base+"/program", body, &out); err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(out.Envelope)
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

	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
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

type programKeyResolver struct {
	base string
}

func (r *programKeyResolver) State(ctx context.Context, keyKID []byte, keyEpoch uint64) (envelopev2.KeyState, error) {
	var out struct {
		State string `json:"state"`
		Error string `json:"error"`
	}
	if err := postJSON(ctx, r.base+"/program/key", map[string]any{"key_kid": string(keyKID), "key_epoch": keyEpoch}, &out); err != nil {
		return 0, err
	}
	if out.Error != "" {
		return 0, fmt.Errorf("key resolver: %s", out.Error)
	}
	switch out.State {
	case "active":
		return envelopev2.KeyActive, nil
	case "decrypt-only":
		return envelopev2.KeyDecryptOnly, nil
	default:
		return 0, fmt.Errorf("unknown key state %q", out.State)
	}
}

func (r *programKeyResolver) Resolve(ctx context.Context, keyKID []byte, keyEpoch uint64) ([]byte, error) {
	var out struct {
		Key   string `json:"key"`
		Error string `json:"error"`
	}
	if err := postJSON(ctx, r.base+"/program/key", map[string]any{"key_kid": string(keyKID), "key_epoch": keyEpoch}, &out); err != nil {
		return nil, err
	}
	if out.Error != "" {
		return nil, fmt.Errorf("key resolver: %s", out.Error)
	}
	key, err := base64.RawURLEncoding.DecodeString(out.Key)
	if err != nil {
		return nil, err
	}
	if len(key) != envelopev2.KeyLen {
		return nil, fmt.Errorf("key length %d", len(key))
	}
	return key, nil
}

func randomNonce() string {
	b := make([]byte, 16)
	if _, err := randRead(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func randRead(b []byte) (int, error) { return rand.Read(b) }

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
	// 刻意不回滚（过度保留）：失败信封的 nonce/seq 仍保留，防重放方向保守取舍。
	return nil
}
