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
	"strings"
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/runtime"
	runtimefake "github.com/AsisYu/go-app/pkg/runtime/fake"
	runtimejs "github.com/AsisYu/go-app/pkg/runtime/js"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
)

func main() {
	server := flag.String("server", "http://127.0.0.1:8443", "下发服务地址")
	device := flag.String("device", "dev-01", "设备标识")
	build := flag.String("build", "build-20260101", "客户端构建标识")
	subject := flag.String("subject", "demo-card-key", "授权主体（演示卡密）")
	bindServer := flag.String("bind", "server-a", "租约绑定的服务器标识")
	engineName := flag.String("engine", "goja", "脚本引擎：goja | fake")
	timeout := flag.Duration("timeout", 10*time.Second, "单次执行超时")
	trustRoot := flag.String("trust-root", os.Getenv("APP_TRUST_ROOT"), "pinned base64url Ed25519 signing root")
	flag.Parse()

	if err := run(loaderOptions{
		server:     *server,
		device:     *device,
		build:      *build,
		subject:    *subject,
		bindServer: *bindServer,
		engineName: *engineName,
		timeout:    *timeout,
		trustRoot:  *trustRoot,
	}); err != nil {
		log.Fatal(err)
	}
}

type loaderOptions struct {
	server     string
	device     string
	build      string
	subject    string
	bindServer string
	engineName string
	timeout    time.Duration
	trustRoot  string
}

func run(opts loaderOptions) error {
	// 1. 只从带外预置的 root 建立信任，并通过签名 manifest 发现 signing kids。
	trustRoot := opts.trustRoot
	if trustRoot == "" {
		trustRoot = os.Getenv("APP_TRUST_ROOT")
	}
	rootPub, err := parseTrustRoot(trustRoot)
	if err != nil {
		return fmt.Errorf("[boot] 信任根无效: %w", err)
	}
	signingKeys, signingNotAfter, err := fetchSigningKeys(opts.server, rootPub)
	if err != nil {
		return fmt.Errorf("[boot] 签名 manifest 校验失败: %w", err)
	}
	fmt.Printf("[boot] 信任根: %s...\n", base64.RawURLEncoding.EncodeToString(rootPub)[:16])

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	device := opts.device
	if device == "" {
		device = "dev-01"
	}
	build := opts.build
	if build == "" {
		build = "build-20260101"
	}
	subject := opts.subject
	if subject == "" {
		subject = "demo-card-key"
	}
	bindServer := opts.bindServer
	if bindServer == "" {
		bindServer = "server-a"
	}

	// 2. 建立一次会话，租约只携带临时公钥、盐和会话绑定。
	keyVersion, err := fetchActiveKeyVersion(ctx, opts.server)
	if err != nil {
		return fmt.Errorf("[boot] 获取密钥代失败: %w", err)
	}
	clientPair, err := session.NewEphemeralPair()
	if err != nil {
		return fmt.Errorf("[boot] 生成临时密钥失败: %w", err)
	}
	clientPub := base64.RawURLEncoding.EncodeToString(clientPair.Public[:])
	sid := lease.SubjectHash(device + clientPub)
	issued, err := issueSession(ctx, opts.server, map[string]any{
		"subject":        subject,
		"device_id":      device,
		"bind_server":    bindServer,
		"build_id":       build,
		"client_version": "loader",
		"client_pub":     clientPub,
		"capabilities":   []string{"general", "chat"},
	})
	if err != nil {
		return fmt.Errorf("[boot] 会话签发失败: %w", err)
	}
	serverPub, err := base64.RawURLEncoding.DecodeString(issued.ServerPub)
	if err != nil || len(serverPub) != session.PubKeyLen {
		return fmt.Errorf("[boot] 服务端临时公钥无效")
	}
	leaseVerifier, err := lease.NewVerifierWithKeysUntil(signingKeys, signingNotAfter)
	if err != nil {
		return fmt.Errorf("[boot] 租约校验器初始化失败: %w", err)
	}
	grant, err := leaseVerifier.Verify(issued.Lease, lease.Expect{
		BuildID:      build,
		SubjectHash:  lease.SubjectHash(subject),
		ServerID:     bindServer,
		DeviceID:     device,
		Session:      sid,
		KeyVersion:   keyVersion,
		EphemeralPub: serverPub,
	}, time.Now())
	if err != nil {
		return fmt.Errorf("[boot] 会话租约校验失败: %w", err)
	}
	if issued.SessionID != sid || grant.Session != sid {
		return fmt.Errorf("[boot] 会话标识不一致")
	}
	shared, err := clientPair.DeriveShared(grant.EphemeralPub)
	if err != nil {
		return fmt.Errorf("[boot] 会话密钥协商失败: %w", err)
	}
	transcript, err := session.DeriveTranscriptKeys(shared, grant.Salt, session.Info{
		BuildID:     build,
		ServerID:    bindServer,
		ComponentID: "app",
		SessionID:   sid,
	})
	if err != nil {
		return fmt.Errorf("[boot] 会话密钥派生失败: %w", err)
	}

	// 3. 选择引擎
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

	// 4. 请求并验证 envelope/v2 程序
	blob, err := fetchProgram(ctx, opts.server, sid, device, build, randomNonce())
	if err != nil {
		return fmt.Errorf("[fail] 获取程序: %w", err)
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
		Resolver: &sessionKeyResolver{key: transcript.Enc, epoch: uint64(grant.KeyVersion)},
		Replay:   newMemReplay(),
	})
	vp, err := verifier.VerifyAndOpen(ctx, blob)
	if err != nil {
		return fmt.Errorf("[fail] envelope/v2: %w", err)
	}

	// 5. 执行已验证的明文
	host := &hostBridge{}
	loader := runtime.New(runtime.Config{Engine: engine, Host: host})

	fmt.Println("[boot] 开始启动流程")
	if err := loader.Execute(ctx, vp); err != nil {
		return fmt.Errorf("[fail] %w", err)
	}

	fmt.Printf("[done] 执行完成，宿主调用 %d 次，日志 %d 条\n",
		host.callCount(), len(host.logs))
	for _, l := range host.logs {
		fmt.Printf("       [%s] %s\n", l.level, l.msg)
	}
	return nil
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

func fetchSigningKeys(base string, pinnedRoot ed25519.PublicKey) (map[string]ed25519.PublicKey, int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/signing/keys", nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	var out struct {
		Manifest trust.SigningManifest `json:"manifest"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&out); err != nil {
		return nil, 0, err
	}

	statePath, err := loaderManifestStatePath(pinnedRoot)
	if err != nil {
		return nil, 0, err
	}
	keys, err := trust.NewManifestState(statePath).Accept(pinnedRoot, out.Manifest, time.Now())
	if err != nil {
		return nil, 0, err
	}
	if len(keys) == 0 {
		return nil, 0, trust.ErrNoSigningKeys
	}
	return keys, out.Manifest.NotAfter, nil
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

func fetchActiveKeyVersion(ctx context.Context, base string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/keys", nil)
	if err != nil {
		return 0, err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return 0, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out struct {
		Keys []struct {
			Epoch uint64 `json:"epoch"`
			State string `json:"state"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return 0, err
	}
	var active uint64
	for _, key := range out.Keys {
		if key.State == "active" && key.Epoch > active {
			active = key.Epoch
		}
	}
	if active == 0 {
		return 0, fmt.Errorf("server has no active encryption key")
	}
	if active > uint64(^uint(0)>>1) {
		return 0, fmt.Errorf("active key epoch %d overflows int", active)
	}
	return int(active), nil
}

type issuedSession struct {
	Lease     lease.Signed `json:"lease"`
	ServerPub string       `json:"server_pub"`
	SessionID string       `json:"session_id"`
}

func issueSession(ctx context.Context, base string, body map[string]any) (issuedSession, error) {
	var out issuedSession
	if err := postJSON(ctx, base+"/issue", body, &out); err != nil {
		return out, err
	}
	if out.Lease.Payload == "" || out.Lease.Signature == "" || out.ServerPub == "" || out.SessionID == "" {
		return out, fmt.Errorf("incomplete session issue response")
	}
	return out, nil
}

func fetchProgram(ctx context.Context, base, sessionID, device, build, nonce string) ([]byte, error) {
	var out struct {
		Envelope string `json:"envelope"`
	}
	body := map[string]any{
		"session_id": sessionID,
		"device_id":  device,
		"build_id":   build,
		"nonce":      nonce,
		"caps":       []string{"general", "chat"},
	}
	if err := postJSON(ctx, base+"/program", body, &out); err != nil {
		return nil, err
	}
	if out.Envelope == "" {
		return nil, fmt.Errorf("program response missing envelope")
	}
	blob, err := base64.RawURLEncoding.DecodeString(out.Envelope)
	if err != nil {
		return nil, err
	}
	if len(blob) < len(envelopev2.Magic) || string(blob[:len(envelopev2.Magic)]) != envelopev2.Magic {
		return nil, fmt.Errorf("program response is not an envelope/v2 payload")
	}
	return blob, nil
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

type sessionKeyResolver struct {
	key   []byte
	epoch uint64
}

func (r *sessionKeyResolver) State(_ context.Context, _ []byte, keyEpoch uint64) (envelopev2.KeyState, error) {
	if keyEpoch != r.epoch {
		return 0, fmt.Errorf("unexpected key epoch %d", keyEpoch)
	}
	return envelopev2.KeyActive, nil
}

func (r *sessionKeyResolver) Resolve(_ context.Context, _ []byte, keyEpoch uint64) ([]byte, error) {
	if keyEpoch != r.epoch {
		return nil, fmt.Errorf("unexpected key epoch %d", keyEpoch)
	}
	if len(r.key) != envelopev2.KeyLen {
		return nil, fmt.Errorf("key length %d", len(r.key))
	}
	return append([]byte(nil), r.key...), nil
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
