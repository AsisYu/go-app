// Command server 演示服务端：签发租约 + 下发按需密钥 + 响应加密。
//
// 关键设计：服务端是唯一持有长期密钥的地方。
// 客户端只拿到「本次会话的临时材料」和「本功能的短期密钥」。
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"

	"github.com/AsisYu/go-app/pkg/envelope"
	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/payload"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
	trustsigning "github.com/AsisYu/go-app/pkg/trust/signing"
)

type server struct {
	signer  *lease.Signer
	keys    *keystore.EncryptionStore
	signing *keystore.SigningStore

	// signingManifestMu serializes signing-key mutations with signed manifest
	// generation and response emission. A revoke cannot return while an older
	// manifest containing that kid is still being emitted.
	signingManifestMu sync.Mutex

	// manifestGeneration is advanced under signingManifestMu whenever
	// /signing/keys emits a new root-signed manifest. Using wall-clock
	// nanoseconds when the counter is empty keeps a fresh process from
	// regressing a persisted client generation.
	manifestGeneration uint64

	// rootPriv/rootPub 是 demo 的离线信任根，用于签名包含当前 active kid
	// 集合、单调 generation 与有效期的新鲜度 manifest（见 /signing/keys）。
	rootPriv ed25519.PrivateKey
	rootPub  ed25519.PublicKey

	adminToken string

	mu       sync.RWMutex
	sessions map[string]*sessionState

	// activeKey 是当前用于加密下发内容的密钥。
	// 与 keystore 的活动版本保持同步。
	activeKey *keystore.EncryptionEntry

	// programNonces 保证 envelope/v2 程序载荷的 nonce 跨请求唯一。
	programNonces *memNonceStore

	// programSealer caches the sealer for the current session so repeated
	// program requests do not rebuild signing state. It is invalidated only
	// when the active signing kid or session key changes.
	programSealer           *envelopev2.Sealer
	programSealerSessionID  string
	programSealerSigningKID string

	// bindings 模拟服务端业务状态：凭据哈希 -> 已绑定的服务器。
	// 真实系统里这是数据库查询，这里用内存表 + 预置数据演示。
	bindings map[string]string
}

type sessionState struct {
	SID        string
	Pair       *session.Pair
	SessionKey []byte // 会话密钥：用于加密向该客户端下发的数据
	Caps       map[string]bool
	DeviceID   string
	BuildID    string
	KeyVersion uint64
	ExpiresAt  time.Time
}

type issueReq struct {
	Subject      string   `json:"subject"`
	DeviceID     string   `json:"device_id"`
	BindServer   string   `json:"bind_server"`
	BuildID      string   `json:"build_id"`
	ClientVer    string   `json:"client_version"`
	ClientPub    string   `json:"client_pub"` // base64url, 客户端临时 X25519 公钥
	Capabilities []string `json:"capabilities"`
}

type issueResp struct {
	Lease     lease.Signed `json:"lease"`
	ServerPub string       `json:"server_pub"` // base64url, 服务端临时公钥
	SessionID string       `json:"session_id"`
	// 客户端用 ECDH(自身私钥, server_pub) 派生出的密钥解密后续响应。
	// 该密钥不出现在响应里——服务端与客户端各自算出。
}

const encryptionKID = "demo-encryption"
const signingKID = "demo-signing"

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	flag.Parse()

	// 管理 token：/rotate 与签名密钥轮换/吊销都必须携带。未设置时生成随机
	// token 并在日志打印，运维据此调用；生产环境必须显式注入 ADMIN_TOKEN。
	adminToken := os.Getenv("ADMIN_TOKEN")
	if adminToken == "" {
		adminToken = randomAdminToken()
		log.Printf("ADMIN_TOKEN 未设置，已生成临时管理 token: %s", adminToken)
	}

	s, err := newDemoServer(adminToken)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, newMux(s)))
}

func newDemoServer(adminToken string) (*server, error) {
	seed, err := lease.RandomSeed()
	if err != nil {
		return nil, err
	}
	signer, err := lease.NewSigner(seed)
	if err != nil {
		return nil, err
	}

	ks := keystore.NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate(encryptionKID, 1, now, 0); err != nil {
		return nil, err
	}

	signingStore := keystore.NewSigningStore()
	if _, err := signingStore.Generate(signingKID); err != nil {
		return nil, err
	}

	// demo 离线信任根：客户端必须预置该公钥（带外 pin），/trust/root 只是
	// 诊断回显，不参与信任建立。
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	log.Printf("PINNED_TRUST_ROOT=%s", base64.RawURLEncoding.EncodeToString(rootPub))

	active, err := ks.Active(encryptionKID, now)
	if err != nil {
		return nil, err
	}

	programNonces := newMemNonceStore()

	s := &server{
		activeKey:     active,
		signer:        signer,
		keys:          ks,
		signing:       signingStore,
		rootPriv:      rootPriv,
		rootPub:       rootPub,
		adminToken:    adminToken,
		programNonces: programNonces,
		sessions:      make(map[string]*sessionState),
		bindings: map[string]string{
			// demo 凭据 -> 已绑定到 server-a。请求别的服务器必须被拒绝。
			lease.SubjectHash("demo-card-key"): "server-a",
		},
	}
	s.programSealer, err = s.newProgramSealer(active.Key[:])
	if err != nil {
		return nil, err
	}
	signingEntry, err := s.signing.Active()
	if err != nil {
		return nil, err
	}
	s.programSealerSigningKID = signingEntry.KID
	return s, nil
}

func newMux(s *server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/issue", s.handleIssue)
	mux.HandleFunc("/keys", s.handleKeys)
	mux.HandleFunc("/signing/keys", s.handleSigningKeys)
	mux.HandleFunc("/trust/root", s.handleTrustRoot)
	mux.HandleFunc("/rotate", s.handleRotate)
	mux.HandleFunc("/signing/rotate", s.handleSigningRotate)
	mux.HandleFunc("/signing/revoke", s.handleSigningRevoke)
	mux.HandleFunc("/bundle", s.handleBundle)
	mux.HandleFunc("/program", s.handleProgram)
	mux.HandleFunc("/program/key", s.handleProgramKey)
	return mux
}

func randomAdminToken() string {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("demo-%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *server) handleKeys(w http.ResponseWriter, r *http.Request) {
	// 只暴露元信息，密钥本体永不出服务端
	writeJSON(w, 200, map[string]any{"keys": s.keys.List()})
}

func (s *server) handleSigningKeys(w http.ResponseWriter, r *http.Request) {
	// 返回一份由离线 root 整体签名的 manifest。generation 单调递增，并带
	// 签发/过期时间；客户端持久化最大 generation，拒绝回退和重放。
	manifest, err := s.signingManifestSnapshot()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"manifest": manifest})
}

func (s *server) signingManifestSnapshot() (trust.SigningManifest, error) {
	s.signingManifestMu.Lock()
	defer s.signingManifestMu.Unlock()

	kids := []trust.SigningManifestKid{}
	for _, info := range s.signing.List() {
		if info.State != keystore.SigningActive.String() {
			continue
		}
		e, err := s.signing.Get(info.KID)
		if err != nil {
			continue
		}
		pub := ed25519.PrivateKey(e.Key).Public().(ed25519.PublicKey)
		kids = append(kids, trust.SigningManifestKid{
			KID:       info.KID,
			PublicKey: base64.RawURLEncoding.EncodeToString(pub),
		})
	}
	now := time.Now()
	generation := uint64(now.UnixNano())
	if generation <= s.manifestGeneration {
		generation = s.manifestGeneration + 1
	}
	s.manifestGeneration = generation

	manifest := trust.SigningManifest{
		Version:    trust.SigningManifestVersion,
		Generation: generation,
		IssuedAt:   now.Unix(),
		NotAfter:   now.Add(trust.DefaultSigningManifestTTL).Unix(),
		Kids:       kids,
	}
	sig, err := trustsigning.SignManifest(s.rootPriv, manifest)
	if err != nil {
		return trust.SigningManifest{}, err
	}
	manifest.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return manifest, nil
}

func (s *server) handleTrustRoot(w http.ResponseWriter, r *http.Request) {
	// /trust/root 是诊断回显，信任根必须带外预置，不能从这里取。
	writeJSON(w, 200, map[string]string{"root": base64.RawURLEncoding.EncodeToString(s.rootPub)})
}

func (s *server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if s.adminToken == "" {
		writeJSON(w, 503, map[string]string{"error": "admin token not configured"})
		return false
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		tok = r.Header.Get("X-Admin-Token")
	}
	if subtle.ConstantTimeCompare([]byte(tok), []byte(s.adminToken)) != 1 {
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return false
	}
	return true
}

func (s *server) handleRotate(w http.ResponseWriter, r *http.Request) {
	// 轮换是高权限操作：必须携带管理 token，未授权一律拒绝。
	if !s.requireAdmin(w, r) {
		return
	}
	now := time.Now()
	e, err := s.keys.Rotate(encryptionKID, now, 0)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.activeKey = e
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"rotated_to": e.Epoch})
}

func (s *server) handleSigningRotate(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	newKID := fmt.Sprintf("%s-%d", signingKID, time.Now().UnixNano())
	s.signingManifestMu.Lock()
	e, err := s.signing.Rotate(newKID)
	s.signingManifestMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.programSealer = nil
	s.programSealerSessionID = ""
	s.programSealerSigningKID = ""
	active := s.activeKey
	s.mu.Unlock()
	if active == nil {
		writeJSON(w, 503, map[string]string{"error": "no active encryption key"})
		return
	}
	sealer, err := s.newProgramSealer(active.Key[:])
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.programSealer = sealer
	s.programSealerSigningKID = e.KID
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"signing_kid": e.KID})
}

func (s *server) handleSigningRevoke(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		KID string `json:"kid"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if req.KID == "" {
		writeJSON(w, 400, map[string]string{"error": "missing kid"})
		return
	}
	s.signingManifestMu.Lock()
	activeBefore, activeErr := s.signing.Active()
	err := s.signing.Revoke(req.KID)
	s.signingManifestMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	if activeErr == nil && req.KID == activeBefore.KID {
		s.mu.Lock()
		s.programSealer = nil
		s.programSealerSessionID = ""
		s.programSealerSigningKID = ""
		s.mu.Unlock()
	}
	writeJSON(w, 200, map[string]any{"revoked": req.KID})
}

func (s *server) handleIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req issueReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if req.Subject == "" || req.DeviceID == "" || req.BindServer == "" ||
		req.BuildID == "" || req.ClientPub == "" {
		writeJSON(w, 400, map[string]string{"error": "missing fields"})
		return
	}

	clientPub, err := base64.RawURLEncoding.DecodeString(req.ClientPub)
	if err != nil || len(clientPub) != session.PubKeyLen {
		writeJSON(w, 400, map[string]string{"error": "invalid client_pub"})
		return
	}

	now := time.Now()
	active, err := s.keys.Active(encryptionKID, now)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "no active key"})
		return
	}
	signingEntry, err := s.signing.Active()
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "no active signing key"})
		return
	}

	// 服务端侧临时密钥对
	srvPair, err := session.NewEphemeralPair()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "keygen failed"})
		return
	}

	// 每次会话生成随机盐，替代 demo 的固定盐。盐随签名的租约下发给客户端。
	salt := make([]byte, lease.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		writeJSON(w, 500, map[string]string{"error": "salt failed"})
		return
	}

	// 会话标识由设备 + 客户端临时公钥派生，两端各自算出同一个值。
	sid := lease.SubjectHash(req.DeviceID + req.ClientPub)

	// 关键：binding 必须由服务端权威决定，不能采信客户端传入值。
	// 客户端说「我绑在 srv-a」只是请求，服务端查自己的业务状态后
	// 才能写入租约。否则客户端自证清白，绑定校验形同虚设。
	boundServer, err := s.checkBoundServer(req.Subject, req.BindServer)
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}

	// 服务端用自己私钥 + 客户端公钥算出共享秘密，双方各自算出、不经过网络。
	shared, err := srvPair.DeriveShared(clientPub)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "ecdh failed"})
		return
	}
	// 身份信息把密钥派生绑定到构建/服务器/组件/会话，跨上下文无法互解。
	keys, err := session.DeriveTranscriptKeys(shared, salt, session.Info{
		BuildID:     req.BuildID,
		ServerID:    boundServer,
		ComponentID: "app",
		SessionID:   sid,
	})
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "derive failed"})
		return
	}

	g := lease.Grant{
		BuildID:       req.BuildID,
		ClientVersion: req.ClientVer,
		Subject:       lease.SubjectHash(req.Subject),
		DeviceID:      req.DeviceID,
		ServerID:      boundServer,
		Session:       sid,
		KeyVersion:    int(active.Epoch),
		// 服务端临时公钥与派生盐都编码进租约，客户端验签后即可使用。
		EphemeralPub: srvPair.Public[:],
		Salt:         salt,
		Capabilities: req.Capabilities,
	}
	signer, err := lease.NewSignerFromKey(signingEntry.KID, ed25519.PrivateKey(signingEntry.Key))
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "signer init failed"})
		return
	}
	signed, err := signer.Issue(g, now)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}

	caps := make(map[string]bool, len(req.Capabilities))
	for _, c := range req.Capabilities {
		caps[c] = true
	}

	state := &sessionState{
		SID:        sid,
		SessionKey: keys.Enc,
		Caps:       caps,
		DeviceID:   req.DeviceID,
		BuildID:    req.BuildID,
		KeyVersion: active.Epoch,
		ExpiresAt:  now.Add(900 * time.Second),
	}
	if err := s.commitIssue(req.Subject, boundServer, sid, state); err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, 200, issueResp{
		Lease:     signed,
		ServerPub: base64.RawURLEncoding.EncodeToString(srvPair.Public[:]),
		SessionID: sid,
	})
}

// handleBundle 是真正的"服务端下发"：按会话密钥加密业务载荷。
//
// 流程与客户端严格对称：
//
//	POST /bundle {session_id, nonce}
//	→ 服务端查会话，按授权能力过滤载荷
//	→ 用会话密钥 + 新盐 + 新 nonce 加密
//	→ 回 {envelope: base64}
//
// 盐与 nonce 由服务端生成并放进信封头部，客户端无需预先知道。
func (s *server) handleBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}

	s.mu.RLock()
	st, ok := s.sessions[req.SessionID]
	s.mu.RUnlock()
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "unknown session"})
		return
	}
	if time.Now().After(st.ExpiresAt) {
		writeJSON(w, 401, map[string]string{"error": "session expired"})
		return
	}

	// 按授权能力过滤：客户端只拿到它有权拿的那部分
	bundle := payload.Sample().FilterBy(st.Caps)
	bundle.BuildID = st.BuildID
	bundle.IssuedAt = time.Now().Unix()
	raw, err := bundle.Marshal()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "marshal failed"})
		return
	}

	sealer, err := envelope.NewSealer(st.SessionKey)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	env, err := sealer.SealString(raw, time.Now().Unix())
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}

	log.Printf("下发 %s: %d 资源 %v，明文 %d 字节 → 信封 %d 字节",
		req.SessionID[:12], len(bundle.Artifacts), bundle.Names(), len(raw), len(env))

	writeJSON(w, 200, map[string]any{
		"envelope":   env,
		"artifacts":  bundle.Names(),
		"plain_size": len(raw),
		"wire_size":  len(env),
	})
}

// checkBoundServer 按服务端权威状态决定绑定的服务器，但不写入状态。
//
// 规则：
//   - 凭据未绑定过：首次绑定可接受请求值
//   - 已绑定且与请求一致：放行
//   - 已绑定但与请求不一致：拒绝（ErrBindMismatch）
//
// 这样客户端无法通过「谎报 bind_server」换取别的服务器权限。
func (s *server) checkBoundServer(subject, requested string) (string, error) {
	sh := lease.SubjectHash(subject)

	s.mu.RLock()
	defer s.mu.RUnlock()

	existing, ok := s.bindings[sh]
	if !ok {
		return requested, nil
	}
	if existing != requested {
		return "", fmt.Errorf("%w: subject already bound to %q", lease.ErrBindMismatch, existing)
	}
	return existing, nil
}

// commitIssue atomically installs the first binding and the authorized session.
// It rechecks the binding under the write lock so concurrent requests cannot
// bind one subject to two servers.
func (s *server) commitIssue(subject, serverID, sid string, state *sessionState) error {
	sh := lease.SubjectHash(subject)

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.bindings[sh]
	if ok && existing != serverID {
		return fmt.Errorf("%w: subject already bound to %q", lease.ErrBindMismatch, existing)
	}
	if !ok {
		s.bindings[sh] = serverID
	}
	s.sessions[sid] = state
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ────────────────────────────────────────────────────────────────
// /program：下发加密并签名的原程序
//   /program/key：显式禁用，避免任何明文密钥交付
// ────────────────────────────────────────────────────────────────

// programSource 是下发的「业务逻辑」。真实场景是从库里按用户/版本挑一份。
const programSource = `// 由服务端下发的业务逻辑。磁盘上的加载器里没有任何这段代码。
hostLog("info", "业务逻辑开始");

// 调用宿主提供的函数
var g = hostCall("greet", "loader");
hostLog("info", "" + g);

var total = hostCall("sum", 1, 2, 3, 4, 5);
hostLog("info", "sum = " + total);

// 时间来源由宿主控制，脚本无法自己伪造
var t = hostNow();
hostLog("info", "host time(ms) = " + t);

// 一个简单的业务计算
var primes = [];
for (var n = 2; n < 50; n++) {
  var p = true;
  for (var d = 2; d * d <= n; d++) {
    if (n % d === 0) { p = false; break; }
  }
  if (p) primes.push(n);
}
hostLog("info", "primes < 50: " + primes.join(","));

hostLog("info", "业务逻辑结束");
`

func (s *server) handleProgram(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		SessionID  string   `json:"session_id"`
		DeviceID   string   `json:"device_id"`
		BuildID    string   `json:"build_id"`
		Nonce      string   `json:"nonce"`
		Caps       []string `json:"caps"`
		ScriptName string   `json:"script_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if req.SessionID == "" || req.DeviceID == "" || req.Nonce == "" {
		writeJSON(w, 400, map[string]string{"error": "missing fields"})
		return
	}
	if req.BuildID == "" {
		req.BuildID = "local"
	}
	if req.ScriptName == "" {
		req.ScriptName = "chat"
	}

	s.mu.RLock()
	session := s.sessions[req.SessionID]
	nonces := s.programNonces
	s.mu.RUnlock()
	if session == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown session"})
		return
	}
	if time.Now().After(session.ExpiresAt) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session expired"})
		return
	}
	if session.DeviceID != req.DeviceID || session.BuildID != req.BuildID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "session binding mismatch"})
		return
	}
	if len(session.SessionKey) != envelopev2.KeyLen || nonces == nil {
		writeJSON(w, 503, map[string]string{"error": "session key unavailable"})
		return
	}

	// envelope/v2 程序载荷用 SigningStore 的 active 签名密钥签发，使用 /issue
	// 协商出的每会话密钥加密。响应中不再交付任何长期或可还原的密钥本体。
	signingEntry, err := s.signing.Active()
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "no active signing key"})
		return
	}
	s.mu.Lock()
	sealer := s.programSealer
	if sealer == nil ||
		s.programSealerSessionID != req.SessionID ||
		s.programSealerSigningKID != signingEntry.KID {
		sealer, err = envelopev2.NewSealer(ed25519.PrivateKey(signingEntry.Key), session.SessionKey)
		if err == nil {
			sealer = sealer.WithNonceStore(nonces)
			s.programSealer = sealer
			s.programSealerSessionID = req.SessionID
			s.programSealerSigningKID = signingEntry.KID
		}
	}
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}

	now := time.Now()
	capsDigest := sha256.Sum256([]byte(strings.Join(req.Caps, "\x00")))
	ctx := envelopev2.Context{
		SigningKID:   []byte(signingEntry.KID),
		KeyKID:       programKeyID(session.KeyVersion),
		KeyEpoch:     session.KeyVersion,
		BuildID:      req.BuildID,
		ServerID:     "server-a",
		ComponentID:  "program",
		ArtifactID:   req.ScriptName,
		SessionID:    req.SessionID,
		DeviceIDHash: []byte(lease.SubjectHash(req.DeviceID)),
		IssuedAt:     uint64(now.Unix()),
		NotAfter:     uint64(now.Add(10 * time.Minute).Unix()),
		Seq:          1,
		PayloadKind:  "script",
		EngineID:     "goja/es",
		VMOpcodes:    1,
		CapsDigest:   capsDigest[:],
	}

	blob, err := sealer.Seal(r.Context(), []byte(programSource), ctx)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}

	log.Printf("下发程序 %s: 明文 %d 字节 -> envelope %d 字节, key_kid=%s",
		req.SessionID[:12], len(programSource), len(blob), string(ctx.KeyKID))

	writeJSON(w, 200, map[string]any{
		"envelope": base64.RawURLEncoding.EncodeToString(blob),
	})
}

func (s *server) handleProgramKey(w http.ResponseWriter, r *http.Request) {
	// 密钥本体不能通过该端点交付；保留端点是为了让旧客户端得到明确失败。
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusGone, map[string]string{
		"error": "plaintext key delivery disabled; decrypt with the key derived from the verified session lease",
	})
}

func programKeyID(epoch uint64) []byte {
	return []byte(fmt.Sprintf("program-v%d", epoch))
}

func (s *server) newProgramSealer(encKey []byte) (*envelopev2.Sealer, error) {
	signingEntry, err := s.signing.Active()
	if err != nil {
		return nil, fmt.Errorf("program signing key is not configured: %w", err)
	}
	if s.programNonces == nil {
		return nil, fmt.Errorf("program nonce store is not configured")
	}
	sealer, err := envelopev2.NewSealer(ed25519.PrivateKey(signingEntry.Key), encKey)
	if err != nil {
		return nil, err
	}
	return sealer.WithNonceStore(s.programNonces), nil
}

// memNonceStore 是 envelope/v2 的进程内 nonce 唯一性实现。生产环境应换
// 成跨实例持久化存储（T03）。
type memNonceStore struct {
	mu   sync.Mutex
	seen map[string]bool
}

func newMemNonceStore() *memNonceStore {
	return &memNonceStore{seen: make(map[string]bool)}
}

func (m *memNonceStore) Reserve(_ context.Context, id envelopev2.ReplayIdentity, nonce []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := string(id.KeyKID) + "/" + fmt.Sprint(id.KeyEpoch) + "/" + id.SessionID + "/" + string(nonce)
	if m.seen[key] {
		return envelopev2.ErrNonce
	}
	m.seen[key] = true
	return nil
}
