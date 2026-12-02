// Command server 演示服务端：签发租约 + 下发按需密钥 + 响应加密。
//
// 关键设计：服务端是唯一持有长期密钥的地方。
// 客户端只拿到「本次会话的临时材料」和「本功能的短期密钥」。
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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

	protoa "github.com/AsisYu/go-app/pkg/protect/a"

	"github.com/AsisYu/go-app/pkg/envelope"
	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/payload"
	"github.com/AsisYu/go-app/pkg/session"
	"github.com/AsisYu/go-app/pkg/trust"
	trustsigning "github.com/AsisYu/go-app/pkg/trust/signing"
)

type server struct {
	keys    *keystore.EncryptionStore
	signing *keystore.SigningStore

	// rootPriv/rootPub 是 demo 的离线信任根，用于给 SigningStore 里的每个
	// active signing kid 签发 root-signed kid 语句（见 /signing/keys）。
	rootPriv ed25519.PrivateKey
	rootPub  ed25519.PublicKey

	adminToken string

	mu       sync.RWMutex
	sessions map[string]*sessionState

	// activeKey 是当前用于加密下发内容的密钥。
	// 与 keystore 的活动版本保持同步。
	activeKey *keystore.EncryptionEntry

	// bindings 模拟服务端业务状态：凭据哈希 -> 已绑定的服务器。
	// 真实系统里这是数据库查询，这里用内存表 + 预置数据演示。
	bindings map[string]string
}

type sessionState struct {
	SID        string
	SessionKey []byte // 会话密钥：用于加密向该客户端下发的数据
	Caps       map[string]bool
	BuildID    string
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

	ks := keystore.NewEncryptionStore()
	now := time.Now()
	if _, err := ks.Generate(encryptionKID, 1, now, 0); err != nil {
		log.Fatal(err)
	}

	signingStore := keystore.NewSigningStore()
	if _, err := signingStore.Generate(signingKID); err != nil {
		log.Fatal(err)
	}

	// demo 离线信任根：客户端必须预置该公钥（带外 pin），/trust/root 只是
	// 诊断回显，不参与信任建立。
	rootPub, rootPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("PINNED_TRUST_ROOT=%s", base64.RawURLEncoding.EncodeToString(rootPub))

	active, err := ks.Active(encryptionKID, now)
	if err != nil {
		log.Fatal(err)
	}

	s := &server{
		activeKey:  active,
		keys:       ks,
		signing:    signingStore,
		rootPriv:   rootPriv,
		rootPub:    rootPub,
		adminToken: adminToken,
		sessions:   make(map[string]*sessionState),
		bindings: map[string]string{
			// demo 凭据 -> 已绑定到 server-a。请求别的服务器必须被拒绝。
			lease.SubjectHash("demo-card-key"): "server-a",
		},
	}

	log.Printf("listening on %s", *addr)

	mux := newMux(s)
	log.Fatal(http.ListenAndServe(*addr, mux))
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
	// 返回每个 active signing kid 的 root-signed kid 语句。客户端先 pin 信任
	// 根公钥，再校验这些语句后得到可信 kid -> 公钥映射，而不是直接信任
	// 网络上取到的公钥。该响应只含公钥与签名，绝无签名私钥。
	type signedKid struct {
		KID           string `json:"kid"`
		PublicKey     string `json:"public_key"`
		RootSignature string `json:"root_signature"`
	}
	out := []signedKid{}
	for _, info := range s.signing.List() {
		if info.State != keystore.SigningActive.String() {
			continue
		}
		e, err := s.signing.Get(info.KID)
		if err != nil {
			continue
		}
		pub := ed25519.PrivateKey(e.Key).Public().(ed25519.PublicKey)
		sig, err := trustsigning.SignKid(s.rootPriv, info.KID, pub)
		if err != nil {
			continue
		}
		// 自检：签出的 kid 语句必须能被自己的信任根验过，防止签发侧实现
		// 与 pkg/trust 的验签定义漂移。
		if err := trust.VerifyKid(s.rootPub, info.KID, pub, sig); err != nil {
			continue
		}
		out = append(out, signedKid{
			KID:           info.KID,
			PublicKey:     base64.RawURLEncoding.EncodeToString(pub),
			RootSignature: base64.RawURLEncoding.EncodeToString(sig),
		})
	}
	writeJSON(w, 200, map[string]any{"signed_kids": out})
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
	e, err := s.signing.Rotate(newKID)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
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
	if err := s.signing.Revoke(req.KID); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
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
		BuildID:    req.BuildID,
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
//   /program/key：下发对应的解密密钥
// ────────────────────────────────────────────────────────────────

// programStore 保存本次会话应下发的密文（真实实现应存数据库）。
// KeyKID/KeyEpoch 把密文绑定到它加密时使用的那个 epoch，轮换之后仍能按
// 信封声明的 epoch 取到正确的解密密钥，而不是误取当前 active epoch。
type programStore struct {
	Cipher     []byte
	KeyRef     string
	KeyKID     string
	KeyEpoch   uint64
	SigningKID string
	Source     string // 明文字节数，仅用于日志
	IssuedAt   int64
}

var storedPrograms sync.Map // sessionID -> *programStore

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
		DeviceID string   `json:"device_id"`
		BuildID  string   `json:"build_id"`
		Nonce    string   `json:"nonce"`
		Caps     []string `json:"caps"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if req.DeviceID == "" || req.Nonce == "" {
		writeJSON(w, 400, map[string]string{"error": "missing fields"})
		return
	}

	// 取当前活动的密钥（密文用它能解开）
	s.mu.RLock()
	active := s.activeKey
	s.mu.RUnlock()
	if active == nil {
		writeJSON(w, 503, map[string]string{"error": "no active key"})
		return
	}

	// 每次下发都用新的 salt/nonce，同一脚本两次下发密文不同
	enc := protoa.New()
	p, err := enc.PackWith(active.Key[:], []byte(programSource), "program/main", nil)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}

	// 签名：Ed25519 over 原始密文字节（先签名后分发）。用 SigningStore 的
	// active 签名密钥，使签名密钥轮换/吊销对下发的信封真实生效。
	signingEntry, err := s.signing.Active()
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "no active signing key"})
		return
	}
	sig := ed25519.Sign(ed25519.PrivateKey(signingEntry.Key), p.Cipher)

	sid := lease.SubjectHash(req.DeviceID + req.Nonce)
	storedPrograms.Store(sid, &programStore{
		Cipher:     p.Cipher,
		KeyRef:     p.KeyRef,
		KeyKID:     active.KID,
		KeyEpoch:   active.Epoch,
		SigningKID: signingEntry.KID,
		Source:     fmt.Sprint(len(programSource)),
		IssuedAt:   time.Now().Unix(),
	})

	log.Printf("下发程序 %s: 明文 %s 字节 → 密文 %d 字节, keyRef=%s, epoch=%d, signingKid=%s",
		sid[:12], fmt.Sprint(len(programSource)), len(p.Cipher), p.KeyRef, active.Epoch, signingEntry.KID)

	writeJSON(w, 200, map[string]any{
		"payload":     base64.RawURLEncoding.EncodeToString(p.Cipher),
		"signature":   base64.RawURLEncoding.EncodeToString(sig),
		"key_ref":     p.KeyRef,
		"key_kid":     active.KID,
		"key_epoch":   active.Epoch,
		"signing_kid": signingEntry.KID,
		"not_after":   time.Now().Add(10 * time.Minute).Unix(),
		"session_id":  sid,
	})
}

func (s *server) handleProgramKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		KeyRef   string `json:"key_ref"`
		Payload  string `json:"payload"`
		DeviceID string `json:"device_id"`
		BuildID  string `json:"build_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}

	// 校验 KeyRef 与请求体摘要是否匹配某个已下发程序，
	// 防止用别人的载荷来换取密钥。
	want, _ := base64.RawURLEncoding.DecodeString(req.Payload)
	var matched *programStore
	storedPrograms.Range(func(k, v any) bool {
		ps := v.(*programStore)
		if ps.KeyRef == req.KeyRef && bytes.Equal(ps.Cipher, want) {
			matched = ps
			return false
		}
		return true
	})
	if matched == nil {
		writeJSON(w, 403, map[string]string{"error": "payload not issued by this server"})
		return
	}

	// 本 demo 不提供解密投递：这里只回显密文当年加密所用的 key_kid/key_epoch
	// 标识，绝不下发密钥本体。客户端如需解密，必须由运维通过鉴权后的管理
	// 通道按该 epoch 从 EncryptionStore 单独取钥；本 demo 未暴露该通道。
	// 这样即使轮换之后，这里返回的仍然是密文当年所用的 epoch，而不是当前
	// active epoch。
	writeJSON(w, 200, map[string]any{
		"key_kid":   matched.KeyKID,
		"key_epoch": matched.KeyEpoch,
		"not_after": time.Now().Add(10 * time.Minute).Unix(),
	})
}
