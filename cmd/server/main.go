// Command server 演示服务端：签发租约 + 下发按需密钥 + 响应加密。
//
// 关键设计：服务端是唯一持有长期密钥的地方。
// 客户端只拿到「本次会话的临时材料」和「本功能的短期密钥」。
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"

	"github.com/AsisYu/go-app/pkg/envelope"
	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/payload"
	"github.com/AsisYu/go-app/pkg/session"
)

type server struct {
	signer *lease.Signer
	keys   *keystore.KeyStore
	sealer *envelope.Sealer
	opener *envelope.Opener

	mu       sync.RWMutex
	sessions map[string]*sessionState

	// activeKey 是当前用于加密下发内容的密钥。
	// 与 keystore 的活动版本保持同步。
	activeKey *keystore.Entry

	// signingPriv 是租约签名身份的私钥，也用于 envelope/v2 程序载荷签名。
	signingPriv ed25519.PrivateKey

	// programSealer 使用与租约相同的 Ed25519 身份，以及 activeKey
	// 的 AES 密钥，签发 envelope/v2 程序载荷。
	programSealer *envelopev2.Sealer
	programNonces *memNonceStore

	// bindings 模拟服务端业务状态：凭据哈希 -> 已绑定的服务器。
	// 真实系统里这是数据库查询，这里用内存表 + 预置数据演示。
	bindings map[string]string
}

type sessionState struct {
	SID        string
	Pair       *session.Pair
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

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	flag.Parse()

	seed, err := lease.RandomSeed()
	if err != nil {
		log.Fatal(err)
	}
	signer, err := lease.NewSigner(seed)
	if err != nil {
		log.Fatal(err)
	}
	signingPriv := ed25519.NewKeyFromSeed(seed)

	ks := keystore.New()
	now := time.Now()
	if _, err := ks.Generate(1, now, 0); err != nil {
		log.Fatal(err)
	}

	active, err := ks.Active(now)
	if err != nil {
		log.Fatal(err)
	}
	sealer, err := envelope.NewSealer(active.Key)
	if err != nil {
		log.Fatal(err)
	}
	opener, err := envelope.NewOpener(active.Key)
	if err != nil {
		log.Fatal(err)
	}

	programNonces := newMemNonceStore()
	programSealer, err := envelopev2.NewSealer(signingPriv, active.Key)
	if err != nil {
		log.Fatal(err)
	}
	programSealer = programSealer.WithNonceStore(programNonces)

	s := &server{
		activeKey:     active,
		signingPriv:   signingPriv,
		signer:        signer,
		keys:          ks,
		sealer:        sealer,
		opener:        opener,
		programSealer: programSealer,
		programNonces: programNonces,
		sessions:      make(map[string]*sessionState),
		bindings: map[string]string{
			// demo 凭据 -> 已绑定到 server-a。请求别的服务器必须被拒绝。
			lease.SubjectHash("demo-card-key"): "server-a",
		},
	}

	log.Printf("public key: %s", signer.PublicKeyB64())
	log.Printf("listening on %s", *addr)

	mux := http.NewServeMux()
	mux.HandleFunc("/pubkey", s.handlePubKey)
	mux.HandleFunc("/issue", s.handleIssue)
	mux.HandleFunc("/keys", s.handleKeys)
	mux.HandleFunc("/rotate", s.handleRotate)
	mux.HandleFunc("/bundle", s.handleBundle)
	mux.HandleFunc("/program", s.handleProgram)
	mux.HandleFunc("/program/key", s.handleProgramKey)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func (s *server) handlePubKey(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"public_key": s.signer.PublicKeyB64()})
}

func (s *server) handleKeys(w http.ResponseWriter, r *http.Request) {
	// 只暴露元信息，密钥本体永不出服务端
	writeJSON(w, 200, map[string]any{"keys": s.keys.List()})
}

func (s *server) handleRotate(w http.ResponseWriter, r *http.Request) {
	// 生产环境必须鉴权：这是高权限操作
	now := time.Now()
	e, err := s.keys.Rotate(now, 0)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	sealer, err := envelope.NewSealer(e.Key)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	opener, err := envelope.NewOpener(e.Key)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	programSealer, err := envelopev2.NewSealer(s.signingPriv, e.Key)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	programSealer = programSealer.WithNonceStore(s.programNonces)
	s.mu.Lock()
	s.sealer, s.opener, s.activeKey = sealer, opener, e
	s.programSealer = programSealer
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"rotated_to": e.Version})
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
	if req.Subject == "" || req.DeviceID == "" || req.ClientPub == "" {
		writeJSON(w, 400, map[string]string{"error": "missing fields"})
		return
	}

	clientPub, err := base64.RawURLEncoding.DecodeString(req.ClientPub)
	if err != nil || len(clientPub) != session.PubKeyLen {
		writeJSON(w, 400, map[string]string{"error": "invalid client_pub"})
		return
	}

	now := time.Now()
	active, err := s.keys.Active(now)
	if err != nil {
		writeJSON(w, 503, map[string]string{"error": "no active key"})
		return
	}

	// 服务端侧临时密钥对
	srvPair, err := session.NewEphemeralPair()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "keygen failed"})
		return
	}

	// 双方各自算出会话密钥，不经过网络
	// 注意：这里用固定盐以让客户端重现；生产环境应把盐放进响应且参与 AAD
	sessKey, err := session.DeriveSessionDeterministic(srvPair.Private(), clientPub,
		[]byte("nvjs-session-v1"), "request")
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "ecdh failed"})
		return
	}

	// 关键：binding 必须由服务端权威决定，不能采信客户端传入值。
	// 客户端说「我绑在 srv-a」只是请求，服务端查自己的业务状态后
	// 才能写入租约。否则客户端自证清白，绑定校验形同虚设。
	boundServer, err := s.resolveBoundServer(req.Subject, req.BindServer)
	if err != nil {
		writeJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}

	g := lease.Grant{
		BuildID:       req.BuildID,
		ClientVersion: req.ClientVer,
		Subject:       lease.SubjectHash(req.Subject),
		DeviceID:      req.DeviceID,
		BindServer:    boundServer,
		KeyVersion:    active.Version,
		// 把服务端临时公钥编码进租约，客户端验签后即可使用
		EphemeralPub: base64.RawURLEncoding.EncodeToString(srvPair.Public[:]),
		Capabilities: req.Capabilities,
	}
	signed, err := s.signer.Issue(g, now)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "sign failed"})
		return
	}

	sid := lease.SubjectHash(req.DeviceID + req.ClientPub)
	caps := make(map[string]bool, len(req.Capabilities))
	for _, c := range req.Capabilities {
		caps[c] = true
	}

	s.mu.Lock()
	s.sessions[sid] = &sessionState{
		SID:        sid,
		Pair:       srvPair,
		SessionKey: sessKey,
		Caps:       caps,
		BuildID:    req.BuildID,
		ExpiresAt:  now.Add(900 * time.Second),
	}
	s.mu.Unlock()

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

// resolveBoundServer 按服务端权威状态决定绑定的服务器。
//
// 规则：
//   - 凭据未绑定过：首次绑定，接受请求值并登记
//   - 已绑定且与请求一致：放行
//   - 已绑定但与请求不一致：拒绝（ErrBindMismatch）
//
// 这样客户端无法通过「谎报 bind_server」换取别的服务器权限。
func (s *server) resolveBoundServer(subject, requested string) (string, error) {
	sh := lease.SubjectHash(subject)

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.bindings[sh]
	if !ok {
		s.bindings[sh] = requested
		return requested, nil
	}
	if existing != requested {
		return "", fmt.Errorf("%w: subject already bound to %q", lease.ErrBindMismatch, existing)
	}
	return existing, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

var _ = fmt.Sprintf
var _ = ed25519.PublicKeySize

// ────────────────────────────────────────────────────────────────
// /program：下发加密并签名的原程序
//   /program/key：下发对应的解密密钥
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
	if req.DeviceID == "" || req.Nonce == "" {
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
	active := s.activeKey
	sealer := s.programSealer
	s.mu.RUnlock()
	if active == nil || sealer == nil {
		writeJSON(w, 503, map[string]string{"error": "no active program sealer"})
		return
	}

	now := time.Now()
	sid := lease.SubjectHash(req.DeviceID + req.Nonce)
	capsDigest := sha256.Sum256([]byte(strings.Join(req.Caps, "\x00")))
	ctx := envelopev2.Context{
		SigningKID:   s.signer.PublicKey(),
		KeyKID:       programKeyID(active.Version),
		KeyEpoch:     uint64(active.Version),
		BuildID:      req.BuildID,
		ServerID:     "server-a",
		ComponentID:  "program",
		ArtifactID:   req.ScriptName,
		SessionID:    sid,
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
		sid[:12], len(programSource), len(blob), string(ctx.KeyKID))

	writeJSON(w, 200, map[string]any{
		"envelope": base64.RawURLEncoding.EncodeToString(blob),
	})
}

func (s *server) handleProgramKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		KeyKID   string `json:"key_kid"`
		KeyEpoch uint64 `json:"key_epoch"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if req.KeyKID == "" {
		writeJSON(w, 400, map[string]string{"error": "missing key_kid"})
		return
	}

	s.mu.RLock()
	active := s.activeKey
	s.mu.RUnlock()
	if active == nil {
		writeJSON(w, 503, map[string]string{"error": "no active key"})
		return
	}
	if req.KeyKID != string(programKeyID(active.Version)) || req.KeyEpoch != uint64(active.Version) {
		writeJSON(w, 404, map[string]string{"error": "unknown key"})
		return
	}

	writeJSON(w, 200, map[string]any{
		"key":   base64.RawURLEncoding.EncodeToString(active.Key),
		"state": "active",
	})
}

func programKeyID(version int) []byte {
	return []byte(fmt.Sprintf("program-v%d", version))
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
