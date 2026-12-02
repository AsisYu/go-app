// Command app-server 是真实可用的服务端：签发租约 + 下发加密脚本。
//
// 这是用户实际会部署的东西。它持有：
//   - Ed25519 私钥（签发租约）
//   - 主密钥（加密脚本）
//   - 库存的脚本（业务逻辑）
//
// 启动后监听 HTTP，客户端启动时向它请求。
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
	"path/filepath"
	"strings"
	"sync"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/session"
)

type server struct {
	mu        sync.RWMutex
	signer    *lease.Signer
	master    []byte
	scriptDir string
	sessions  map[string]*appSession

	signingPriv   ed25519.PrivateKey
	programNonces *memNonceStore

	// adminToken 保护返回密钥本体的管理端点（如 /program/key）。
	adminToken string

	// 简单的卡密表（真实实现应存数据库）
	cards map[string]cardInfo
}

type appSession struct {
	Key          []byte
	DeviceID     string
	BuildID      string
	ServerID     string
	ExpiresAt    time.Time
	Capabilities []string
}

type cardInfo struct {
	Expiry  int64
	Devices map[string]bool
	Server  string
}

func main() {
	addr := flag.String("addr", ":8443", "监听地址")
	cert := flag.String("cert", "", "TLS 证书（留空则用 HTTP）")
	key := flag.String("key", "", "TLS 私钥")
	scriptDir := flag.String("scripts", "examples/app/script", "脚本目录")
	cardKeys := flag.String("cards", "", "逗号分隔的卡密（留空则自动生成一个）")
	flag.Parse()

	if err := serve(*addr, *cert, *key, *scriptDir, *cardKeys); err != nil {
		log.Fatal(err)
	}
}

func serve(addr, cert, key, scriptDir, cardKeys string) error {
	master, err := loadMaster(os.Getenv("APP_MASTER"))
	if err != nil {
		return err
	}
	adminToken := os.Getenv("ADMIN_TOKEN")
	if adminToken == "" {
		adminToken = randomAdminToken()
		fmt.Printf("⚠️  未设置 ADMIN_TOKEN，已生成临时管理 token: %s\n\n", adminToken)
	}
	s, err := newAppServer(master, scriptDir, cardKeys, adminToken)
	if err != nil {
		return err
	}
	pub := s.signer.PublicKey()
	fmt.Printf("═══════════════════════════════════════════\n")
	fmt.Printf("  APP 服务端\n")
	fmt.Printf("═══════════════════════════════════════════\n")
	fmt.Printf("  监听:      %s\n", addr)
	fmt.Printf("  公钥:      %s\n", base64.RawURLEncoding.EncodeToString(pub))
	fmt.Printf("  脚本目录:  %s\n", scriptDir)
	fmt.Printf("  卡密数:    %d\n", len(s.cards))
	fmt.Printf("═══════════════════════════════════════════\n\n")

	srv := &http.Server{Addr: addr, Handler: s.routes()}
	if cert != "" && key != "" {
		log.Printf("HTTPS 启动")
		return srv.ListenAndServeTLS(cert, key)
	}
	return srv.ListenAndServe()
}

func loadMaster(masterB64 string) ([]byte, error) {
	if masterB64 == "" {
		master := make([]byte, 32)
		if _, err := rand.Read(master); err != nil {
			return nil, err
		}
		fmt.Printf("⚠️  未设置 APP_MASTER，随机生成主密钥（重启后旧密文无法解密）\n")
		fmt.Printf("    主密钥: %s\n", base64.RawURLEncoding.EncodeToString(master))
		fmt.Printf("    下次启动请设置: export APP_MASTER=%s\n\n",
			base64.RawURLEncoding.EncodeToString(master))
		return master, nil
	}
	master, err := base64.RawURLEncoding.DecodeString(masterB64)
	if err != nil || len(master) != 32 {
		return nil, fmt.Errorf("APP_MASTER 必须是 32 字节 base64url")
	}
	return master, nil
}

func newAppServer(master []byte, scriptDir, cardKeys, adminToken string) (*server, error) {
	if len(master) != 32 {
		return nil, fmt.Errorf("master must be 32 bytes")
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	signer, err := lease.NewSignerWithKID(seed, "app-signing")
	if err != nil {
		return nil, err
	}
	signingPriv := ed25519.NewKeyFromSeed(seed)

	programNonces := newMemNonceStore()

	s := &server{
		signer:        signer,
		master:        master,
		scriptDir:     scriptDir,
		signingPriv:   signingPriv,
		programNonces: programNonces,
		sessions:      make(map[string]*appSession),
		adminToken:    adminToken,
		cards:         map[string]cardInfo{},
	}

	// 卡密
	if cardKeys != "" {
		for _, k := range splitComma(cardKeys) {
			s.cards[k] = cardInfo{
				Expiry:  time.Now().Add(30 * 24 * time.Hour).Unix(),
				Devices: map[string]bool{},
				Server:  "demo-server",
			}
		}
	} else {
		k := randomCard()
		s.cards[k] = cardInfo{
			Expiry:  time.Now().Add(24 * time.Hour).Unix(),
			Devices: map[string]bool{},
			Server:  "demo-server",
		}
		fmt.Printf("生成的测试卡密: %s\n\n", k)
	}
	return s, nil
}

func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/pubkey", s.handlePubKey)
	mux.HandleFunc("/api/v4/verify", s.handleVerify)
	mux.HandleFunc("/program", s.handleProgram)
	mux.HandleFunc("/program/key", s.handleProgramKey)
	mux.HandleFunc("/report", s.handleReport)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "time": time.Now().Unix()})
	})
	return mux
}

// ────────────────────────────────────────────────────────
// /pubkey
// ────────────────────────────────────────────────────────

func (s *server) handlePubKey(w http.ResponseWriter, r *http.Request) {
	pub := s.signer.PublicKey()
	writeJSON(w, 200, map[string]any{
		"public_key": base64.RawURLEncoding.EncodeToString(pub),
	})
}

// ────────────────────────────────────────────────────────
// /api/v4/verify — 卡密验证 + 签发租约
// ────────────────────────────────────────────────────────

func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		CardKey    string `json:"card_key"`
		DeviceID   string `json:"device_id"`
		Nonce      string `json:"nonce"`
		BuildID    string `json:"build_id"`
		BindServer string `json:"bind_server"`
		ClientPub  string `json:"client_pub"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"code": "BAD_REQUEST"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	card, ok := s.cards[req.CardKey]
	if !ok {
		writeJSON(w, 403, map[string]string{"code": "CARD_NOT_FOUND", "message": "卡密不存在"})
		fmt.Printf("[拒绝] 卡密不存在: %s\n", redact(req.CardKey))
		return
	}
	if time.Now().Unix() > card.Expiry {
		writeJSON(w, 403, map[string]string{"code": "CARD_EXPIRED", "message": "卡密已失效"})
		fmt.Printf("[拒绝] 卡密过期: %s\n", redact(req.CardKey))
		return
	}
	clientPub, err := base64.RawURLEncoding.DecodeString(req.ClientPub)
	if err != nil || len(clientPub) != session.PubKeyLen {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "BAD_CLIENT_PUB"})
		return
	}
	if req.DeviceID == "" || req.Nonce == "" || req.BuildID == "" || req.BindServer == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "MISSING_FIELDS"})
		return
	}
	// 设备绑定：首次激活登记，后续必须一致
	if len(card.Devices) == 0 {
		card.Devices[req.DeviceID] = true
		s.cards[req.CardKey] = card
	} else if !card.Devices[req.DeviceID] {
		writeJSON(w, 403, map[string]string{"code": "MULTI_LOGIN", "message": "设备不匹配"})
		fmt.Printf("[拒绝] 设备不匹配: %s\n", redact(req.CardKey))
		return
	}

	serverPair, err := session.NewEphemeralPair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	shared, err := serverPair.DeriveShared(clientPub)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "KEY_AGREEMENT_FAILED"})
		return
	}
	salt := make([]byte, session.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	subject := lease.SubjectHash(req.CardKey)
	sid := lease.SubjectHash(req.DeviceID + req.ClientPub)
	transcript, err := session.DeriveTranscriptKeys(shared, salt, session.Info{
		BuildID:     req.BuildID,
		ServerID:    req.BindServer,
		ComponentID: "app",
		SessionID:   sid,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"code": "DERIVE_FAILED"})
		return
	}
	signed, err := s.signer.Issue(lease.Grant{
		BuildID:      req.BuildID,
		Subject:      subject,
		DeviceID:     req.DeviceID,
		ServerID:     req.BindServer,
		Session:      sid,
		KeyVersion:   1,
		EphemeralPub: serverPair.Public[:],
		Salt:         salt,
		Capabilities: []string{"general", "chat"},
	}, time.Now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.sessions[sid] = &appSession{
		Key:          transcript.Enc,
		DeviceID:     req.DeviceID,
		BuildID:      req.BuildID,
		ServerID:     req.BindServer,
		ExpiresAt:    time.Now().Add(15 * time.Minute),
		Capabilities: []string{"general", "chat"},
	}
	fmt.Printf("[签发] %s (subject %s) 会话=%s 租约15分钟\n", redact(req.CardKey), subject[:12], sid)
	writeJSON(w, 200, map[string]any{
		"lease":      signed,
		"server_pub": base64.RawURLEncoding.EncodeToString(serverPair.Public[:]),
		"session_id": sid,
	})
}

// ────────────────────────────────────────────────────────
// /program — 下发加密脚本
// ────────────────────────────────────────────────────────

func (s *server) handleProgram(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		ScriptName string   `json:"script_name"`
		SessionID  string   `json:"session_id"`
		DeviceID   string   `json:"device_id"`
		BuildID    string   `json:"build_id"`
		Nonce      string   `json:"nonce"`
		Caps       []string `json:"caps"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if req.SessionID == "" || req.DeviceID == "" || req.Nonce == "" {
		writeJSON(w, 400, map[string]string{"error": "missing fields"})
		return
	}
	if req.ScriptName == "" {
		req.ScriptName = "chat.js"
	}
	if req.BuildID == "" {
		req.BuildID = "local"
	}

	// 防路径穿越
	clean := filepath.Base(req.ScriptName)
	path := filepath.Join(s.scriptDir, clean)
	src, err := os.ReadFile(path)
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": "script not found"})
		return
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
	now := time.Now()
	capsDigest := sha256.Sum256([]byte(strings.Join(req.Caps, "\x00")))
	ctx := envelopev2.Context{
		SigningKID:   []byte("app-signing"),
		KeyKID:       []byte("session-program-v1"),
		KeyEpoch:     1,
		BuildID:      req.BuildID,
		ServerID:     session.ServerID,
		ComponentID:  "app",
		ArtifactID:   clean,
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

	if len(session.Key) != envelopev2.KeyLen || nonces == nil {
		writeJSON(w, 503, map[string]string{"error": "session key unavailable"})
		return
	}
	sealer, err := envelopev2.NewSealer(s.signingPriv, session.Key)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	sealer = sealer.WithNonceStore(nonces)
	blob, err := sealer.Seal(r.Context(), src, ctx)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}

	fmt.Printf("[下发] %s: %d 字节明文 -> envelope %d 字节\n", clean, len(src), len(blob))

	writeJSON(w, 200, map[string]any{
		"envelope": base64.RawURLEncoding.EncodeToString(blob),
	})
}

// ────────────────────────────────────────────────────────
// /program/key — 已禁用。程序密钥只能由 /api/v4/verify 的会话租约派生。
// ────────────────────────────────────────────────────────

func (s *server) handleProgramKey(w http.ResponseWriter, r *http.Request) {
	// 即使管理 token 正确，也不存在可返回的明文密钥路径。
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

// ────────────────────────────────────────────────────────
// /report — 接收客户端上报
// ────────────────────────────────────────────────────────

func (s *server) handleReport(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body)
	fmt.Printf("[上报] %v\n", body)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ────────────────────────────────────────────────────────
// 工具
// ────────────────────────────────────────────────────────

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

func randomAdminToken() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, code int, obj any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(obj)
}

func randomCard() string {
	b := make([]byte, 22)
	rand.Read(b)
	return "netcraft_" + base64.StdEncoding.EncodeToString(b)
}

func redact(s string) string {
	if len(s) <= 12 {
		return "***"
	}
	return s[:12] + "***"
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == ',' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		cur += string(c)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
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
	k := string(id.KeyKID) + "/" + fmt.Sprint(id.KeyEpoch) + "/" + id.SessionID + "/" + string(nonce)
	if m.seen[k] {
		return envelopev2.ErrNonce
	}
	m.seen[k] = true
	return nil
}
