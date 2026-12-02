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
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AsisYu/go-app/pkg/lease"
	protoa "github.com/AsisYu/go-app/pkg/protect/a"
)

type server struct {
	mu        sync.RWMutex
	signer    *lease.Signer
	master    []byte
	scriptDir string
	activeKey *protoa.Encryptor

	// adminToken 保护返回密钥本体的管理端点（如 /program/key）。
	adminToken string

	// 已下发的载荷摘要，防冒认换密钥
	issued map[string]issuedProgram

	// 简单的卡密表（真实实现应存数据库）
	cards map[string]cardInfo
}

type issuedProgram struct {
	Cipher []byte
	KeyRef string
	Expiry int64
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

	// 主密钥：从环境读，或随机生成（生产必须固定）
	masterB64 := os.Getenv("APP_MASTER")
	var master []byte
	if masterB64 == "" {
		master = make([]byte, 32)
		rand.Read(master)
		fmt.Printf("⚠️  未设置 APP_MASTER，随机生成主密钥（重启后旧密文无法解密）\n")
		fmt.Printf("    主密钥: %s\n", base64.RawURLEncoding.EncodeToString(master))
		fmt.Printf("    下次启动请设置: export APP_MASTER=%s\n\n",
			base64.RawURLEncoding.EncodeToString(master))
	} else {
		var err error
		master, err = base64.RawURLEncoding.DecodeString(masterB64)
		if err != nil || len(master) != 32 {
			log.Fatalf("APP_MASTER 必须是 32 字节 base64url")
		}
	}

	// 管理 token：返回密钥本体的端点必须鉴权。未设置时生成随机 token 并打印。
	adminToken := os.Getenv("ADMIN_TOKEN")
	if adminToken == "" {
		adminToken = randomAdminToken()
		fmt.Printf("⚠️  未设置 ADMIN_TOKEN，已生成临时管理 token: %s\n\n", adminToken)
	}

	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	signer, err := lease.NewSigner(seed)
	if err != nil {
		log.Fatal(err)
	}
	pub := signer.PublicKey()

	s := &server{
		signer:     signer,
		master:     master,
		scriptDir:  *scriptDir,
		activeKey:  protoa.New(),
		adminToken: adminToken,
		issued:     map[string]issuedProgram{},
		cards:      map[string]cardInfo{},
	}

	// 卡密
	if *cardKeys != "" {
		for _, k := range splitComma(*cardKeys) {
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

	mux := http.NewServeMux()
	mux.HandleFunc("/pubkey", s.handlePubKey)
	mux.HandleFunc("/api/v4/verify", s.handleVerify)
	mux.HandleFunc("/program", s.handleProgram)
	mux.HandleFunc("/program/key", s.handleProgramKey)
	mux.HandleFunc("/report", s.handleReport)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "time": time.Now().Unix()})
	})

	fmt.Printf("═══════════════════════════════════════════\n")
	fmt.Printf("  APP 服务端\n")
	fmt.Printf("═══════════════════════════════════════════\n")
	fmt.Printf("  监听:      %s\n", *addr)
	fmt.Printf("  公钥:      %s\n", base64.RawURLEncoding.EncodeToString(pub))
	fmt.Printf("  脚本目录:  %s\n", *scriptDir)
	fmt.Printf("  卡密数:    %d\n", len(s.cards))
	fmt.Printf("═══════════════════════════════════════════\n\n")

	srv := &http.Server{Addr: *addr, Handler: mux}
	if *cert != "" && *key != "" {
		log.Printf("HTTPS 启动")
		log.Fatal(srv.ListenAndServeTLS(*cert, *key))
	}
	log.Fatal(srv.ListenAndServe())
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
	// 设备绑定：首次激活登记，后续必须一致
	if len(card.Devices) == 0 {
		card.Devices[req.DeviceID] = true
		s.cards[req.CardKey] = card
	} else if !card.Devices[req.DeviceID] {
		writeJSON(w, 403, map[string]string{"code": "MULTI_LOGIN", "message": "设备不匹配"})
		fmt.Printf("[拒绝] 设备不匹配: %s\n", redact(req.CardKey))
		return
	}

	// payload 里带上解密密钥
	extra := map[string]any{
		"device_id": req.DeviceID,
		"nonce":     req.Nonce,
		"services": []map[string]any{
			{
				"service_id":   1,
				"service_name": "demo",
				"decrypt_key":  base64.RawURLEncoding.EncodeToString(s.master),
			},
		},
	}
	payloadBytes, _ := json.Marshal(extra)
	sig := s.signer.SignRaw(payloadBytes)

	subject := lease.SubjectHash(req.CardKey)
	sid := randomID()
	fmt.Printf("[签发] %s (subject %s) 会话=%s 租约15分钟\n", redact(req.CardKey), subject[:12], sid)
	writeJSON(w, 200, map[string]any{
		"payload":    base64.RawURLEncoding.EncodeToString(payloadBytes),
		"signature":  base64.RawURLEncoding.EncodeToString(sig),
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
		ScriptName string `json:"script_name"`
		DeviceID   string `json:"device_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	if req.ScriptName == "" {
		req.ScriptName = "chat.js"
	}

	// 防路径穿越
	clean := filepath.Base(req.ScriptName)
	path := filepath.Join(s.scriptDir, clean)
	src, err := os.ReadFile(path)
	if err != nil {
		writeJSON(w, 404, map[string]string{"error": "script not found"})
		return
	}

	keyRef := "app/" + clean
	packed, err := s.activeKey.PackWith(s.master, src, keyRef, nil)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	sig := s.signer.SignRaw(packed.Cipher)

	sid := randomID()
	s.mu.Lock()
	s.issued[sid] = issuedProgram{
		Cipher: packed.Cipher,
		KeyRef: packed.KeyRef,
		Expiry: time.Now().Add(10 * time.Minute).Unix(),
	}
	s.mu.Unlock()

	fmt.Printf("[下发] %s: %d 字节明文 → %d 字节密文\n", clean, len(src), len(packed.Cipher))

	writeJSON(w, 200, map[string]any{
		"payload":    base64.RawURLEncoding.EncodeToString(packed.Cipher),
		"signature":  base64.RawURLEncoding.EncodeToString(sig),
		"key_ref":    packed.KeyRef,
		"not_after":  time.Now().Add(10 * time.Minute).Unix(),
		"session_id": sid,
		"script":     clean,
	})
}

// ────────────────────────────────────────────────────────
// /program/key — 下发解密密钥
// ────────────────────────────────────────────────────────

func (s *server) handleProgramKey(w http.ResponseWriter, r *http.Request) {
	// 该端点会返回 AES 解密密钥本体，必须鉴权：未授权一律 401。
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Payload string `json:"payload"`
		KeyRef  string `json:"key_ref"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	want, _ := base64.RawURLEncoding.DecodeString(req.Payload)

	s.mu.RLock()
	found := false
	for _, p := range s.issued {
		if p.KeyRef == req.KeyRef && string(p.Cipher) == string(want) {
			found = true
			break
		}
	}
	s.mu.RUnlock()

	if !found {
		fmt.Printf("[拒绝] 载荷不是本服务器签发的\n")
		writeJSON(w, 403, map[string]string{"error": "payload not issued by this server"})
		return
	}

	writeJSON(w, 200, map[string]any{
		"key": base64.RawURLEncoding.EncodeToString(s.master),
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

func randomID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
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
