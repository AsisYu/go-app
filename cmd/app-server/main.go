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
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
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

	// 简单的卡密表（真实实现应存数据库）
	cards map[string]cardInfo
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
	s, err := newAppServer(master, scriptDir, cardKeys)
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

func newAppServer(master []byte, scriptDir, cardKeys string) (*server, error) {
	if len(master) != 32 {
		return nil, fmt.Errorf("master must be 32 bytes")
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	signer, err := lease.NewSigner(seed)
	if err != nil {
		return nil, err
	}
	s := &server{
		signer:    signer,
		master:    master,
		scriptDir: scriptDir,
		activeKey: protoa.New(),
		cards:     map[string]cardInfo{},
	}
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
// /program/key — 已废弃，禁止明文密钥投递
// ────────────────────────────────────────────────────────

func (s *server) handleProgramKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	// 解密密钥只能来自调用方已验证签名的租约。保留该路径是为了让旧客户端
	// 得到明确失败，而不是退回明文密钥交付。
	writeJSON(w, http.StatusGone, map[string]string{
		"error": "plaintext key delivery disabled; obtain the key from a verified signed lease",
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
