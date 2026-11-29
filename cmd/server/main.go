// Command server 演示服务端：签发租约 + 下发按需密钥 + 响应加密。
//
// 关键设计：服务端是唯一持有长期密钥的地方。
// 客户端只拿到「本次会话的临时材料」和「本功能的短期密钥」。
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/AsisYu/go-app/pkg/envelope"
	"github.com/AsisYu/go-app/pkg/keystore"
	"github.com/AsisYu/go-app/pkg/lease"
	"github.com/AsisYu/go-app/pkg/session"
)

type server struct {
	signer  *lease.Signer
	keys    *keystore.KeyStore
	sealer  *envelope.Sealer
	opener  *envelope.Opener

	mu       sync.RWMutex
	sessions map[string]*sessionState
}

type sessionState struct {
	Pair      *session.Pair
	Envelope  []byte // 会话密钥，用于加密响应体
	ExpiresAt time.Time
}

type issueReq struct {
	Subject     string `json:"subject"`
	DeviceID    string `json:"device_id"`
	BindServer  string `json:"bind_server"`
	BuildID     string `json:"build_id"`
	ClientVer   string `json:"client_version"`
	ClientPub   string `json:"client_pub"` // base64url, 客户端临时 X25519 公钥
	Capabilities []string `json:"capabilities"`
}

type issueResp struct {
	Lease   lease.Signed `json:"lease"`
	ServerPub string     `json:"server_pub"` // base64url, 服务端临时公钥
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

	s := &server{
		signer:   signer,
		keys:     ks,
		sealer:   sealer,
		opener:   opener,
		sessions: make(map[string]*sessionState),
	}

	log.Printf("public key: %s", signer.PublicKeyB64())
	log.Printf("listening on %s", *addr)

	mux := http.NewServeMux()
	mux.HandleFunc("/pubkey", s.handlePubKey)
	mux.HandleFunc("/issue", s.handleIssue)
	mux.HandleFunc("/keys", s.handleKeys)
	mux.HandleFunc("/rotate", s.handleRotate)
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
	s.mu.Lock()
	s.sealer, s.opener = sealer, opener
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

	g := lease.Grant{
		BuildID:      req.BuildID,
		ClientVersion: req.ClientVer,
		Subject:      lease.SubjectHash(req.Subject),
		DeviceID:     req.DeviceID,
		BindServer:   req.BindServer,
		KeyVersion:   active.Version,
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
	s.mu.Lock()
	s.sessions[sid] = &sessionState{
		Pair:      srvPair,
		Envelope:  sessKey,
		ExpiresAt: now.Add(900 * time.Second),
	}
	s.mu.Unlock()

	writeJSON(w, 200, issueResp{
		Lease:     signed,
		ServerPub: base64.RawURLEncoding.EncodeToString(srvPair.Public[:]),
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

var _ = fmt.Sprintf
var _ = ed25519.PublicKeySize