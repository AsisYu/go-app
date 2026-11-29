// Package lease 实现授权租约：服务端签发、客户端验证的短期凭证。
//
// 与原产品最大的区别：
//   - 客户端只持有公钥，永远拿不到签发私钥
//   - 租约内携带临时 ECDH 公钥，一次一密，历史泄漏不影响未来
//   - 每条租约带独立密钥版本号与到期时间，支持吊销与灰度
package lease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	ErrSignatureInvalid = errors.New("lease: signature invalid")
	ErrExpired          = errors.New("lease: expired")
	ErrNotYetValid      = errors.New("lease: not yet valid")
	ErrBindMismatch     = errors.New("lease: binding mismatch")
	ErrKeyVersion       = errors.New("lease: unsupported key version")
)

// Grant 是租约的有效载荷。字段一旦发布不可改名，只能追加。
type Grant struct {
	ProtocolVersion int    `json:"protocol_version"`
	BuildID         string `json:"build_id"`
	ClientVersion   string `json:"client_version"`
	Subject         string `json:"subject"`      // 卡密哈希或用户 ID，永不明文存卡密
	DeviceID        string `json:"device_id"`    // 设备绑定
	BindServer      string `json:"bind_server"`  // 服务器绑定
	IssuedAt        int64  `json:"issued_at"`
	NotAfter        int64  `json:"not_after"`    // TTL 由服务端决定，如 900 秒
	KeyVersion      int    `json:"key_version"`  // 对应服务端密钥代
	// EphemeralPub 是本次会话的 X25519 公钥（32 字节，base64url）。
	// 客户端用它与自己的临时私钥做 ECDH，得到本会话的消息密钥。
	EphemeralPub string `json:"ephemeral_pub"`
	Capabilities []string `json:"capabilities"`
}

// Signed 是线上传输形态。
type Signed struct {
	Payload   string `json:"payload"`   // base64url(JSON)
	Signature string `json:"signature"` // base64url(Ed25519 over payload bytes)
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64uDecode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// Signer 只存在于服务端。私钥绝不下发。
type Signer struct {
	priv ed25519.PrivateKey
}

// NewSigner 从 32 字节 seed 构造签发器。
func NewSigner(seed []byte) (*Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("lease: seed must be %d bytes", ed25519.SeedSize)
	}
	return &Signer{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// PublicKey 返回用于分发给客户端的公钥。
func (s *Signer) PublicKey() ed25519.PublicKey {
	return s.priv.Public().(ed25519.PublicKey)
}

// PublicKeyB64 返回可分发的 base64url 公钥。
func (s *Signer) PublicKeyB64() string {
	return b64u(s.PublicKey())
}

// Issue 签发租约。
func (s *Signer) Issue(g Grant, now time.Time) (Signed, error) {
	g.ProtocolVersion = 1
	if g.IssuedAt == 0 {
		g.IssuedAt = now.Unix()
	}
	if g.NotAfter == 0 {
		g.NotAfter = now.Add(900 * time.Second).Unix()
	}
	body, err := json.Marshal(g)
	if err != nil {
		return Signed{}, err
	}
	sig := ed25519.Sign(s.priv, body)
	return Signed{Payload: b64u(body), Signature: b64u(sig)}, nil
}

// Verifier 只存在于客户端或任何需要校验的一方。
type Verifier struct {
	pub ed25519.PublicKey
}

// NewVerifier 用服务端分发的公钥构造校验器。
func NewVerifier(pub ed25519.PublicKey) (*Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("lease: public key must be %d bytes", ed25519.PublicKeySize)
	}
	return &Verifier{pub: pub}, nil
}

// NewVerifierB64 从 base64url 公钥构造。
func NewVerifierB64(s string) (*Verifier, error) {
	raw, err := b64uDecode(s)
	if err != nil {
		return nil, err
	}
	return NewVerifier(ed25519.PublicKey(raw))
}

// Expect 描述校验期望值。留空的字段跳过校验。
type Expect struct {
	DeviceID      string
	BindServer    string
	BuildID       string
	ClientVersion string
	KeyVersion    int
	Skew          time.Duration
}

// Verify 校验签名与所有绑定项。签名永远在解析 JSON 之前完成。
func (v *Verifier) Verify(s Signed, exp Expect, now time.Time) (Grant, error) {
	var g Grant

	payload, err := b64uDecode(s.Payload)
	if err != nil {
		return g, fmt.Errorf("%w: payload decode", ErrSignatureInvalid)
	}
	sig, err := b64uDecode(s.Signature)
	if err != nil {
		return g, fmt.Errorf("%w: signature decode", ErrSignatureInvalid)
	}

	// 先验签，后解析。任何解析器漏洞都无法在签名未通过时被触达。
	if !ed25519.Verify(v.pub, payload, sig) {
		return g, ErrSignatureInvalid
	}
	if err := json.Unmarshal(payload, &g); err != nil {
		return g, fmt.Errorf("%w: payload parse", ErrSignatureInvalid)
	}

	if exp.Skew == 0 {
		exp.Skew = 30 * time.Second
	}
	n := now.Unix()
	if n > g.NotAfter+int64(exp.Skew.Seconds()) {
		return g, ErrExpired
	}
	if g.IssuedAt > n+int64(exp.Skew.Seconds()) {
		return g, ErrNotYetValid
	}
	if exp.DeviceID != "" && g.DeviceID != exp.DeviceID {
		return g, fmt.Errorf("%w: device", ErrBindMismatch)
	}
	if exp.BindServer != "" && g.BindServer != exp.BindServer {
		return g, fmt.Errorf("%w: server", ErrBindMismatch)
	}
	if exp.BuildID != "" && g.BuildID != exp.BuildID {
		return g, fmt.Errorf("%w: build", ErrBindMismatch)
	}
	if exp.ClientVersion != "" && g.ClientVersion != exp.ClientVersion {
		return g, fmt.Errorf("%w: version", ErrBindMismatch)
	}
	if exp.KeyVersion != 0 && g.KeyVersion != exp.KeyVersion {
		return g, ErrKeyVersion
	}
	return g, nil
}

// VerifyRaw 对任意原始字节验签。
//
// 用途：runtime 包需要验证「下发载荷」而非「租约」，但复用同一对密钥。
// 签名语义与 Verify 一致：Ed25519 over 原始字节。
func (v *Verifier) VerifyRaw(payload, signature []byte) error {
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature length %d", ErrSignatureInvalid, len(signature))
	}
	if !ed25519.Verify(v.pub, payload, signature) {
		return ErrSignatureInvalid
	}
	return nil
}

// SignRaw 对任意原始字节签名。仅在服务端使用。
func (s *Signer) SignRaw(payload []byte) []byte {
	return ed25519.Sign(s.priv, payload)
}

// SubjectHash 把卡密等敏感凭证转成不可逆标识，避免在租约里存明文。
func SubjectHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return b64u(sum[:])
}

// NewEphemeralPair 生成一次会话用的 X25519 密钥对。
// 私钥只留在客户端内存，公钥放进租约。这样即使签名私钥泄漏，
// 也无法还原历史会话的对称密钥。
func NewEphemeralPair() (pub, priv []byte, err error) {
	// 由调用方使用 golang.org/x/crypto/curve25519 完成实际生成；
	// 这里只提供占位以保持 API 完整性。
	return nil, nil, errors.New("lease: use session.NewEphemeralPair")
}

// RandomSeed 生成签发密钥种子，仅在服务端初始化时调用一次。
func RandomSeed() ([]byte, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}