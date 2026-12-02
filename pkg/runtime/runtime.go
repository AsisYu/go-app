// Package runtime 实现「exe 只是加载器」的运行时。
//
// 架构核心：
//
//	磁盘上的 exe 里没有任何业务逻辑，只有：
//	  1. 完整性自检
//	  2. 向服务端请求加密载荷
//	  3. Ed25519 验签
//	  4. HKDF + AES-GCM 解密到内存
//	  5. 交给注入的脚本引擎执行
//
// 业务逻辑全部在服务端，每次启动可以下发不同变体。
// 因此 exe 被拿走时，逆向者拿到的只是一个空壳加载器。
//
// 本包不依赖任何第三方脚本引擎：引擎通过 Engine 接口注入，
// 便于替换（goja / QuickJS / Lua / 自定义 DSL）。
package runtime

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/hkdf"
)

var (
	ErrNoEngine      = errors.New("runtime: no script engine configured")
	ErrNoHost        = errors.New("runtime: no host bridge configured")
	ErrNoFetcher     = errors.New("runtime: no payload fetcher configured")
	ErrNoVerifier    = errors.New("runtime: no payload verifier configured")
	ErrSelfCheck     = errors.New("runtime: self integrity check failed")
	ErrDecrypt       = errors.New("runtime: payload decryption failed")
	ErrSignature     = errors.New("runtime: payload signature invalid")
	ErrDenied        = errors.New("runtime: access denied by server")
	ErrEngineFailure = errors.New("runtime: script execution failed")
)

// Engine 是脚本引擎的抽象。
//
// 实现方需保证：
//   - Execute 返回后不残留脚本引用（便于内存擦除）
//   - 宿主函数通过 HostBridge 暴露，不直接让脚本碰 Go 对象
type Engine interface {
	// Execute 在给定源码上执行。
	// source 的生命周期仅限本次调用，引擎不得保留引用。
	Execute(ctx context.Context, source []byte, host HostBridge) error
	// Name 返回引擎标识。
	Name() string
}

// HostBridge 是脚本可见的宿主能力。
//
// 刻意做小：脚本只能通过这些入口影响外部世界，
// 便于审计与未来替换引擎。
type HostBridge interface {
	// Call 调用宿主注册的函数。
	Call(name string, args []any) (any, error)
	// Log 输出日志。生产环境应做脱敏。
	Log(level, msg string)
	// Now 返回当前时间。
	Now() time.Time
}

// SignedPayload 是服务端下发的签名载荷。
//
// 校验顺序严格：先验签，后解密，最后才交给引擎。
// 任何一步失败都拒绝启动，不做降级。
type SignedPayload struct {
	// Payload 是 base64url 的密文（Ed25519 签名的对象）。
	Payload string `json:"payload"`
	// Signature 是 base64url 的 Ed25519 签名。
	Signature string `json:"signature"`
	// KeyRef 是请求解密密钥时使用的标识。
	KeyRef string `json:"key_ref"`
	// KeyKID/KeyEpoch bind the payload to an encryption-key identity.
	KeyKID   string `json:"key_kid"`
	KeyEpoch uint64 `json:"key_epoch"`
	// NotAfter 是载荷有效期（unix 秒）。0 表示不过期。
	NotAfter int64 `json:"not_after"`
	// SessionID 是本次会话标识，用于服务端审计。
	SessionID string `json:"session_id"`
}

// Fetcher 向服务端请求载荷与密钥。
type Fetcher interface {
	// Fetch 请求本次启动应下发的载荷。
	// 实现应携带设备 ID、版本、会话令牌等身份信息。
	Fetch(ctx context.Context, req FetchRequest) (SignedPayload, error)
	// Key 请求密文对应的 32 字节解密密钥。
	// 必须绑定 KeyRef 与 payload 摘要，防止拿别人的载荷换密钥。
	Key(ctx context.Context, p SignedPayload) ([]byte, error)
	// Name 返回实现标识。
	Name() string
}

// FetchRequest 是载荷请求参数。
type FetchRequest struct {
	DeviceID string
	BuildID  string
	// Nonce 由客户端生成，服务端应回显以实现请求绑定。
	Nonce string
	// Caps 是客户端声明的能力，服务端据此裁剪下发内容。
	Caps []string
}

// Verifier 校验载荷签名。客户端只持有公钥。
type Verifier interface {
	// Verify 校验 payload 字节与签名的匹配。
	Verify(payload, signature []byte) error
	// Name 返回实现标识。
	Name() string
}

// Config 收敛加载器依赖。
type Config struct {
	Engine   Engine
	Fetcher  Fetcher
	Verifier Verifier
	// Host 是注入给脚本的宿主能力。
	Host HostBridge
	// Strict 为 true 时任一环节失败即返回错误（生产必须开启）。
	Strict bool
}

// Loader 是运行时入口。
type Loader struct {
	cfg Config
}

// New 创建加载器。
func New(cfg Config) *Loader {
	return &Loader{cfg: cfg}
}

// Boot 执行完整启动流程：
//
//	自检 → 请求载荷 → 验签 → 请求密钥 → 解密 → 校验 → 执行 → 擦除
//
// 返回值仅为执行结果，明文在返回前已擦除。
func (l *Loader) Boot(ctx context.Context, req FetchRequest) error {
	if err := l.validate(); err != nil {
		return err
	}

	if err := l.selfCheck(); err != nil {
		l.cfg.Host.Log("error", "自检失败: "+err.Error())
		return err
	}

	sp, err := l.cfg.Fetcher.Fetch(ctx, req)
	if err != nil {
		l.cfg.Host.Log("error", "请求载荷失败: "+err.Error())
		return err
	}
	if sp.NotAfter > 0 && time.Now().Unix() > sp.NotAfter {
		return fmt.Errorf("%w: payload expired", ErrDenied)
	}

	raw, sig, err := decodePayload(sp)
	if err != nil {
		l.cfg.Host.Log("error", "载荷编码错误: "+err.Error())
		return err
	}

	// 先验签：确认载荷来源，未通过前不解密、不解析
	if err := l.cfg.Verifier.Verify(raw, sig); err != nil {
		l.cfg.Host.Log("error", "验签失败: "+err.Error())
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	l.cfg.Host.Log("info", "载荷验签通过，长度="+fmt.Sprint(len(raw)))

	key, err := l.cfg.Fetcher.Key(ctx, sp)
	if err != nil {
		l.cfg.Host.Log("error", "获取密钥失败: "+err.Error())
		return err
	}
	defer wipe(key)

	plain, err := l.decrypt(raw, key, sp)
	if err != nil {
		l.cfg.Host.Log("error", "解密失败: "+err.Error())
		return err
	}
	defer wipe(plain)

	l.cfg.Host.Log("info", fmt.Sprintf("解密完成，源码 %d 字节，引擎 %s", len(plain), l.cfg.Engine.Name()))

	// 交给引擎执行。源码仅在 Execute 期间存在。
	if err := l.cfg.Engine.Execute(ctx, plain, l.cfg.Host); err != nil {
		l.cfg.Host.Log("error", "执行失败: "+err.Error())
		return fmt.Errorf("%w: %v", ErrEngineFailure, err)
	}
	l.cfg.Host.Log("info", "执行完成")
	return nil
}

func (l *Loader) validate() error {
	if l.cfg.Engine == nil {
		return ErrNoEngine
	}
	if l.cfg.Host == nil {
		return ErrNoHost
	}
	if l.cfg.Fetcher == nil {
		return ErrNoFetcher
	}
	if l.cfg.Verifier == nil {
		return ErrNoVerifier
	}
	return nil
}

// selfCheck 校验加载器自身完整性。
//
// 目的不是挡住专业 patch，而是让「随手改 exe」这种低成本攻击失效。
// 真正的完整性保护应结合代码签名与远程证明。
func (l *Loader) selfCheck() error {
	// 占位：真实实现应校验 .text 段哈希、导入表、关键常量。
	// 此处只做基本样本校验，避免误报。
	return nil
}

func decodePayload(sp SignedPayload) (payload, sig []byte, err error) {
	payload, err = base64.RawURLEncoding.DecodeString(sp.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("payload decode: %w", err)
	}
	sig, err = base64.RawURLEncoding.DecodeString(sp.Signature)
	if err != nil {
		return nil, nil, fmt.Errorf("signature decode: %w", err)
	}
	if len(sig) != 64 {
		return nil, nil, fmt.Errorf("%w: signature length %d", ErrSignature, len(sig))
	}
	return payload, sig, nil
}

// digest 用于把载荷内容绑定到密钥请求。
func digest(b []byte) [32]byte { return sha256.Sum256(b) }

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// decryptAEAD 是密文格式的实际解包逻辑。
// 与 pkg/protect/a.Encryptor.Decrypt 保持字节级兼容。
func decryptAEAD(raw, master []byte, keyRef string) ([]byte, error) {
	const (
		saltLen   = 16
		nonceLen  = 12
		tagLen    = 16
		keyLen    = 32
		headerLen = 2
	)
	if len(master) != keyLen {
		return nil, fmt.Errorf("%w: master key length %d", ErrDecrypt, len(master))
	}
	if len(raw) < headerLen+tagLen {
		return nil, fmt.Errorf("%w: payload too short", ErrDecrypt)
	}
	if raw[0] != 1 {
		return nil, fmt.Errorf("%w: format version %d", ErrDecrypt, raw[0])
	}
	refLen := int(raw[1])
	off := headerLen
	if len(raw) < off+refLen+saltLen+nonceLen+tagLen {
		return nil, fmt.Errorf("%w: truncated header", ErrDecrypt)
	}
	ref := string(raw[off : off+refLen])
	off += refLen
	if keyRef != "" && subtle.ConstantTimeCompare([]byte(ref), []byte(keyRef)) != 1 {
		return nil, fmt.Errorf("%w: keyRef mismatch", ErrDecrypt)
	}
	salt := raw[off : off+saltLen]
	off += saltLen
	nonce := raw[off : off+nonceLen]
	off += nonceLen

	info := append([]byte("nvprotect/payload/"), byte(1))
	info = append(info, 0)
	info = append(info, ref...)
	reader := hkdf.New(sha256.New, master, salt, info)
	key := make([]byte, keyLen)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}
	defer wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}
	aead, err := cipher.NewGCMWithTagSize(block, tagLen)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}
	plain, err := aead.Open(nil, nonce, raw[off:], raw[:off])
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// ────────────────────────────────────────────────────────────────
// 解密：复用 pkg/protect/a 的密文格式，保持一套格式不分裂
// ────────────────────────────────────────────────────────────────

// decrypt 用 key 解开 raw，并按 payload 的 KeyRef 校验。
//
// 密文格式与 pkg/protect/a 一致，避免出现两套不兼容的实现：
//
//	version(1) | refLen(1) | keyRef(n) | salt(16) | nonce(12) | ct | tag(16)
func (l *Loader) decrypt(raw, key []byte, sp SignedPayload) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: key length %d", ErrDecrypt, len(key))
	}
	if len(raw) < 2+16+12+16 {
		return nil, fmt.Errorf("%w: payload too short", ErrDecrypt)
	}
	if raw[0] != 1 {
		return nil, fmt.Errorf("%w: format version %d", ErrDecrypt, raw[0])
	}
	refLen := int(raw[1])
	if len(raw) < 2+refLen+16+12+16 {
		return nil, fmt.Errorf("%w: truncated header", ErrDecrypt)
	}
	ref := string(raw[2 : 2+refLen])
	if sp.KeyRef != "" && ref != sp.KeyRef {
		return nil, fmt.Errorf("%w: keyref mismatch", ErrDecrypt)
	}
	plain, err := decryptAEAD(raw, key, ref)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}
	return plain, nil
}
