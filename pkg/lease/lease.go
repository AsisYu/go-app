// Package lease 实现授权租约：服务端签发、客户端验证的短期凭证。
//
// 与原产品最大的区别：
//   - 客户端只持有公钥，永远拿不到签发私钥
//   - 租约内携带临时 X25519 公钥，一次一密，历史泄漏不影响未来
//   - 每条租约带独立密钥版本号与到期时间，支持吊销与灰度
//
// 载荷采用 canonical TLV 编码（长度前缀，字段顺序固定），签名字节可复现，
// 不再依赖 json.Marshal 的 map 排序。
package lease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	// Magic 是 lease 载荷的固定前缀，与 envelope/v2 的 magic 区分。
	Magic = "LSE1\x00"

	// FormatVersion 是 canonical TLV 的唯一版本，字段顺序由此值固定。
	FormatVersion = 2

	// EphemeralPubLen 是租约内 X25519 公钥长度。
	EphemeralPubLen = 32
	// EphemeralPrivLen 是 X25519 私钥长度。
	EphemeralPrivLen = 32
	// SaltLen 是会话派生盐长度。
	SaltLen = 16

	// MaxFieldLen 限定单个 TLV 字段的最大长度，标识符/摘要而非大块数据。
	MaxFieldLen = 4 << 10
	// MaxCaps 限定能力列表的最大条目数，防止恶意长度前缀导致过量分配。
	MaxCaps = 1024
)

var (
	ErrSignatureInvalid = errors.New("lease: signature invalid")
	ErrExpired          = errors.New("lease: expired")
	ErrNotYetValid      = errors.New("lease: not yet valid")
	ErrBindMismatch     = errors.New("lease: binding mismatch")
	ErrKeyVersion       = errors.New("lease: unsupported key version")
	ErrCanonical        = errors.New("lease: non-canonical payload")
	ErrMissingField     = errors.New("lease: missing required field")
	ErrSigningKID       = errors.New("lease: signing key id mismatch")
	ErrSigningKeysStale = errors.New("lease: signing keys expired; refresh signing manifest")
)

// Grant 是租约的有效载荷。字段顺序即 canonical TLV 编码顺序。
type Grant struct {
	ProtocolVersion int      // 业务协议版本，缺省 1
	SigningKID      string   // 必填：T02 签名密钥标识，由 Signer 绑定
	BuildID         string   // 必填：构建绑定
	ClientVersion   string   // 可选：客户端版本，仅记录不参与绑定
	Subject         string   // 必填：卡密哈希或用户 ID，永不明文存卡密
	DeviceID        string   // 必填：设备绑定
	ServerID        string   // 必填：服务器绑定
	Session         string   // 必填：会话绑定
	IssuedAt        int64    // 签发时间，缺省由 Issue 填充
	NotAfter        int64    // 到期时间，缺省签发后 900 秒
	KeyVersion      int      // 必填：对应服务端密钥代
	EphemeralPub    []byte   // 必填：本次会话的 X25519 公钥（32 字节）
	Salt            []byte   // 必填：会话派生盐（16 字节）
	Capabilities    []string // 可选：授权能力列表
}

// Signed 是线上传输形态。Payload 是 base64url(canonical TLV)，签名覆盖这些字节。
type Signed struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64uDecode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// Signer 只存在于服务端。私钥绝不下发。
type Signer struct {
	priv ed25519.PrivateKey
	kid  string
}

// NewSigner 从 32 字节 seed 构造签发器。
func NewSigner(seed []byte) (*Signer, error) {
	return NewSignerWithKID(seed, "")
}

// NewSignerWithKID 从 seed 与 T02 signing kid 构造签发器。
func NewSignerWithKID(seed []byte, kid string) (*Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("lease: seed must be %d bytes", ed25519.SeedSize)
	}
	if len(kid) > MaxFieldLen {
		return nil, fmt.Errorf("%w: signing_kid too long", ErrCanonical)
	}
	return &Signer{priv: ed25519.NewKeyFromSeed(seed), kid: kid}, nil
}

// NewSignerFromKey 用 T02 signing store 中的 kid 与 Ed25519 私钥构造签发器。
func NewSignerFromKey(kid string, priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("lease: private key must be %d bytes", ed25519.PrivateKeySize)
	}
	if kid == "" {
		return nil, missingField("signing_kid")
	}
	if len(kid) > MaxFieldLen {
		return nil, fmt.Errorf("%w: signing_kid too long", ErrCanonical)
	}
	return &Signer{priv: append(ed25519.PrivateKey(nil), priv...), kid: kid}, nil
}

// PublicKey 返回用于分发给客户端的公钥。
func (s *Signer) PublicKey() ed25519.PublicKey {
	return s.priv.Public().(ed25519.PublicKey)
}

// PublicKeyB64 返回可分发的 base64url 公钥。
func (s *Signer) PublicKeyB64() string {
	return b64u(s.PublicKey())
}

// SigningKID returns the key id embedded in every issued grant.
func (s *Signer) SigningKID() string { return s.kid }

// Issue 校验并签发租约。载荷用 canonical TLV 编码后签名，保证字节可复现。
func (s *Signer) Issue(g Grant, now time.Time) (Signed, error) {
	if g.SigningKID != "" && s.kid != "" && g.SigningKID != s.kid {
		return Signed{}, fmt.Errorf("%w: signer=%q grant=%q", ErrSigningKID, s.kid, g.SigningKID)
	}
	if s.kid != "" {
		g.SigningKID = s.kid
	}
	if g.ProtocolVersion == 0 {
		g.ProtocolVersion = 1
	}
	if g.IssuedAt == 0 {
		g.IssuedAt = now.Unix()
	}
	if g.NotAfter == 0 {
		g.NotAfter = now.Add(900 * time.Second).Unix()
	}
	if err := validateGrant(&g); err != nil {
		return Signed{}, err
	}
	body := encodeGrant(g)
	// 签发侧与解码侧共用同一严格 schema，防止 Issue 产出客户端必拒的载荷。
	if _, err := decodeGrant(body); err != nil {
		return Signed{}, fmt.Errorf("lease: encoded grant rejected by decoder: %w", err)
	}
	sig := ed25519.Sign(s.priv, body)
	return Signed{Payload: b64u(body), Signature: b64u(sig)}, nil
}

// Verifier 只存在于客户端或任何需要校验的一方。
type Verifier struct {
	pub                 ed25519.PublicKey
	keys                map[string]ed25519.PublicKey
	signingKeysNotAfter int64
}

// NewVerifier 用服务端分发的公钥构造校验器。
func NewVerifier(pub ed25519.PublicKey) (*Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("lease: public key must be %d bytes", ed25519.PublicKeySize)
	}
	return &Verifier{pub: pub}, nil
}

// NewVerifierWithKeys 用 pinned root 验证后得到的 kid -> 公钥集合构造校验器。
// 验签时逐个尝试可信 kid；成功后还要求 Grant.SigningKID 与实际验过的 kid 一致。
func NewVerifierWithKeys(keys map[string]ed25519.PublicKey) (*Verifier, error) {
	return newVerifierWithKeys(keys, 0)
}

// NewVerifierWithKeysUntil constructs a verifier whose key set is only valid
// through manifestNotAfter. Unlike lease expiry, this bound is checked on every
// verification so a verifier created before manifest expiry cannot keep
// accepting leases indefinitely.
func NewVerifierWithKeysUntil(keys map[string]ed25519.PublicKey, manifestNotAfter int64) (*Verifier, error) {
	if manifestNotAfter <= 0 {
		return nil, fmt.Errorf("%w: signing manifest not_after", ErrMissingField)
	}
	return newVerifierWithKeys(keys, manifestNotAfter)
}

func newVerifierWithKeys(keys map[string]ed25519.PublicKey, manifestNotAfter int64) (*Verifier, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no trusted signing keys", ErrMissingField)
	}
	copied := make(map[string]ed25519.PublicKey, len(keys))
	for kid, pub := range keys {
		if kid == "" {
			return nil, missingField("signing_kid")
		}
		if len(kid) > MaxFieldLen {
			return nil, fmt.Errorf("%w: signing_kid too long", ErrCanonical)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("lease: public key must be %d bytes", ed25519.PublicKeySize)
		}
		copied[kid] = append(ed25519.PublicKey(nil), pub...)
	}
	return &Verifier{keys: copied, signingKeysNotAfter: manifestNotAfter}, nil
}

// NewVerifierB64 从 base64url 公钥构造。
func NewVerifierB64(s string) (*Verifier, error) {
	raw, err := b64uDecode(s)
	if err != nil {
		return nil, err
	}
	return NewVerifier(ed25519.PublicKey(raw))
}

// Expect 描述校验期望值。所有必填字段都必须给出，留空即视为缺失并拒绝，
// 不存在「跳过校验」的旁路。
type Expect struct {
	BuildID      string
	SubjectHash  string
	ServerID     string
	DeviceID     string
	Session      string
	KeyVersion   int
	EphemeralPub []byte // 32 字节，与租约内临时公钥比对
	Skew         time.Duration
}

// Verify 校验签名、字段完整性、时间窗口与全部绑定项。
// 签名永远在解析载荷之前完成；空 Expect 不会跳过任何校验。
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

	// 先验签，后解析。多 kid 模式逐个尝试可信公钥，未验过的字节不进入解码器。
	matchedKID, verified := v.verifyBytes(payload, sig)
	if !verified {
		return g, ErrSignatureInvalid
	}
	g, err = decodeGrant(payload)
	if err != nil {
		return g, err
	}
	if err := validateGrant(&g); err != nil {
		return g, err
	}
	if len(v.keys) > 0 && g.SigningKID != matchedKID {
		return g, fmt.Errorf("%w: payload=%q verified=%q", ErrSigningKID, g.SigningKID, matchedKID)
	}

	if exp.Skew == 0 {
		exp.Skew = 30 * time.Second
	}
	n := now.Unix()
	if v.signingKeysNotAfter > 0 && n > v.signingKeysNotAfter {
		return g, ErrSigningKeysStale
	}
	if n > g.NotAfter+int64(exp.Skew.Seconds()) {
		return g, ErrExpired
	}
	if g.IssuedAt > n+int64(exp.Skew.Seconds()) {
		return g, ErrNotYetValid
	}
	if err := checkExpect(g, exp); err != nil {
		return g, err
	}
	return g, nil
}

// VerifyRaw 对任意原始字节验签。
//
// 用途：runtime 包需要验证「下发载荷」而非「租约」，但复用同一对密钥。
// 签名语义与 Verify 一致：Ed25519 over 原始字节。
func (v *Verifier) VerifyRaw(payload, signature []byte) error {
	if v.signingKeysNotAfter > 0 && time.Now().Unix() > v.signingKeysNotAfter {
		return ErrSigningKeysStale
	}
	if len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature length %d", ErrSignatureInvalid, len(signature))
	}
	if _, ok := v.verifyBytes(payload, signature); !ok {
		return ErrSignatureInvalid
	}
	return nil
}

func (v *Verifier) verifyBytes(payload, signature []byte) (string, bool) {
	if len(v.keys) == 0 {
		return "", ed25519.Verify(v.pub, payload, signature)
	}
	for kid, pub := range v.keys {
		if ed25519.Verify(pub, payload, signature) {
			return kid, true
		}
	}
	return "", false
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
	priv = make([]byte, EphemeralPrivLen)
	if _, err := rand.Read(priv); err != nil {
		return nil, nil, err
	}
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

// RandomSeed 生成签发密钥种子，仅在服务端初始化时调用一次。
func RandomSeed() ([]byte, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// ---- canonical encoding ----

// encodeGrant 输出 canonical TLV。字段顺序由 FormatVersion 固定。
func encodeGrant(g Grant) []byte {
	var b []byte
	b = putTLV(b, []byte(Magic))
	b = putU32(b, FormatVersion)
	b = putU32(b, uint32(g.ProtocolVersion))
	b = putTLV(b, []byte(g.SigningKID))
	b = putTLV(b, []byte(g.BuildID))
	b = putTLV(b, []byte(g.ClientVersion))
	b = putTLV(b, []byte(g.Subject))
	b = putTLV(b, []byte(g.DeviceID))
	b = putTLV(b, []byte(g.ServerID))
	b = putTLV(b, []byte(g.Session))
	b = putU64(b, uint64(g.IssuedAt))
	b = putU64(b, uint64(g.NotAfter))
	b = putU32(b, uint32(g.KeyVersion))
	b = putTLV(b, g.EphemeralPub)
	b = putTLV(b, g.Salt)
	b = putU32(b, uint32(len(g.Capabilities)))
	for _, c := range g.Capabilities {
		b = putTLV(b, []byte(c))
	}
	return b
}

// decodeGrant 严格解析 canonical TLV，任何重排、未知字段、非规范长度
// （包括多余字节）都会拒绝。返回的字节切片复制自输入，不别名。
func decodeGrant(body []byte) (Grant, error) {
	var g Grant
	rest := body
	var err error

	readTLV := func() ([]byte, error) {
		if len(rest) < 4 {
			return nil, ErrCanonical
		}
		n := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return nil, ErrCanonical
		}
		if n > MaxFieldLen {
			return nil, ErrCanonical
		}
		v := rest[:n]
		rest = rest[n:]
		return v, nil
	}
	readU32 := func() (uint32, error) {
		v, err := readTLV()
		if err != nil {
			return 0, err
		}
		if len(v) != 4 {
			return 0, ErrCanonical
		}
		return binary.BigEndian.Uint32(v), nil
	}
	readU64 := func() (uint64, error) {
		v, err := readTLV()
		if err != nil {
			return 0, err
		}
		if len(v) != 8 {
			return 0, ErrCanonical
		}
		return binary.BigEndian.Uint64(v), nil
	}
	readString := func() (string, error) {
		v, err := readTLV()
		if err != nil {
			return "", err
		}
		return string(v), nil
	}

	var v []byte
	if v, err = readTLV(); err != nil {
		return g, err
	}
	if string(v) != Magic {
		return g, ErrCanonical
	}
	var ver uint32
	if ver, err = readU32(); err != nil {
		return g, err
	}
	if ver != FormatVersion {
		return g, fmt.Errorf("%w: bad format version", ErrCanonical)
	}
	var pv uint32
	if pv, err = readU32(); err != nil {
		return g, err
	}
	g.ProtocolVersion = int(pv)
	if g.SigningKID, err = readString(); err != nil {
		return g, err
	}
	if g.BuildID, err = readString(); err != nil {
		return g, err
	}
	if g.ClientVersion, err = readString(); err != nil {
		return g, err
	}
	if g.Subject, err = readString(); err != nil {
		return g, err
	}
	if g.DeviceID, err = readString(); err != nil {
		return g, err
	}
	if g.ServerID, err = readString(); err != nil {
		return g, err
	}
	if g.Session, err = readString(); err != nil {
		return g, err
	}
	var i64 uint64
	if i64, err = readU64(); err != nil {
		return g, err
	}
	g.IssuedAt = int64(i64)
	if i64, err = readU64(); err != nil {
		return g, err
	}
	g.NotAfter = int64(i64)
	var kv uint32
	if kv, err = readU32(); err != nil {
		return g, err
	}
	g.KeyVersion = int(kv)
	if g.EphemeralPub, err = readTLV(); err != nil {
		return g, err
	}
	g.EphemeralPub = append([]byte(nil), g.EphemeralPub...)
	if g.Salt, err = readTLV(); err != nil {
		return g, err
	}
	g.Salt = append([]byte(nil), g.Salt...)
	var nc uint32
	if nc, err = readU32(); err != nil {
		return g, err
	}
	if nc > MaxCaps {
		return g, ErrCanonical
	}
	g.Capabilities = make([]string, 0, nc)
	for i := uint32(0); i < nc; i++ {
		c, err := readString()
		if err != nil {
			return g, err
		}
		g.Capabilities = append(g.Capabilities, c)
	}
	if len(rest) != 0 {
		return g, ErrCanonical
	}
	return g, nil
}

// ---- validation ----

// validateGrant 强制校验租约必填字段。任一缺失即拒绝，服务端与客户端共用。
func validateGrant(g *Grant) error {
	if g.ProtocolVersion <= 0 || uint64(g.ProtocolVersion) > math.MaxUint32 {
		return fmt.Errorf("%w: protocol_version", ErrCanonical)
	}
	if g.SigningKID == "" {
		return missingField("signing_kid")
	}
	if g.BuildID == "" {
		return missingField("build_id")
	}
	if g.ServerID == "" {
		return missingField("server_id")
	}
	if g.DeviceID == "" {
		return missingField("device_id")
	}
	if g.Session == "" {
		return missingField("session")
	}
	if g.Subject == "" {
		return missingField("subject")
	}
	if g.KeyVersion <= 0 {
		return missingField("key_version")
	}
	if uint64(g.KeyVersion) > math.MaxUint32 {
		return fmt.Errorf("%w: key_version", ErrCanonical)
	}
	if len(g.EphemeralPub) != EphemeralPubLen {
		return missingField("ephemeral_pub")
	}
	if len(g.Salt) != SaltLen {
		return missingField("salt")
	}
	if g.IssuedAt < 0 || g.NotAfter < 0 {
		return fmt.Errorf("%w: negative timestamp", ErrCanonical)
	}
	if g.NotAfter <= g.IssuedAt {
		return fmt.Errorf("%w: not_after must follow issued_at", ErrExpired)
	}
	fields := []struct {
		name  string
		value string
	}{
		{"signing_kid", g.SigningKID},
		{"build_id", g.BuildID},
		{"client_version", g.ClientVersion},
		{"subject", g.Subject},
		{"device_id", g.DeviceID},
		{"server_id", g.ServerID},
		{"session", g.Session},
	}
	for _, f := range fields {
		if len(f.value) > MaxFieldLen {
			return fmt.Errorf("%w: %s exceeds %d bytes", ErrCanonical, f.name, MaxFieldLen)
		}
	}
	if len(g.Capabilities) > MaxCaps {
		return fmt.Errorf("%w: capabilities exceeds %d entries", ErrCanonical, MaxCaps)
	}
	for _, cap := range g.Capabilities {
		if len(cap) > MaxFieldLen {
			return fmt.Errorf("%w: capability exceeds %d bytes", ErrCanonical, MaxFieldLen)
		}
	}
	return nil
}

// checkExpect 校验 Expect 中的每个绑定项。所有字段都必须给出且匹配，
// 留空不是「跳过」，而是缺失并拒绝。
func checkExpect(g Grant, exp Expect) error {
	if exp.BuildID == "" {
		return missingField("build_id")
	}
	if exp.SubjectHash == "" {
		return missingField("subject_hash")
	}
	if exp.ServerID == "" {
		return missingField("server_id")
	}
	if exp.DeviceID == "" {
		return missingField("device_id")
	}
	if exp.Session == "" {
		return missingField("session")
	}
	if exp.KeyVersion <= 0 {
		return missingField("key_version")
	}
	if len(exp.EphemeralPub) != EphemeralPubLen {
		return missingField("ephemeral_pub")
	}
	if g.BuildID != exp.BuildID {
		return fmt.Errorf("%w: build", ErrBindMismatch)
	}
	if g.Subject != exp.SubjectHash {
		return fmt.Errorf("%w: subject", ErrBindMismatch)
	}
	if g.ServerID != exp.ServerID {
		return fmt.Errorf("%w: server", ErrBindMismatch)
	}
	if g.DeviceID != exp.DeviceID {
		return fmt.Errorf("%w: device", ErrBindMismatch)
	}
	if g.Session != exp.Session {
		return fmt.Errorf("%w: session", ErrBindMismatch)
	}
	if g.KeyVersion != exp.KeyVersion {
		return ErrKeyVersion
	}
	if subtle.ConstantTimeCompare(g.EphemeralPub, exp.EphemeralPub) != 1 {
		return fmt.Errorf("%w: ephemeral_pub", ErrBindMismatch)
	}
	return nil
}

func missingField(name string) error {
	return fmt.Errorf("%w: %s", ErrMissingField, name)
}

// ---- small helpers ----

func putU32(b []byte, v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	return putTLV(b, buf[:])
}

func putU64(b []byte, v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return putTLV(b, buf[:])
}

func putTLV(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	b = append(b, v...)
	return b
}
