// Package session 实现前向保密的会话密钥协商。
//
// 方案：X25519 ECDH（一次一密）→ HKDF 派生 K_enc/K_nonce/K_mac → 用于 envelope.
// 派生过程把 build/server/component/session 等身份字段作为 HKDF info 参与，
// 使不同上下文（构建、服务器、组件、会话）派生出的密钥互不通用。
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	PubKeyLen  = 32
	PrivKeyLen = 32
	KeyLen     = 32
	NonceLen   = 12
	MacLen     = 32
	SaltLen    = 16

	// infoMagic 是 canonical info 编码的固定前缀，锁定字段顺序与版本。
	infoMagic = "goapp.session.info.v1"
)

var (
	ErrBadKey     = errors.New("session: invalid key length")
	ErrAllZeroKey = errors.New("session: degenerate shared secret")
	ErrBadInfo    = errors.New("session: missing transcript identity field")
	ErrBadSalt    = errors.New("session: invalid transcript salt")
)

// Info 是把会话密钥派生绑定到具体上下文的身份字段。
// 与 envelope/v2 的 Context 同源，四个字段全部必填。
type Info struct {
	BuildID     string
	ServerID    string
	ComponentID string
	SessionID   string
}

// Canonical 返回 Info 的确定性 TLV 编码，作为 HKDF 的 info 尾部。
// 字段顺序固定；任一字段变化都会产生不同的派生密钥。
func (i Info) Canonical() []byte {
	var b []byte
	b = putTLV(b, []byte(infoMagic))
	b = putTLV(b, []byte(i.BuildID))
	b = putTLV(b, []byte(i.ServerID))
	b = putTLV(b, []byte(i.ComponentID))
	b = putTLV(b, []byte(i.SessionID))
	return b
}

// Pair 是一次会话的临时密钥对。私钥不暴露、不落盘，用后即弃；
// 唯一的密钥协商入口是 DeriveShared。
type Pair struct {
	Public  [PubKeyLen]byte
	private [PrivKeyLen]byte
}

// NewEphemeralPair 生成临时 X25519 密钥对。
func NewEphemeralPair() (*Pair, error) {
	var p Pair
	if _, err := io.ReadFull(rand.Reader, p.private[:]); err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(p.private[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(p.Public[:], pub)
	return &p, nil
}

// DeriveShared 用本端私钥与对端公钥算出 X25519 共享秘密。
// 全零共享秘密（低阶点攻击）会被拒绝。
func (p *Pair) DeriveShared(peerPub []byte) ([]byte, error) {
	if len(peerPub) != PubKeyLen {
		return nil, ErrBadKey
	}
	shared, err := curve25519.X25519(p.private[:], peerPub)
	if err != nil {
		// x/crypto 对低阶点直接报错；语义上等同「退化的共享秘密」。
		return nil, ErrAllZeroKey
	}
	if allZero(shared) {
		return nil, ErrAllZeroKey
	}
	return shared, nil
}

// TranscriptKeys 是会话对称密钥族。
type TranscriptKeys struct {
	Enc   []byte // K_enc，加密键
	Nonce []byte // K_nonce，初始 nonce
	Mac   []byte // K_mac，完整性键
}

// DeriveTranscriptKeys 从共享秘密 + 盐 + 身份信息派生 K_enc/K_nonce/K_mac。
// 三个键用不同 label 分离，避免同一种子被复用于不同用途。
func DeriveTranscriptKeys(shared, salt []byte, info Info) (TranscriptKeys, error) {
	var zero TranscriptKeys
	if err := validateInfo(info); err != nil {
		return zero, err
	}
	if len(shared) != KeyLen {
		return zero, ErrBadKey
	}
	if allZero(shared) {
		return zero, ErrAllZeroKey
	}
	if len(salt) != SaltLen || allZero(salt) {
		return zero, ErrBadSalt
	}
	canon := info.Canonical()

	enc, err := HKDF(shared, salt, transcriptInfo("enc", canon), KeyLen)
	if err != nil {
		return zero, err
	}
	nonce, err := HKDF(shared, salt, transcriptInfo("nonce", canon), NonceLen)
	if err != nil {
		return zero, err
	}
	mac, err := HKDF(shared, salt, transcriptInfo("mac", canon), MacLen)
	if err != nil {
		return zero, err
	}
	return TranscriptKeys{Enc: enc, Nonce: nonce, Mac: mac}, nil
}

// transcriptInfo 把用途 label 与 canonical info 拼接成 HKDF 的 info 参数。
func transcriptInfo(purpose string, canon []byte) []byte {
	return append([]byte("goapp.session.key/"+purpose+"\x00"), canon...)
}

func validateInfo(i Info) error {
	if i.BuildID == "" || i.ServerID == "" || i.ComponentID == "" || i.SessionID == "" {
		return ErrBadInfo
	}
	return nil
}

func allZero(b []byte) bool {
	z := make([]byte, len(b))
	return subtle.ConstantTimeCompare(b, z) == 1
}

// HKDF 暴露 HKDF-SHA256，供上层做进一步的子密钥派生。
func HKDF(secret, salt, info []byte, n int) ([]byte, error) {
	if n <= 0 || n > 255*32 {
		return nil, fmt.Errorf("session: invalid output length %d", n)
	}
	r := hkdf.New(sha256.New, secret, salt, info)
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// putTLV 输出 big-endian u32 长度前缀 + 值，与 envelope/v2 的 TLV 风格一致。
func putTLV(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
	b = append(b, v...)
	return b
}
