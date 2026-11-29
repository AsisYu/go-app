// Package session 实现前向保密的会话密钥协商。
//
// 方案：X25519 ECDH（一次一密）→ HKDF 派生会话密钥 → 用于 envelope.
// 这是原产品缺失的关键一环：主密钥静态，泄漏一次全历史可解。
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	PubKeyLen  = 32
	PrivKeyLen = 32
	SessionKey = 32
)

var (
	ErrBadKey      = errors.New("session: invalid key length")
	ErrAllZeroKey  = errors.New("session: degenerate shared secret")
)

// Pair 是一次会话的临时密钥对。私钥不应持久化，用后即弃。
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

// Private 返回私钥副本，仅在需要序列化到受保护存储时使用。
func (p *Pair) Private() []byte {
	out := make([]byte, PrivKeyLen)
	copy(out, p.private[:])
	return out
}

// DeriveSession 用本端私钥与对端公钥算出会话密钥。
// ctx 用于域分离：不同用途（请求/响应/心跳）必须传不同 ctx。
func (p *Pair) DeriveSession(peerPub []byte, ctx string) ([]byte, error) {
	if len(peerPub) != PubKeyLen {
		return nil, ErrBadKey
	}
	shared, err := curve25519.X25519(p.private[:], peerPub)
	if err != nil {
		return nil, err
	}
	// 拒绝全零共享秘密（低阶点攻击）
	var zero [32]byte
	if string(shared) == string(zero[:]) {
		return nil, ErrAllZeroKey
	}

	salt := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	return expand(shared, salt, []byte(ctx)), nil
}

// DeriveSessionDeterministic 用于测试或双方需要相同盐的场景（如盐来自头部）。
func DeriveSessionDeterministic(priv, peerPub, salt []byte, ctx string) ([]byte, error) {
	if len(priv) != PrivKeyLen || len(peerPub) != PubKeyLen {
		return nil, ErrBadKey
	}
	shared, err := curve25519.X25519(priv, peerPub)
	if err != nil {
		return nil, err
	}
	var zero [32]byte
	if string(shared) == string(zero[:]) {
		return nil, ErrAllZeroKey
	}
	return expand(shared, salt, []byte(ctx)), nil
}

func expand(shared, salt, info []byte) []byte {
	r := hkdf.New(sha256.New, shared, salt, info)
	out := make([]byte, SessionKey)
	_, _ = io.ReadFull(r, out)
	return out
}

// HKDF 暴露给上层做进一步的子密钥派生（如分离加密键与 MAC 键）。
func HKDF(secret, salt []byte, info string, n int) ([]byte, error) {
	if n <= 0 || n > 255*32 {
		return nil, fmt.Errorf("session: invalid output length %d", n)
	}
	r := hkdf.New(sha256.New, secret, salt, []byte(info))
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}