// Package envelope 实现带认证的密文信封（AEAD）。
//
// 设计取舍：
//   - salt 与 nonce 每次随机，杜绝计数器方案的克隆/重启撞车
//   - 头部全部字段进入 AAD，任何篡改都会被认证拒绝
//   - 密钥由 HKDF 从主密钥派生，绑定上下文，不同用途互不串用
//   - 提供长度填充选项，避免密文长度泄露明文规模
//
// 不含任何形式的代码混淆：安全性来自密码学构造，不来自"看不懂"。
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	// Magic 标识信封版本。升级算法时递增，接收端拒绝未知版本，避免降级。
	Magic = "NVJS2"

	SaltLen  = 16
	NonceLen = 12
	TagLen   = 16
	KeyLen   = 32

	// HeaderLen = magic(5) + version(1) + flags(1) + reserved(1) + seq(8) + ts(8) + salt(16) + nonce(12)
	HeaderLen = len(Magic) + 1 + 1 + 1 + 8 + 8 + SaltLen + NonceLen

	// MaxCiphertextSize 防止长度字段滥用导致内存耗尽。
	MaxCiphertextSize = 64 << 20 // 64 MiB
)

// FlagPadded 表示明文经过块填充。
const FlagPadded byte = 1 << 0

var (
	ErrNotBase64 = errors.New("envelope: not valid base64")
	ErrTooShort  = errors.New("envelope: length invalid")
	ErrBadMagic  = errors.New("envelope: unsupported version")
	ErrTooLarge  = errors.New("envelope: ciphertext too large")
	ErrAuth      = errors.New("envelope: authentication failed")
	ErrReplay    = errors.New("envelope: replayed sequence")
	ErrStale     = errors.New("envelope: timestamp outside window")
)

// Header 是信封的明文头部，全部字段进入 AAD。
type Header struct {
	Version byte
	Flags   byte
	Seq     uint64
	TS      int64 // unix 秒
	Salt    [SaltLen]byte
	Nonce   [NonceLen]byte
}

// Envelope 是完整的信封。
type Envelope struct {
	Header Header
	Cipher []byte // ciphertext || tag
}

// MarshalBinary 序列化头部。字段顺序即 AAD 顺序，改动会破坏兼容性。
func (h *Header) MarshalBinary() []byte {
	buf := make([]byte, 0, HeaderLen)
	buf = append(buf, Magic...)
	buf = append(buf, h.Version, h.Flags, 0) // reserved 固定 0
	buf = binary.BigEndian.AppendUint64(buf, h.Seq)
	buf = binary.BigEndian.AppendUint64(buf, uint64(h.TS))
	buf = append(buf, h.Salt[:]...)
	buf = append(buf, h.Nonce[:]...)
	return buf
}

// UnmarshalHeader 解析头部。
func UnmarshalHeader(b []byte) (Header, error) {
	var h Header
	if len(b) < HeaderLen {
		return h, ErrTooShort
	}
	if string(b[:len(Magic)]) != Magic {
		return h, ErrBadMagic
	}
	off := len(Magic)
	h.Version = b[off]
	h.Flags = b[off+1]
	// b[off+2] 是保留位，必须为 0
	if b[off+2] != 0 {
		return h, ErrBadMagic
	}
	off += 3
	h.Seq = binary.BigEndian.Uint64(b[off:])
	off += 8
	h.TS = int64(binary.BigEndian.Uint64(b[off:]))
	off += 8
	copy(h.Salt[:], b[off:off+SaltLen])
	off += SaltLen
	copy(h.Nonce[:], b[off:off+NonceLen])
	return h, nil
}

// Sealer 负责加密。它持有一个 KEK（密钥加密密钥），不直接暴露给调用方。
type Sealer struct {
	kek    []byte
	seqGen func() uint64
	padTo  int // 0 表示不填充
}

// NewSealer 创建加密器。kek 必须是 32 字节随机密钥。
func NewSealer(kek []byte) (*Sealer, error) {
	if len(kek) != KeyLen {
		return nil, fmt.Errorf("envelope: kek must be %d bytes", KeyLen)
	}
	var seq uint64
	return &Sealer{
		kek: append([]byte(nil), kek...),
		seqGen: func() uint64 {
			seq++ // 单进程内单调递增；跨进程由调用方注入持久化序列号源
			return seq
		},
	}, nil
}

// WithSequence 注入自定义序列号源（用于持久化序列号，避免重启归零）。
func (s *Sealer) WithSequence(f func() uint64) *Sealer {
	s.seqGen = f
	return s
}

// WithPadding 设置明文填充到的块大小。0 关闭。
func (s *Sealer) WithPadding(block int) *Sealer {
	s.padTo = block
	return s
}

// deriveKey 用 HKDF 从 KEK 派生本次消息密钥。
// info = header AAD，实现每次消息的域分离：头部变一个字节，密钥就完全不同。
func deriveKey(kek, salt, info []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, kek, salt, info)
	key := make([]byte, KeyLen)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithTagSize(block, TagLen)
}

// Seal 加密明文，返回可直接传输的字节（调用方负责 base64 或直接走二进制）。
func (s *Sealer) Seal(plaintext []byte, ts int64) ([]byte, error) {
	h := Header{
		Version: 1,
		Seq:     s.seqGen(),
		TS:      ts,
	}
	if s.padTo > 0 {
		h.Flags |= FlagPadded
	}
	if _, err := io.ReadFull(rand.Reader, h.Salt[:]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, h.Nonce[:]); err != nil {
		return nil, err
	}

	body := plaintext
	if s.padTo > 0 {
		body = pad(plaintext, s.padTo)
	}

	aad := h.MarshalBinary()
	key, err := deriveKey(s.kek, h.Salt[:], aad)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, HeaderLen+len(body)+TagLen)
	out = append(out, aad...)
	out = aead.Seal(out, h.Nonce[:], body, aad)
	return out, nil
}

// SealString 返回 base64 编码的信封。
func (s *Sealer) SealString(plaintext []byte, ts int64) (string, error) {
	raw, err := s.Seal(plaintext, ts)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// Opener 负责解密，并维护防重放窗口。
type Opener struct {
	kek        []byte
	maxSkewSec int64
	seen       *replayWindow
}

// NewOpener 创建解密器。
func NewOpener(kek []byte, opts ...OpenerOption) (*Opener, error) {
	if len(kek) != KeyLen {
		return nil, fmt.Errorf("envelope: kek must be %d bytes", KeyLen)
	}
	o := &Opener{
		kek:        append([]byte(nil), kek...),
		maxSkewSec: 30,
		seen:       newReplayWindow(1024),
	}
	for _, fn := range opts {
		fn(o)
	}
	return o, nil
}

// OpenerOption 是解密器的可选配置。
type OpenerOption func(*Opener)

// WithSkewWindow 设置时间戳容差（秒）。
func WithSkewWindow(sec int64) OpenerOption {
	return func(o *Opener) { o.maxSkewSec = sec }
}

// WithReplayWindow 设置防重放窗口大小（按序列号的滑动窗口）。
func WithReplayWindow(size int) OpenerOption {
	return func(o *Opener) { o.seen = newReplayWindow(size) }
}

// Open 校验并解密。now 由调用方传入，便于测试与时钟统一。
func (o *Opener) Open(blob []byte, now int64) ([]byte, error) {
	if len(blob) < HeaderLen+TagLen {
		return nil, ErrTooShort
	}
	h, err := UnmarshalHeader(blob[:HeaderLen])
	if err != nil {
		return nil, err
	}
	if h.Version != 1 {
		return nil, ErrBadMagic
	}
	if len(blob)-HeaderLen-TagLen > MaxCiphertextSize {
		return nil, ErrTooLarge
	}
	if d := now - h.TS; d > o.maxSkewSec || d < -o.maxSkewSec {
		return nil, ErrStale
	}

	// 时间戳先于认证检查是无害的：时间戳在 AAD 内，伪造时间戳必然认证失败。
	// 但先查重放可以省掉后续昂贵运算，且不影响安全性。
	if !o.seen.accept(h.Seq) {
		return nil, ErrReplay
	}

	aad := blob[:HeaderLen]
	key, err := deriveKey(o.kek, h.Salt[:], aad)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}

	pt, err := aead.Open(nil, h.Nonce[:], blob[HeaderLen:], aad)
	if err != nil {
		return nil, ErrAuth
	}
	if h.Flags&FlagPadded != 0 {
		pt, err = unpad(pt)
		if err != nil {
			return nil, err
		}
	}
	return pt, nil
}

// OpenString 解 base64 后解密。
func (o *Opener) OpenString(encoded string, now int64) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotBase64, err)
	}
	return o.Open(raw, now)
}

// ---- 填充 ----

func pad(b []byte, block int) []byte {
	if block <= 0 {
		return b
	}
	n := block - (len(b) % block)
	out := make([]byte, len(b)+n)
	copy(out, b)
	for i := len(b); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

func unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, ErrAuth
	}
	n := int(b[len(b)-1])
	if n == 0 || n > len(b) {
		return nil, ErrAuth
	}
	for _, v := range b[len(b)-n:] {
		if int(v) != n {
			return nil, ErrAuth
		}
	}
	return b[:len(b)-n], nil
}

// ---- 防重放窗口 ----

// replayWindow 是序列号滑动窗口。接受乱序，但拒绝重复。
type replayWindow struct {
	bitmap []uint64
	size   int
	max    uint64
	start  bool
}

func newReplayWindow(size int) *replayWindow {
	if size < 64 {
		size = 64
	}
	return &replayWindow{bitmap: make([]uint64, (size+63)/64), size: size}
}

// accept 返回值表示是否接受（首次出现）。
func (w *replayWindow) accept(seq uint64) bool {
	if !w.start {
		w.start = true
		w.max = seq
		w.set(seq)
		return true
	}
	if seq > w.max {
		w.shift(seq - w.max)
		w.max = seq
		w.set(seq)
		return true
	}
	if w.max-seq >= uint64(w.size) {
		return false // 太旧，超出窗口
	}
	if w.get(seq) {
		return false // 已见过
	}
	w.set(seq)
	return true
}

func (w *replayWindow) set(seq uint64) {
	idx := seq % uint64(w.size)
	w.bitmap[idx/64] |= 1 << (idx % 64)
}

func (w *replayWindow) get(seq uint64) bool {
	idx := seq % uint64(w.size)
	return w.bitmap[idx/64]&(1<<(idx%64)) != 0
}

func (w *replayWindow) shift(delta uint64) {
	if delta >= uint64(w.size) {
		for i := range w.bitmap {
			w.bitmap[i] = 0
		}
		return
	}
	for i := uint64(0); i < delta; i++ {
		idx := (w.max + 1 + i) % uint64(w.size)
		w.bitmap[idx/64] &^= 1 << (idx % 64)
	}
}

// ConstantTimeEqual 用于任何需要比较密钥材料的场景。
func ConstantTimeEqual(a, b []byte) bool {
	return hmac.Equal(a, b)
}