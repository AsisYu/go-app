// Package a 实现 A 维度：载荷加密。
//
// 与原产品的关键差异：密钥不内嵌在产物里。
// 产物只带 KeyRef 与 Nonce，解密密钥运行时向 KeySource 索取，
// 用完立即擦除。
package a

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/AsisYu/go-app/pkg/protect"
	"golang.org/x/crypto/hkdf"
)

const (
	// formatVersion 写入载荷头，便于将来平滑升级。
	formatVersion byte = 1

	saltLen  = 16
	nonceLen = 12
	tagLen   = 16
	keyLen   = 32

	// headerLen = version(1) + keyRefLen(1)
	headerLen = 2
)

// Encryptor 是 Decryptor 与 Packer 的具体实现。
//
// 加密格式：
//
//	version(1) | keyRefLen(1) | keyRef(n) | salt(16) | nonce(12) | ct | tag(16)
//
// key 由 HKDF-SHA256 从主密钥派生，info 含 keyRef 与版本，
// 实现不同载荷之间的域分离。
type Encryptor struct {
	// padding 为块大小，0 表示不填充。
	padding int
}

// Option 配置 Encryptor。
type Option func(*Encryptor)

// WithPadding 让密文长度对齐到 block 的整数倍，隐藏明文长度。
func WithPadding(block int) Option {
	return func(e *Encryptor) { e.padding = block }
}

// New 创建加密器。
func New(opts ...Option) *Encryptor {
	e := &Encryptor{}
	for _, o := range opts {
		o(e)
	}
	return e
}

// Name 实现 protect.Decryptor。
func (e *Encryptor) Name() string { return "aes256-gcm+hkdf/v1" }

func derive(master, salt []byte, keyRef string) ([]byte, error) {
	info := append([]byte("nvprotect/payload/"), formatVersion)
	info = append(info, 0)
	info = append(info, keyRef...)

	r := hkdf.New(sha256.New, master, salt, info)
	key := make([]byte, keyLen)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithTagSize(blk, tagLen)
}

// Pack 实现 protect.Packer。
func (e *Encryptor) Pack(plain []byte, keyRef string, nonce []byte) (protect.Payload, error) {
	var p protect.Payload
	if len(keyRef) > 255 {
		return p, fmt.Errorf("a: keyRef too long")
	}

	// 打包期主密钥由调用方通过 Encrypt 传入；这里使用 EncryptWith。
	return p, errors.New("a: use PackWith(master, ...)")
}

// PackWith 用主密钥加密载荷。cmd/packer 调用此方法。
func (e *Encryptor) PackWith(master, plain []byte, keyRef string, nonce []byte) (protect.Payload, error) {
	var p protect.Payload
	if len(master) != keyLen {
		return p, fmt.Errorf("a: master must be %d bytes", keyLen)
	}
	if len(keyRef) > 255 {
		return p, fmt.Errorf("a: keyRef too long")
	}
	if len(nonce) == 0 {
		nonce = make([]byte, 16)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return p, err
		}
	}

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return p, err
	}
	gcmNonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, gcmNonce); err != nil {
		return p, err
	}

	key, err := derive(master, salt, keyRef)
	if err != nil {
		return p, err
	}
	defer wipe(key)

	body := plain
	if e.padding > 0 {
		body = pad(plain, e.padding)
	}

	head := make([]byte, 0, headerLen+len(keyRef)+saltLen+nonceLen)
	head = append(head, formatVersion, byte(len(keyRef)))
	head = append(head, keyRef...)
	head = append(head, salt...)
	head = append(head, gcmNonce...)

	aead, err := newAEAD(key)
	if err != nil {
		return p, err
	}
	cipherText := aead.Seal(nil, gcmNonce, body, head)

	p.Cipher = append(head, cipherText...)
	p.Digest = sha256.Sum256(plain)
	p.KeyRef = keyRef
	p.Nonce = nonce
	return p, nil
}

// Decrypt 实现 protect.Decryptor。
func (e *Encryptor) Decrypt(master []byte, p protect.Payload) ([]byte, error) {
	if len(master) != keyLen {
		return nil, fmt.Errorf("a: master must be %d bytes", keyLen)
	}
	c := p.Cipher
	if len(c) < headerLen+tagLen {
		return nil, protect.ErrDecrypt
	}
	if c[0] != formatVersion {
		return nil, fmt.Errorf("%w: version %d", protect.ErrDecrypt, c[0])
	}
	refLen := int(c[1])
	off := headerLen
	if len(c) < off+refLen+saltLen+nonceLen+tagLen {
		return nil, protect.ErrDecrypt
	}
	keyRef := string(c[off : off+refLen])
	off += refLen
	salt := c[off : off+saltLen]
	off += saltLen
	gcmNonce := c[off : off+nonceLen]
	off += nonceLen

	// 载荷自带的 keyRef 必须与外部声明的 KeyRef 一致，
	// 否则攻击者可替换头部诱导使用错误密钥。
	if subtle.ConstantTimeCompare([]byte(keyRef), []byte(p.KeyRef)) != 1 {
		return nil, fmt.Errorf("%w: keyRef mismatch", protect.ErrDecrypt)
	}
	if len(p.Nonce) > 0 && len(p.Nonce) == 16 {
		// Nonce 仅用于密钥请求绑定，不参与解密；此处保留校验位。
		_ = p.Nonce
	}

	key, err := derive(master, salt, keyRef)
	if err != nil {
		return nil, err
	}
	defer wipe(key)

	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}

	head := c[:off]
	plain, err := aead.Open(nil, gcmNonce, c[off:], head)
	if err != nil {
		return nil, protect.ErrDecrypt
	}
	if e.padding > 0 {
		plain, err = unpad(plain)
		if err != nil {
			return nil, err
		}
	}

	// 完整性用 SHA-256 再验一次：即使 AEAD 通过，
	// 也能发现"同一密文对应对的明文但声明了别的 Digest"这类元数据篡改。
	want := sha256.Sum256(plain)
	if subtle.ConstantTimeCompare(want[:], p.Digest[:]) != 1 {
		return nil, protect.ErrIntegrity
	}
	return plain, nil
}

// DecryptRaw 解密一段原始密文（不经过 protect.Payload 包装）。
//
// 用途：runtime 包需要复用同一密文格式，但载荷结构不同。
// 调用方传入 keyRef 用于校验头部，与 PackWith 写入的值必须一致。
func (e *Encryptor) DecryptRaw(master, cipherText []byte, keyRef string) ([]byte, error) {
	if len(master) != keyLen {
		return nil, fmt.Errorf("a: master must be %d bytes", keyLen)
	}
	c := cipherText
	if len(c) < headerLen+tagLen {
		return nil, protect.ErrDecrypt
	}
	if c[0] != formatVersion {
		return nil, fmt.Errorf("%w: version %d", protect.ErrDecrypt, c[0])
	}
	refLen := int(c[1])
	off := headerLen
	if len(c) < off+refLen+saltLen+nonceLen+tagLen {
		return nil, protect.ErrDecrypt
	}
	ref := string(c[off : off+refLen])
	off += refLen
	if keyRef != "" && subtle.ConstantTimeCompare([]byte(ref), []byte(keyRef)) != 1 {
		return nil, fmt.Errorf("%w: keyRef mismatch", protect.ErrDecrypt)
	}
	salt := c[off : off+saltLen]
	off += saltLen
	gcmNonce := c[off : off+nonceLen]
	off += nonceLen

	key, err := derive(master, salt, ref)
	if err != nil {
		return nil, err
	}
	defer wipe(key)

	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	head := c[:off]
	plain, err := aead.Open(nil, gcmNonce, c[off:], head)
	if err != nil {
		return nil, protect.ErrDecrypt
	}
	if e.padding > 0 {
		plain, err = unpad(plain)
		if err != nil {
			return nil, err
		}
	}
	return plain, nil
}

func pad(b []byte, block int) []byte {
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
		return nil, protect.ErrDecrypt
	}
	n := int(b[len(b)-1])
	if n == 0 || n > len(b) {
		return nil, protect.ErrDecrypt
	}
	for _, v := range b[len(b)-n:] {
		if int(v) != n {
			return nil, protect.ErrDecrypt
		}
	}
	return b[:len(b)-n], nil
}

// wipe 尽力擦除密钥材料，降低内存里残留的窗口。
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// headerLayout 暴露给测试与工具，便于校验格式。
func headerLayout() (version, refLenLen, salt, nonce, tag int) {
	return 1, 1, saltLen, nonceLen, tagLen
}

var _ = binary.BigEndian
var _ = headerLayout