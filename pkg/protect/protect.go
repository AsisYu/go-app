// Package protect 是 EXE 保护的统一抽象层。
//
// 保护分两个正交维度：
//
//	A - 载荷加密：让 exe 里的数据不可读
//	B - 代码虚拟化：让 exe 里的逻辑不可懂
//
// 两者可独立启用，也可叠加。所有实现都通过本包定义的接口接入，
// 二次开发时只需实现接口，不用改调用方。
//
// 设计约束（从 PyArmor 的失败中反推）：
//
//  1. 敏感数据不在磁盘上以明文存在
//  2. 解密密钥不常驻进程，取用后立即擦除
//  3. 不引入可识别的归档 magic（PyInstaller 的 MEI cookie 就是靶子）
//  4. 保护粒度是「整份载荷」而非「单个模块」
//  5. 加壳产物必须能自校验，篡改即拒绝启动
package protect

import (
	"context"
	"errors"
	"time"
)

// 保护相关错误。调用方据此区分「数据损坏」与「授权失败」。
var (
	ErrKeyUnavailable           = errors.New("protect: key service unreachable")
	ErrKeyDenied                = errors.New("protect: key request denied")
	ErrDecrypt                  = errors.New("protect: payload decryption failed")
	ErrIntegrity                = errors.New("protect: payload integrity mismatch")
	ErrVMUnsupported            = errors.New("protect: vm opcode unsupported")
	ErrLicenseExpired           = errors.New("protect: license expired")
	ErrProtectionDisabled       = errors.New("protect: protection layer disabled")
	ErrNoDecryptor              = errors.New("protect: decryptor not configured")
	ErrNoKeySource              = errors.New("protect: key source not configured")
	ErrKeyUnsupported           = errors.New("protect: plaintext key delivery unsupported")
	ErrNoVM                     = errors.New("protect: vm not configured")
	ErrUnauthenticatedExecution = errors.New("protect: legacy execution disabled; use envelope/v2 and runtime.Loader.Execute")
)

// Payload 是一份受保护的载荷。它可以是脚本、配置、任意字节。
//
// 载荷本身不含任何"这里是什么"的明文描述——名称、类型、版本
// 都在加密区内，避免泄露结构信息。
type Payload struct {
	// Cipher 是加密后的载荷。格式由 Encryptor 实现决定。
	Cipher []byte
	// Digest 是明文的 SHA-256，用于解密后校验完整性。
	// 它与 Cipher 分开存放，由 Loader 统一验签。
	Digest [32]byte
	// KeyRef 是向密钥服务索取解密密钥的标识（不是密钥本身）。
	// 可为空，此时使用 Loader 配置的默认密钥源。
	KeyRef string
	// Nonce 是本次载荷的随机数，用于绑定密钥请求，防止重放他人载荷。
	Nonce []byte
}

// Decryptor 是 A 维度（载荷加密）的实现接口。
//
// 内置实现：pkg/protect/a。二次开发可替换为任意方案
// （AES-GCM / ChaCha20-Poly1305 / 自定义 KDF），只要满足：
//   - 相同 key 与 cipher 必定解出同一明文
//   - key 错误或 cipher 被篡改必定返回 ErrDecrypt
type Decryptor interface {
	// Decrypt 用 key 解密 payload.Cipher。
	// 实现必须校验 payload.Digest，不匹配返回 ErrIntegrity。
	Decrypt(key []byte, p Payload) ([]byte, error)
	// Name 返回实现标识，用于诊断与版本兼容检查。
	Name() string
}

// KeySource 是解密密钥的来源。
//
// 内置实现：pkg/protect/transport。二次开发可接任意后端
// （HTTP / gRPC / 本地硬件密钥 / 组合）。
type KeySource interface {
	// Fetch 请求 payload 的密钥。ctx 用于超时与取消。
	// 返回错误时，Loader 不会尝试解密。
	Fetch(ctx context.Context, p Payload) ([]byte, error)
	// Name 返回实现标识。
	Name() string
}

// VM 是 B 维度（代码虚拟化）的执行接口。
//
// 内置实现：pkg/protect/b/b1（直通）、b2（平坦化）、b3（完整 VM）。
// 这些实现只提供混淆，不是安全边界，也不得作为已认证执行主路径：
// 是否允许执行必须由 envelope/v2 验签、绑定校验和重放检查决定。
type VM interface {
	// Run 在给定上下文中执行一份已解密的字节码。
	// env 提供宿主能力（输出、调用原生函数等）。
	Run(ctx context.Context, code []byte, env Environment) error
	// Name 返回实现标识。
	Name() string
}

// Environment 是 VM 执行时可见的宿主能力。
//
// 刻意做小：VM 内的代码只能通过这些入口影响外部世界，
// 便于审计与沙箱化。
type Environment interface {
	// Call 调用宿主注册的原生函数。
	Call(name string, args []Value) ([]Value, error)
	// Write 输出一段字节（如日志、结果）。
	Write(b []byte) error
	// Now 返回当前时间，便于测试可控。
	Now() time.Time
}

// Value 是 VM 与宿主交换的值。保持窄类型集合，
// 避免序列化边界上的歧义（整数宽度、浮点精度、编码）。
type Value struct {
	Kind Kind
	Int  int64
	Uint uint64
	Str  string
	Blob []byte
	Bool bool
}

// Kind 是 Value 的类型标签。
type Kind uint8

const (
	KindInt Kind = iota
	KindUint
	KindStr
	KindBlob
	KindBool
	KindNull
)

// Null 返回空值。
func Null() Value { return Value{Kind: KindNull} }

// Int 构造整数。
func Int(v int64) Value { return Value{Kind: KindInt, Int: v} }

// Uint 构造无符号整数。
func Uint(v uint64) Value { return Value{Kind: KindUint, Uint: v} }

// Str 构造字符串。
func Str(v string) Value { return Value{Kind: KindStr, Str: v} }

// Blob 构造字节块。
func Blob(v []byte) Value { return Value{Kind: KindBlob, Blob: v} }

// Bool 构造布尔。
func Bool(v bool) Value { return Value{Kind: KindBool, Bool: v} }

// Packer 把「明文载荷」转成「受保护载荷」。仅在打包期使用。
//
// 内置实现：pkg/protect/a（加密）。B 维度的转换由 pkg/protect/b 的
// Compiler 负责，二者在 cmd/packer 里串联。
type Packer interface {
	// Pack 加密载荷。keyRef 与 nonce 会写入产物。
	Pack(plain []byte, keyRef string, nonce []byte) (Payload, error)
	// Name 返回实现标识。
	Name() string
}

// Options 收敛所有保护开关，便于配置文件驱动。
type Options struct {
	// EnableA 启用载荷加密。
	EnableA bool `json:"enable_a"`
	// EnableB 启用代码虚拟化。
	EnableB bool `json:"enable_b"`
	// VMLevel 是 B 的混淆档位：1=直通+混淆, 2=控制流平坦化, 3=完整VM。
	// 任何档位都不提供密码学或授权保证。
	VMLevel int `json:"vm_level"`
	// KeyRef 默认密钥标识，可被单个载荷覆盖。
	KeyRef string `json:"key_ref"`
	// VMOpcodes 指定 VM 指令集版本，用于产物与解释器匹配。
	VMOpcodes string `json:"vm_opcodes"`
}

// DefaultOptions 返回一套合理默认值：A 开、B 开到 1 档、严格模式。
func DefaultOptions() Options {
	return Options{
		EnableA:   true,
		EnableB:   true,
		VMLevel:   1,
		VMOpcodes: "nvvm-v1",
	}
}
