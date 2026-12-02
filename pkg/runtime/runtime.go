// Package runtime 实现「exe 只是加载器」的运行时。
//
// 运行时只接受 envelope/v2 已经验签并解密的
// envelopev2.VerifiedPayload。它不再自行请求、验签或解密载荷，
// 也不提供任何可以绕过 envelope/v2 的公开执行路径。
package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
)

var (
	ErrNoEngine          = errors.New("runtime: no script engine configured")
	ErrNoHost            = errors.New("runtime: no host bridge configured")
	ErrEngineFailure     = errors.New("runtime: script execution failed")
	ErrDenied            = errors.New("runtime: access denied")
	ErrPayloadKind       = errors.New("runtime: payload kind not executable")
	ErrNotAuthenticated  = errors.New("runtime: payload not authenticated")
	ErrUnknownCapability = errors.New("runtime: unknown host capability")
	ErrHostArgType       = errors.New("runtime: unsupported host argument type")
	ErrHostArgLimit      = errors.New("runtime: host argument limit exceeded")
	ErrSourceTooLarge    = errors.New("runtime: source too large")
)

const (
	// MaxSourceBytes bounds the decrypted source before it is handed to any
	// engine. goja itself has no hard heap cap, so this is an input limit,
	// not a memory guarantee.
	MaxSourceBytes = 4 << 20

	// MaxHostArgs bounds the number of arguments a script may pass into a
	// single host capability call.
	MaxHostArgs = 16

	// MaxHostStringBytes bounds a single string argument/log message.
	MaxHostStringBytes = 4 << 10

	// MaxLogBytes is the maximum accepted log message size.
	MaxLogBytes = MaxHostStringBytes
)

// Engine 是脚本引擎的抽象。
//
// 实现方需保证：
//   - Execute 返回后不残留脚本引用（便于内存擦除）
//   - 宿主函数通过 HostBridge 暴露，不直接让脚本碰 Go 对象
type Engine interface {
	Execute(ctx context.Context, source []byte, host HostBridge) error
	Name() string
}

// ValueKind 是脚本与宿主之间传递值的窄类型标签。
type ValueKind uint8

const (
	KindNull ValueKind = iota
	KindString
	KindInt
	KindBool
)

// Value 是脚本可见的宿主参数/返回值。类型集合刻意收窄，
// 不允许 goja 的 Export() 把任意 Go 对象、map、函数带出脚本边界。
type Value struct {
	Kind ValueKind
	Str  string
	Int  int64
	Bool bool
}

func String(v string) Value { return Value{Kind: KindString, Str: v} }
func Int(v int64) Value     { return Value{Kind: KindInt, Int: v} }
func Bool(v bool) Value     { return Value{Kind: KindBool, Bool: v} }
func Null() Value           { return Value{Kind: KindNull} }

// HostBridge 是脚本可见的宿主能力。
//
// 实现方必须：
//   - 默认拒绝未注册能力
//   - 对参数做长度/类型约束
//   - 对日志做脱敏
type HostBridge interface {
	Call(name string, args []Value) (Value, error)
	Log(level, msg string)
	Now() time.Time
}

// Config 收敛加载器依赖。没有 Strict 开关：所有失败都会拒绝执行。
type Config struct {
	Engine Engine
	Host   HostBridge
}

// Loader 是运行时执行入口。
type Loader struct {
	cfg Config
}

// New 创建加载器。
func New(cfg Config) *Loader { return &Loader{cfg: cfg} }

// Execute 执行一个已经由 envelope/v2 验签并解密出的载荷。
//
// 入口先校验 VerifiedPayload 的验签标记，再检查引擎/宿主配置；伪造的
// VerifiedPayload 在这里就被拒绝，不会进入执行引擎。
//
// 明文与 Header 只能通过 VerifiedPayload 的只读访问器读取，访问器返回的是
// 副本：调用方拿到的只是快照，改副本不会影响本次真正被执行的内容。明文仅
// 在本次调用期间存在，返回前尽力擦除（goja 会创建一份 string(source) 副本，
// 该副本无法从这里擦除；这是当前引擎的已知限制）。
func (l *Loader) Execute(ctx context.Context, p envelopev2.VerifiedPayload) error {
	if !p.Authenticated() {
		return ErrNotAuthenticated
	}
	if err := l.validate(); err != nil {
		return err
	}
	pt := p.Plaintext()
	hdr := p.Header()
	defer wipe(pt)

	switch hdr.PayloadKind {
	case "config", "rules":
		// 数据类载荷只做解析/校验，绝不进入执行引擎。
		return parseData(pt)
	case "script":
		return l.executeScript(ctx, pt)
	default:
		return fmt.Errorf("%w: %q", ErrPayloadKind, hdr.PayloadKind)
	}
}

func (l *Loader) executeScript(ctx context.Context, source []byte) (err error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%w: %w", ErrEngineFailure, ctxErr)
	}
	if len(source) > MaxSourceBytes {
		return fmt.Errorf("%w: %d bytes", ErrSourceTooLarge, len(source))
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("%w: panic: %v", ErrEngineFailure, recovered)
		}
	}()
	if err := l.cfg.Engine.Execute(ctx, source, l.cfg.Host); err != nil {
		return fmt.Errorf("%w: %w", ErrEngineFailure, err)
	}
	return nil
}

func (l *Loader) validate() error {
	if l.cfg.Engine == nil {
		return ErrNoEngine
	}
	if l.cfg.Host == nil {
		return ErrNoHost
	}
	return nil
}

func parseData(b []byte) error {
	if !json.Valid(b) {
		return errors.New("runtime: config/rules payload is not valid JSON")
	}
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
