package runtime

import (
	"fmt"
	"strings"
	"time"
)

// Capability 是单个已注册宿主能力。args 已通过类型与长度约束。
type Capability func(args []Value) (Value, error)

// Bridge 是一个最小权限 HostBridge 实现：类型化白名单，默认拒绝。
type Bridge struct {
	caps  map[string]Capability
	logFn func(level, msg string)
	nowFn func() time.Time
}

// NewBridge 创建一个默认拒绝的 HostBridge。
func NewBridge(logFn func(level, msg string), nowFn func() time.Time) *Bridge {
	if logFn == nil {
		logFn = func(string, string) {}
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Bridge{caps: make(map[string]Capability), logFn: logFn, nowFn: nowFn}
}

// Register 注册一个宿主能力。重复注册会覆盖旧实现。
func (b *Bridge) Register(name string, c Capability) {
	if c == nil {
		panic("runtime: nil capability")
	}
	b.caps[name] = c
}

// Call 实现 HostBridge。未注册能力一律返回 ErrUnknownCapability。
func (b *Bridge) Call(name string, args []Value) (Value, error) {
	if len(name) > MaxHostStringBytes {
		return Value{}, ErrHostArgLimit
	}
	if len(args) > MaxHostArgs {
		return Value{}, ErrHostArgLimit
	}
	for i := range args {
		if err := validateValue(args[i]); err != nil {
			return Value{}, err
		}
	}
	c, ok := b.caps[name]
	if !ok {
		return Value{}, fmt.Errorf("%w: %q", ErrUnknownCapability, name)
	}
	res, err := c(args)
	if err != nil {
		return Value{}, err
	}
	if err := validateValue(res); err != nil {
		return Value{}, err
	}
	return res, nil
}

// Log 实现 HostBridge。消息会截断并去除控制字符，避免日志洪泛与注入。
func (b *Bridge) Log(level, msg string) {
	b.logFn(sanitize(level, 32), sanitize(msg, MaxLogBytes))
}

// Now 实现 HostBridge。
func (b *Bridge) Now() time.Time { return b.nowFn() }

func validateValue(v Value) error {
	switch v.Kind {
	case KindNull, KindString, KindInt, KindBool:
	default:
		return ErrHostArgType
	}
	if v.Kind == KindString && len(v.Str) > MaxHostStringBytes {
		return ErrHostArgLimit
	}
	return nil
}

func sanitize(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return s
}
