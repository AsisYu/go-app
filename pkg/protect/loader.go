// Package protect 的 Loader：把 A 与 B 串起来的运行时入口。
package protect

import (
	"context"
)

// LoaderConfig 收敛 Loader 的依赖。
type LoaderConfig struct {
	// Decryptor 是 A 维度实现。EnableA 为 true 时必填。
	Decryptor Decryptor
	// KeySource 是密钥来源。EnableA 为 true 时必填。
	KeySource KeySource
	// VM 是 B 维度实现。EnableB 为 true 时必填。
	VM VM
	// Options 是保护开关。
	Options Options
}

// Loader 是运行时保护入口。
type Loader struct {
	cfg LoaderConfig
}

// NewLoader 创建 Loader。
func NewLoader(cfg LoaderConfig) *Loader {
	return &Loader{cfg: cfg}
}

// Load 解密载荷。返回的明文由调用方负责在用完后擦除。
//
// 不再存在 EnableA=false 返回明文的降级路径；关闭 A 会直接报错。
func (l *Loader) Load(ctx context.Context, p Payload) ([]byte, error) {
	if !l.cfg.Options.EnableA {
		return nil, ErrProtectionDisabled
	}
	if l.cfg.Decryptor == nil {
		return nil, ErrNoDecryptor
	}
	if l.cfg.KeySource == nil {
		return nil, ErrNoKeySource
	}

	key, err := l.cfg.KeySource.Fetch(ctx, p)
	if err != nil {
		return nil, err
	}
	defer wipe(key)

	return l.cfg.Decryptor.Decrypt(key, p)
}

// Run 执行已解密的载荷。若发生过解密，调用方应传递 Load 的返回值。
//
// EnableB=false 不再是“静默不执行”，而是返回 ErrProtectionDisabled。
func (l *Loader) Run(ctx context.Context, code []byte, env Environment) error {
	if !l.cfg.Options.EnableB {
		return ErrProtectionDisabled
	}
	if l.cfg.VM == nil {
		return ErrNoVM
	}
	return l.cfg.VM.Run(ctx, code, env)
}

// LoadAndRun 是 Load + Run 的便捷组合。
//
// 注意：它会用后立即擦除明文。若调用方需要在 Run 之外访问数据，
// 应分别调用 Load 与 Run。
func (l *Loader) LoadAndRun(ctx context.Context, p Payload, env Environment) error {
	plain, err := l.Load(ctx, p)
	if err != nil {
		return err
	}
	defer wipe(plain)
	return l.Run(ctx, plain, env)
}

// Description 返回当前启用的保护组合，便于日志与自检。
func (l *Loader) Description() string {
	var parts []string
	if l.cfg.Options.EnableA && l.cfg.Decryptor != nil {
		parts = append(parts, "A:"+l.cfg.Decryptor.Name())
	}
	if l.cfg.Options.EnableA && l.cfg.KeySource != nil {
		parts = append(parts, "K:"+l.cfg.KeySource.Name())
	}
	if l.cfg.Options.EnableB && l.cfg.VM != nil {
		parts = append(parts, "B:"+l.cfg.VM.Name())
	}
	return "protect[" + join(parts, ",") + "]"
}

func join(parts []string, sep string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += sep
		}
		out += p
	}
	return out
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
