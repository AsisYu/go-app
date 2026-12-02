// Package protect 的 Loader：旧版 A/B 载荷的解密与兼容入口。
//
// A/B 只提供数据保护/混淆，不是认证或授权边界，也不能作为执行入口。
// 所有代码执行必须先把 envelope/v2 载荷验签、绑定并解包为
// VerifiedPayload，再交给 runtime.Loader.Execute。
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

// Run 永远拒绝执行。保留这个方法是为了让旧调用方得到明确的迁移错误，
// 而不是静默降级或继续走一条没有 envelope/v2 认证的执行旁路。
func (l *Loader) Run(ctx context.Context, code []byte, env Environment) error {
	return ErrUnauthenticatedExecution
}

// LoadAndRun 永远拒绝执行，也不会请求密钥。旧版调用方必须迁移到
// envelope/v2 + runtime.Loader.Execute，不能把“解密成功”当作“已授权”。
func (l *Loader) LoadAndRun(ctx context.Context, p Payload, env Environment) error {
	return ErrUnauthenticatedExecution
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
