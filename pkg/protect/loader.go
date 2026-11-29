// Package protect 的 Loader：把 A 与 B 串起来的运行时入口。
//
// 这个文件是二次开发的主要接入点。典型用法：
//
//	loader := protect.NewLoader(protect.LoaderConfig{
//	    Decryptor: a.New(),
//	    KeySource: transport.NewHTTPSource(url, dev, build),
//	    VM:        b1.New(),
//	    Options:   protect.DefaultOptions(),
//	})
//	plain, err := loader.Load(ctx, payload)   // A 维度：解密
//	err = loader.Run(ctx, plain, env)         // B 维度：执行
package protect

import (
	"context"
	"fmt"
)

// LoaderConfig 收敛 Loader 的依赖。
type LoaderConfig struct {
	// Decryptor 是 A 维度实现。Options.EnableA 为 false 时可为 nil。
	Decryptor Decryptor
	// KeySource 是密钥来源。Options.EnableA 为 false 时可为 nil。
	KeySource KeySource
	// VM 是 B 维度实现。Options.EnableB 为 false 时可为 nil。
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
// 流程：
//  1. 校验配置（严格模式下缺依赖直接报错）
//  2. 向 KeySource 索取密钥
//  3. Decryptor 解密并校验 Digest
//  4. 擦除密钥
func (l *Loader) Load(ctx context.Context, p Payload) ([]byte, error) {
	if !l.cfg.Options.EnableA {
		// A 关闭：载荷本身就是明文，仅校验 Digest
		return append([]byte(nil), p.Cipher...), nil
	}
	if l.cfg.Decryptor == nil {
		return nil, fmt.Errorf("protect: decryptor not configured")
	}
	if l.cfg.KeySource == nil {
		return nil, fmt.Errorf("protect: key source not configured")
	}

	key, err := l.cfg.KeySource.Fetch(ctx, p)
	if err != nil {
		return nil, err
	}
	defer wipe(key)

	return l.cfg.Decryptor.Decrypt(key, p)
}

// Run 执行已解密的载荷。若发生过解密，调用方应传递 Load 的返回值。
func (l *Loader) Run(ctx context.Context, code []byte, env Environment) error {
	if !l.cfg.Options.EnableB {
		return nil // B 关闭：载荷不需执行（例如只是数据）
	}
	if l.cfg.VM == nil {
		return fmt.Errorf("protect: vm not configured")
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
	return fmt.Sprintf("protect[%v]", parts)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}