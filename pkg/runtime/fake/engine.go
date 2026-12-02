// Package fake 提供一个不依赖第三方库的 Engine 实现，用于测试与骨架验证。
//
// 它不执行真实脚本，只把源码当作「指令序列」解析：
// 每行若形如 `call <name>` 或 `log <text>`，则调用对应宿主能力。
package fake

import (
	"context"
	"fmt"
	"strings"

	"github.com/AsisYu/go-app/pkg/runtime"
)

// Engine 是最小脚本引擎。
type Engine struct{}

// New 创建引擎。
func New() *Engine { return &Engine{} }

// Name 实现 runtime.Engine。
func (e *Engine) Name() string { return "fake/line-interpreter" }

// Execute 实现 runtime.Engine。
func (e *Engine) Execute(ctx context.Context, source []byte, host runtime.HostBridge) (err error) {
	if host == nil {
		return runtime.ErrNoHost
	}
	if len(source) > runtime.MaxSourceBytes {
		return runtime.ErrSourceTooLarge
	}

	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: panic: %v", runtime.ErrEngineFailure, r)
		}
	}()

	for _, line := range strings.Split(string(source), "\n") {
		if err := ctx.Err(); err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "call":
			if len(fields) < 2 {
				host.Log("warn", "call 缺少函数名")
				continue
			}
			args := make([]runtime.Value, 0, len(fields)-2)
			for _, f := range fields[2:] {
				args = append(args, runtime.String(f))
			}
			if _, err := host.Call(fields[1], args); err != nil {
				return err
			}
		case "log":
			host.Log("info", strings.Join(fields[1:], " "))
		default:
			host.Log("warn", "未知指令: "+fields[0])
		}
	}
	return nil
}

var _ runtime.Engine = (*Engine)(nil)
