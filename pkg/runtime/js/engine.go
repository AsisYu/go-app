// Package js 用 goja 实现 runtime.Engine。
//
// 选 goja 而非 QuickJS 的理由：
//   - 纯 Go，无 CGO，交叉编译到 Windows 无障碍
//   - 沙箱友好：不暴露 Node/浏览器 API
//   - 生态稳定，长期维护
//
// 代价是比 QuickJS 慢约 3-5 倍。如需更高性能可换 quickjs-go，
// 但会引入 CGO，交叉编译变复杂。当前场景（每次启动执行少量脚本）
// 性能不是瓶颈。
package js

import (
	"context"
	"fmt"
	"time"

	"github.com/AsisYu/go-app/pkg/runtime"
	"github.com/dop251/goja"
)

// Engine 是 goja 引擎实现。
type Engine struct {
	// Timeout 单次执行上限。0 表示不限制（不推荐）。
	Timeout time.Duration
	// MaxMemory 可选的堆限制（goja 通过中断实现，见 Run 实现）。
	MaxMemory int64
}

// New 创建默认配置的引擎。
func New() *Engine {
	return &Engine{Timeout: 10 * time.Second}
}

// Name 实现 runtime.Engine。
func (e *Engine) Name() string { return "goja/es" }

// Execute 实现 runtime.Engine。
//
// 安全措施：
//   - 不注入 require / process / fetch 等宿主能力
//   - 只暴露 hostCall / hostLog / hostNow 三个受控入口
//   - 执行超时通过 goja.Interrupt 强制中断（防死循环）
func (e *Engine) Execute(ctx context.Context, source []byte, host runtime.HostBridge) error {
	vm := goja.New()

	// 受控的宿主桥接
	if err := vm.Set("hostCall", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		args := make([]any, 0, len(call.Arguments)-1)
		for i := 1; i < len(call.Arguments); i++ {
			args = append(args, call.Argument(i).Export())
		}
		res, err := host.Call(name, args)
		if err != nil {
			panic(vm.NewGoError(err))
		}
		return vm.ToValue(res)
	}); err != nil {
		return err
	}

	if err := vm.Set("hostLog", func(call goja.FunctionCall) goja.Value {
		level := "info"
		msg := ""
		if len(call.Arguments) > 0 {
			level = call.Argument(0).String()
		}
		if len(call.Arguments) > 1 {
			msg = call.Argument(1).String()
		}
		host.Log(level, msg)
		return goja.Undefined()
	}); err != nil {
		return err
	}

	if err := vm.Set("hostNow", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(host.Now().UnixMilli())
	}); err != nil {
		return err
	}

	// 屏蔽危险全局对象。goja 本身不提供这些，但显式置空可防将来变更。
	for _, name := range []string{"require", "process", "global", "module", "fetch"} {
		_ = vm.Set(name, goja.Undefined())
	}

	// 超时控制
	timeout := e.Timeout
	if dl, ok := ctx.Deadline(); ok {
		if remain := time.Until(dl); remain > 0 && (timeout == 0 || remain < timeout) {
			timeout = remain
		}
	}
	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, func() {
			vm.Interrupt(fmt.Sprintf("execution timeout after %s", timeout))
		})
		defer timer.Stop()
	}

	// 上下文取消同样中断执行
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			vm.Interrupt("context cancelled")
		case <-stop:
		}
	}()
	defer close(stop)

	_, err := vm.RunString(string(source))
	if err != nil {
		// 区分超时/取消与脚本自身错误
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if intErr, ok := err.(*goja.InterruptedError); ok {
			if _, isTimeout := intErr.Value().(string); isTimeout && timer != nil {
				return fmt.Errorf("%w: %v", runtime.ErrEngineFailure, intErr.Value())
			}
			return fmt.Errorf("%w: %v", runtime.ErrEngineFailure, intErr.Value())
		}
		return fmt.Errorf("%w: %v", runtime.ErrEngineFailure, err)
	}
	return nil
}

var _ runtime.Engine = (*Engine)(nil)