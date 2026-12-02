// Package js 提供基于 goja 的脚本引擎实现。
package js

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/AsisYu/go-app/pkg/runtime"
	"github.com/dlclark/regexp2"
	"github.com/dop251/goja"
)

const (
	// defaultTimeout is always enforced; setting Timeout <= 0 falls back to
	// this value, so a script engine cannot be configured to run unbounded.
	defaultTimeout = 10 * time.Second

	// maxTimeout caps an explicit timeout to a sane upper bound.
	maxTimeout = 1 * time.Minute

	// defaultMaxCallStack is the goja call-stack limit. This bounds the
	// depth of JavaScript recursion and is the closest goja exposes to a
	// stack memory limit.
	defaultMaxCallStack = 512

	// defaultRegexpTimeout bounds a single regexp2 match when no per-execution
	// deadline is available.  goja compiles ECMAScript regexes through
	// github.com/dlclark/regexp2, whose catastrophic backtracking runs in
	// native code and is not interruptible by vm.Interrupt.  The real bound is
	// applied per execution in Execute; this value is only a fallback.
	defaultRegexpTimeout = defaultTimeout

	// regexpClockPeriod tightens regexp2's timeout clock.  Its default is
	// 100ms, which would turn a 20ms per-execution deadline into a ~200ms
	// detection.  A 5ms period keeps the deadline in the same order of
	// magnitude as the requested timeout.
	regexpClockPeriod = 5 * time.Millisecond
)

// execMu serializes script executions.  regexp2 reads DefaultMatchTimeout when
// a regex is compiled (which happens lazily during RunString) and reads it
// again nowhere else; to give each execution its own regex deadline we have to
// swap that package-level global around RunString.  Serializing executions
// makes the swap safe even under concurrent callers.  It is a one-slot channel
// rather than a sync.Mutex so waiting for admission remains context-aware.
var execMu = make(chan struct{}, 1)

func init() {
	execMu <- struct{}{}

	// regexp2's DefaultMatchTimeout defaults to math.MaxInt64, which suppresses
	// timeout checking entirely.  Set a finite fallback so a native backtracking
	// hang cannot outlive the engine's own timeout; the real per-execution bound
	// is applied inside Execute.
	regexp2.DefaultMatchTimeout = defaultRegexpTimeout
	regexp2.SetTimeoutCheckPeriod(regexpClockPeriod)
}

// Engine 是 goja 引擎实现。
//
// goja 不提供硬堆上限；本包限制输入源码、宿主参数/日志与调用栈深度。
// 对内存炸弹类攻击，生产环境应把每次执行放进独立 OS 进程，并设置
// RLIMIT_AS 或内存 cgroup，而不是把进程内字段当作已实现的内存上限。
type Engine struct {
	// Timeout 是单次执行上限。小于等于 0 会回退为 defaultTimeout，
	// 并且永远不会被解释为“不限制”。
	Timeout time.Duration
	// MaxCallStack 是 goja 函数调用栈上限。小于等于 0 会回退为
	// defaultMaxCallStack。
	MaxCallStack int
}

// New 创建默认配置的引擎。超时与调用栈上限始终开启。
func New() *Engine {
	return &Engine{Timeout: defaultTimeout, MaxCallStack: defaultMaxCallStack}
}

// Name 实现 runtime.Engine。
func (e *Engine) Name() string { return "goja/es" }

// effectiveTimeout 返回实际生效的单次执行上限。Timeout <= 0 一律回退默认值，
// 超出 maxTimeout 一律收敛到 maxTimeout，因此不存在「关闭超时」的配置。
func (e *Engine) effectiveTimeout() time.Duration {
	t := e.Timeout
	if t <= 0 {
		t = defaultTimeout
	}
	if t > maxTimeout {
		t = maxTimeout
	}
	return t
}

// Execute 实现 runtime.Engine。
//
// 安全措施：
//   - 不注入 require / process / fetch 等宿主能力
//   - 只暴露 hostCall / hostLog / hostNow 三个受控入口
//   - hostCall 使用窄类型转换，禁止 goja Value.Export() 把任意宿主值带出
//   - 超时通过 goja.Interrupt 强制中断；ctx 取消同样中断
//   - 正则回溯跑在 regexp2 原生代码里，vm.Interrupt 无法打断；执行期把
//     本次 deadline 写入 regexp2.DefaultMatchTimeout（execMu 串行化），使每个
//     正则的 MatchTimeout 都受本次执行上限约束，而不是共享一个包级默认值
//   - panic 会被 recover 并转换为 ErrEngineFailure，宿主不崩溃
func (e *Engine) Execute(ctx context.Context, source []byte, host runtime.HostBridge) (err error) {
	if host == nil {
		return fmt.Errorf("%w: nil host", runtime.ErrNoHost)
	}
	if len(source) > runtime.MaxSourceBytes {
		return fmt.Errorf("%w: %d bytes", runtime.ErrSourceTooLarge, len(source))
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return executionContextError(ctxErr)
	}

	// Admit before constructing the VM so a request that expires while queued
	// never enters the engine.  The second check closes the race between the
	// channel receive and a deadline expiring at the same instant.
	select {
	case <-ctx.Done():
		return executionContextError(ctx.Err())
	case <-execMu:
	}
	defer func() { execMu <- struct{}{} }()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return executionContextError(ctxErr)
	}

	// Compute both the engine limit and the regexp limit only after admission.
	// Otherwise a queued execution would reuse a timeout measured before it
	// waited for the previous script.
	timeout := e.effectiveTimeout()
	if dl, ok := ctx.Deadline(); ok {
		remain := time.Until(dl)
		if remain <= 0 {
			return executionContextError(context.DeadlineExceeded)
		}
		if remain < timeout {
			timeout = remain
		}
	}
	stack := e.MaxCallStack
	if stack <= 0 {
		stack = defaultMaxCallStack
	}

	vm := goja.New()
	vm.SetMaxCallStackSize(stack)

	// Execute 返回后调用 ClearInterrupt，避免中断标记残留并便于 GC 回收。
	defer func() {
		vm.ClearInterrupt()
	}()

	// 宿主崩溃兜底：脚本触发的任何 panic 都变成拒绝执行。
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: panic: %v", runtime.ErrEngineFailure, r)
		}
	}()

	if err := vm.Set("hostCall", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 {
			panic(vm.NewGoError(runtime.ErrUnknownCapability))
		}
		name := call.Argument(0).String()
		if len(name) > runtime.MaxHostStringBytes {
			panic(vm.NewGoError(runtime.ErrHostArgLimit))
		}
		if name == "" {
			panic(vm.NewGoError(runtime.ErrUnknownCapability))
		}
		args, err := jsArgsToValues(call.Arguments[1:])
		if err != nil {
			panic(vm.NewGoError(err))
		}
		res, err := host.Call(name, args)
		if err != nil {
			panic(vm.NewGoError(err))
		}
		return valueToGoja(vm, res)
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
		host.Log(sanitizeLog(level, 32), sanitizeLog(msg, runtime.MaxLogBytes))
		return goja.Undefined()
	}); err != nil {
		return err
	}

	if err := vm.Set("hostNow", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(host.Now().UnixMilli())
	}); err != nil {
		return err
	}

	for _, name := range []string{"require", "process", "global", "module", "fetch"} {
		_ = vm.Set(name, goja.Undefined())
	}

	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, func() {
			vm.Interrupt(fmt.Sprintf("execution timeout after %s", timeout))
		})
		defer timer.Stop()
	}

	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			vm.Interrupt("context cancelled")
		case <-stop:
		}
	}()
	defer close(stop)

	// regexp2 在正则编译期（RunString 内）读取包级 DefaultMatchTimeout，正
	// 则回溯本身跑在原生代码里、vm.Interrupt 无法打断。串行化执行并在本次
	// 执行期间把剩余 deadline 设进去，正则超时才能跟随每次执行，而不是共享
	// 一个全局默认值。defer 保证 panic/提前返回都会恢复。
	prevRegexpTimeout := regexp2.DefaultMatchTimeout
	regexp2.DefaultMatchTimeout = timeout
	defer func() {
		regexp2.DefaultMatchTimeout = prevRegexpTimeout
	}()

	_, runErr := vm.RunString(string(source))
	if runErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("%w: %v", runtime.ErrEngineFailure, ctxErr)
		}
		return fmt.Errorf("%w: %v", runtime.ErrEngineFailure, runErr)
	}
	return nil
}

func executionContextError(err error) error {
	if err == nil {
		err = context.DeadlineExceeded
	}
	return fmt.Errorf("%w: %w", runtime.ErrEngineFailure, err)
}

func jsArgsToValues(args []goja.Value) ([]runtime.Value, error) {
	if len(args) > runtime.MaxHostArgs {
		return nil, runtime.ErrHostArgLimit
	}
	out := make([]runtime.Value, 0, len(args))
	for _, v := range args {
		if v == nil || goja.IsNull(v) || goja.IsUndefined(v) {
			out = append(out, runtime.Null())
			continue
		}
		t := v.ExportType()
		switch t.Kind() {
		case reflect.String:
			s := v.String()
			if len(s) > runtime.MaxHostStringBytes {
				return nil, runtime.ErrHostArgLimit
			}
			out = append(out, runtime.String(s))
		case reflect.Bool:
			out = append(out, runtime.Bool(v.ToBoolean()))
		case reflect.Int64, reflect.Float64:
			out = append(out, runtime.Int(v.ToInteger()))
		default:
			return nil, fmt.Errorf("%w: %s", runtime.ErrHostArgType, t.Kind())
		}
	}
	return out, nil
}

func valueToGoja(vm *goja.Runtime, v runtime.Value) goja.Value {
	switch v.Kind {
	case runtime.KindString:
		return vm.ToValue(v.Str)
	case runtime.KindInt:
		return vm.ToValue(v.Int)
	case runtime.KindBool:
		return vm.ToValue(v.Bool)
	default:
		return goja.Null()
	}
}

func sanitizeLog(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

var _ runtime.Engine = (*Engine)(nil)
