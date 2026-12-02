package js

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/runtime"
	"github.com/dlclark/regexp2"
)

type logCapture struct {
	mu   sync.Mutex
	logs []string
}

func (c *logCapture) add(level, msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logs = append(c.logs, level+"\x00"+msg)
}

func newTestBridge() (*runtime.Bridge, *logCapture) {
	c := &logCapture{}
	b := runtime.NewBridge(c.add, func() time.Time { return time.Unix(0, 0) })
	b.Register("echo", func(args []runtime.Value) (runtime.Value, error) {
		if len(args) == 0 {
			return runtime.Null(), nil
		}
		return args[0], nil
	})
	b.Register("sum", func(args []runtime.Value) (runtime.Value, error) {
		var total int64
		for _, a := range args {
			if a.Kind != runtime.KindInt {
				return runtime.Value{}, runtime.ErrHostArgType
			}
			total += a.Int
		}
		return runtime.Int(total), nil
	})
	return b, c
}

func TestDeadLoopInterrupted(t *testing.T) {
	eng := New()
	eng.Timeout = 20 * time.Millisecond
	b, _ := newTestBridge()

	start := time.Now()
	err := eng.Execute(context.Background(), []byte(`while(true){}`), b)
	if err == nil {
		t.Fatal("dead loop must be interrupted")
	}
	if !errors.Is(err, runtime.ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("interrupt took too long: %v", elapsed)
	}
}

func TestTimeoutFallback(t *testing.T) {
	if got := (&Engine{}).effectiveTimeout(); got != defaultTimeout {
		t.Fatalf("zero Timeout: got %v, want default %v", got, defaultTimeout)
	}
	if got := (&Engine{Timeout: -time.Second}).effectiveTimeout(); got != defaultTimeout {
		t.Fatalf("negative Timeout: got %v, want default %v", got, defaultTimeout)
	}
	if got := (&Engine{Timeout: time.Hour}).effectiveTimeout(); got != maxTimeout {
		t.Fatalf("oversized Timeout: got %v, want max %v", got, maxTimeout)
	}
	if got := New().effectiveTimeout(); got != defaultTimeout {
		t.Fatalf("New(): got %v, want default %v", got, defaultTimeout)
	}
}

func TestRegexp2DefaultTimeoutConfigured(t *testing.T) {
	if regexp2.DefaultMatchTimeout != defaultRegexpTimeout {
		t.Fatalf("regexp2 default timeout: got %v, want %v", regexp2.DefaultMatchTimeout, defaultRegexpTimeout)
	}
}

func TestCatastrophicRegexRespectsExecutionTimeout(t *testing.T) {
	eng := New()
	eng.Timeout = 20 * time.Millisecond
	b, _ := newTestBridge()
	// 前瞻 (?=a) 迫使 goja 落到 regexp2 的回溯后端；(a+)+$ 对「一串 a 加一个
	// 不匹配字符」是灾难性回溯。修复前这段原生回溯不受 Engine.Timeout 约束，
	// 会跑满完整回溯（数百毫秒）才返回；修复后正则的 MatchTimeout 跟随本次
	// 执行 deadline，必须在该量级返回。
	src := `/(?=a)(a+)+$/.exec("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!");`
	start := time.Now()
	_ = eng.Execute(context.Background(), []byte(src), b)
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("catastrophic regex not bounded by per-execution timeout: %v", elapsed)
	}
}

func TestQueuedExecutionHonorsContextDeadline(t *testing.T) {
	eng := New()
	eng.Timeout = 2 * time.Second
	b, _ := newTestBridge()

	entered := make(chan struct{})
	b.Register("block", func(args []runtime.Value) (runtime.Value, error) {
		close(entered)
		time.Sleep(200 * time.Millisecond)
		return runtime.Null(), nil
	})

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- eng.Execute(context.Background(), []byte(`hostCall("block");`), b)
	}()

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("long execution did not enter engine")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := eng.Execute(ctx, []byte(`hostCall("echo", "queued");`), b)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued execution should return deadline error, got %v", err)
	}
	if elapsed > 120*time.Millisecond {
		t.Fatalf("queued execution waited for long predecessor: %v", elapsed)
	}
	if firstErr := <-firstDone; firstErr != nil {
		t.Fatalf("long execution failed: %v", firstErr)
	}
}

func TestPanicScriptDoesNotCrashHost(t *testing.T) {
	eng := New()
	b, _ := newTestBridge()
	if err := eng.Execute(context.Background(), []byte(`null.x`), b); !errors.Is(err, runtime.ErrEngineFailure) {
		t.Fatalf("script panic should be wrapped, got %v", err)
	}
}

func TestUnauthorizedHostCallRejected(t *testing.T) {
	eng := New()
	b, _ := newTestBridge()
	err := eng.Execute(context.Background(), []byte(`hostCall("no_such_cap");`), b)
	if err == nil {
		t.Fatal("unauthorized host call must fail")
	}
	if !errors.Is(err, runtime.ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
}

func TestHostArgsTypeBounded(t *testing.T) {
	eng := New()
	b, _ := newTestBridge()
	// Object argument is not in the narrow string/int/bool/null whitelist.
	err := eng.Execute(context.Background(), []byte(`hostCall("echo", {a: 1});`), b)
	if err == nil {
		t.Fatal("object host argument must be rejected")
	}
	if !errors.Is(err, runtime.ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
}

func TestHostArgsCountBounded(t *testing.T) {
	eng := New()
	b, _ := newTestBridge()
	args := make([]string, runtime.MaxHostArgs+1)
	for i := range args {
		args[i] = "1"
	}
	script := `hostCall("sum", ` + strings.Join(args, ",") + `);`
	err := eng.Execute(context.Background(), []byte(script), b)
	if err == nil {
		t.Fatal("too many host args must be rejected")
	}
}

func TestLogSanitizedAndTruncated(t *testing.T) {
	eng := New()
	b, c := newTestBridge()
	long := strings.Repeat("x", runtime.MaxLogBytes+100)
	if err := eng.Execute(context.Background(), []byte(`hostLog("info", "a\nb\t"+`+strJS(long)+`);`), b); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.logs) != 1 {
		t.Fatalf("want 1 log, got %d", len(c.logs))
	}
	msg := strings.SplitN(c.logs[0], "\x00", 2)[1]
	if strings.ContainsAny(msg, "\n\t\r") {
		t.Fatalf("log message contains control chars: %q", msg)
	}
	if len(msg) > runtime.MaxLogBytes {
		t.Fatalf("log message not truncated: %d", len(msg))
	}
}

func TestStackOverflowControlled(t *testing.T) {
	eng := New()
	eng.MaxCallStack = 64
	b, _ := newTestBridge()
	err := eng.Execute(context.Background(), []byte(`function f(){f()} f();`), b)
	if err == nil {
		t.Fatal("stack overflow should be controlled")
	}
	if !errors.Is(err, runtime.ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
}

func TestLargeSourceRejected(t *testing.T) {
	eng := New()
	b, _ := newTestBridge()
	err := eng.Execute(context.Background(), make([]byte, runtime.MaxSourceBytes+1), b)
	if !errors.Is(err, runtime.ErrSourceTooLarge) {
		t.Fatalf("want ErrSourceTooLarge, got %v", err)
	}
}

func TestConcurrentExecution(t *testing.T) {
	eng := New()
	b, _ := newTestBridge()
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- eng.Execute(context.Background(), []byte(`hostCall("echo", "x");`), b)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent execution failed: %v", err)
		}
	}
}

func strJS(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r == '"' || r == '\\' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}
