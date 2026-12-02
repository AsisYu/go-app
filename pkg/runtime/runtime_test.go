package runtime

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	envelopev2 "github.com/AsisYu/go-app/pkg/envelope/v2"
)

type fakeEngine struct {
	ran    bool
	source []byte
	err    error
}

func (e *fakeEngine) Name() string { return "fake" }
func (e *fakeEngine) Execute(ctx context.Context, src []byte, h HostBridge) error {
	e.ran = true
	e.source = append([]byte(nil), src...)
	return e.err
}

type fakeHost struct {
	logs []string
}

func (h *fakeHost) Call(name string, args []Value) (Value, error) { return Null(), nil }
func (h *fakeHost) Log(level, msg string)                         { h.logs = append(h.logs, msg) }
func (h *fakeHost) Now() time.Time                                { return time.Unix(0, 0) }

func verified(kind string, plain []byte) envelopev2.VerifiedPayload {
	return envelopev2.VerifiedPayload{
		Plaintext: append([]byte(nil), plain...),
		Header:    envelopev2.Context{PayloadKind: kind},
	}
}

func TestExecuteRequiresEngineAndHost(t *testing.T) {
	if err := New(Config{}).Execute(context.Background(), verified("script", []byte("x"))); !errors.Is(err, ErrNoEngine) {
		t.Fatalf("want ErrNoEngine, got %v", err)
	}
	if err := New(Config{Engine: &fakeEngine{}}).Execute(context.Background(), verified("script", []byte("x"))); !errors.Is(err, ErrNoHost) {
		t.Fatalf("want ErrNoHost, got %v", err)
	}
}

func TestExecuteRunsScriptAndWipesPlaintext(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})
	src := []byte("hello script")
	p := verified("script", src)
	if err := l.Execute(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if !eng.ran {
		t.Fatal("engine should run")
	}
	if !bytes.Equal(eng.source, []byte("hello script")) {
		t.Fatalf("engine got %q", eng.source)
	}
	for _, b := range p.Plaintext {
		if b != 0 {
			t.Fatal("plaintext must be wiped after Execute")
		}
	}
}

func TestConfigRulesDoNotRunEngine(t *testing.T) {
	for _, kind := range []string{"config", "rules"} {
		t.Run(kind, func(t *testing.T) {
			eng := &fakeEngine{}
			host := &fakeHost{}
			l := New(Config{Engine: eng, Host: host})
			p := verified(kind, []byte(`{"k":"v"}`))
			if err := l.Execute(context.Background(), p); err != nil {
				t.Fatalf("valid %s payload should parse: %v", kind, err)
			}
			if eng.ran {
				t.Fatalf("%s payload must not enter engine", kind)
			}
		})
	}
}

func TestConfigInvalidJSONRejected(t *testing.T) {
	eng := &fakeEngine{}
	host := &fakeHost{}
	l := New(Config{Engine: eng, Host: host})
	if err := l.Execute(context.Background(), verified("config", []byte("not json"))); err == nil {
		t.Fatal("invalid config should be rejected")
	}
	if eng.ran {
		t.Fatal("engine must not run for invalid config")
	}
}

func TestUnknownPayloadKindRejected(t *testing.T) {
	eng := &fakeEngine{}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	if err := l.Execute(context.Background(), verified("wasm", []byte("x"))); !errors.Is(err, ErrPayloadKind) {
		t.Fatalf("want ErrPayloadKind, got %v", err)
	}
	if eng.ran {
		t.Fatal("engine must not run for unknown kind")
	}
}

func TestSourceTooLargeRejected(t *testing.T) {
	eng := &fakeEngine{}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	if err := l.Execute(context.Background(), verified("script", make([]byte, MaxSourceBytes+1))); !errors.Is(err, ErrSourceTooLarge) {
		t.Fatalf("want ErrSourceTooLarge, got %v", err)
	}
	if eng.ran {
		t.Fatal("engine must not run for oversized source")
	}
}

func TestEngineFailureWrapped(t *testing.T) {
	eng := &fakeEngine{err: errors.New("boom")}
	l := New(Config{Engine: eng, Host: &fakeHost{}})
	if err := l.Execute(context.Background(), verified("script", []byte("x"))); !errors.Is(err, ErrEngineFailure) {
		t.Fatalf("want ErrEngineFailure, got %v", err)
	}
}

func TestBridgeDefaultDeny(t *testing.T) {
	b := NewBridge(nil, nil)
	if _, err := b.Call("any", nil); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("want ErrUnknownCapability, got %v", err)
	}
}

func TestBridgeTypedWhitelistAndBounds(t *testing.T) {
	b := NewBridge(nil, nil)
	called := false
	b.Register("ok", func(args []Value) (Value, error) {
		called = true
		return String("fine"), nil
	})
	if _, err := b.Call("ok", []Value{String("x")}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("capability should be called")
	}
	if _, err := b.Call("missing", nil); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("want ErrUnknownCapability, got %v", err)
	}

	tooMany := make([]Value, MaxHostArgs+1)
	if _, err := b.Call("ok", tooMany); !errors.Is(err, ErrHostArgLimit) {
		t.Fatalf("want ErrHostArgLimit, got %v", err)
	}
	if _, err := b.Call("ok", []Value{{Kind: 99}}); !errors.Is(err, ErrHostArgType) {
		t.Fatalf("want ErrHostArgType, got %v", err)
	}
}
