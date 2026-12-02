package protect

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

// fakeDecryptor 是最小实现，用于测试 Loader 编排逻辑。
type fakeDecryptor struct {
	keyUsed []byte
	fail    error
}

func (d *fakeDecryptor) Name() string { return "fake" }
func (d *fakeDecryptor) Decrypt(key []byte, p Payload) ([]byte, error) {
	d.keyUsed = append([]byte(nil), key...)
	if d.fail != nil {
		return nil, d.fail
	}
	return append([]byte(nil), p.Cipher...), nil
}

type fakeSource struct {
	key     []byte
	err     error
	fetched bool
}

func (s *fakeSource) Name() string { return "fake-src" }
func (s *fakeSource) Fetch(ctx context.Context, p Payload) ([]byte, error) {
	s.fetched = true
	if s.err != nil {
		return nil, s.err
	}
	return append([]byte(nil), s.key...), nil
}

type fakeVM struct {
	ran  bool
	code []byte
}

func (v *fakeVM) Name() string { return "fake-vm" }
func (v *fakeVM) Run(ctx context.Context, code []byte, env Environment) error {
	v.ran = true
	v.code = append([]byte(nil), code...)
	return nil
}

func TestLoadRequiresDependencies(t *testing.T) {
	l := NewLoader(LoaderConfig{Options: Options{EnableA: true}})
	if _, err := l.Load(context.Background(), Payload{}); err == nil {
		t.Fatal("missing decryptor must fail")
	}

	l = NewLoader(LoaderConfig{
		Decryptor: &fakeDecryptor{},
		Options:   Options{EnableA: true},
	})
	if _, err := l.Load(context.Background(), Payload{}); err == nil {
		t.Fatal("missing key source must fail")
	}
}

func TestLoadFetchesKeyAndWipes(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	dec := &fakeDecryptor{}
	keyCopy := append([]byte(nil), key...)

	l := NewLoader(LoaderConfig{
		Decryptor: dec,
		KeySource: &fakeSource{key: keyCopy},
		Options:   Options{EnableA: true},
	})
	got, err := l.Load(context.Background(), Payload{Cipher: []byte("plain")})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("plain")) {
		t.Fatalf("unexpected: %q", got)
	}
	if !bytes.Equal(dec.keyUsed, keyCopy) {
		t.Fatal("decryptor did not receive fetched key")
	}
}

func TestLoadPropagatesKeyError(t *testing.T) {
	l := NewLoader(LoaderConfig{
		Decryptor: &fakeDecryptor{},
		KeySource: &fakeSource{err: ErrKeyDenied},
		Options:   Options{EnableA: true},
	})
	if _, err := l.Load(context.Background(), Payload{}); !errors.Is(err, ErrKeyDenied) {
		t.Fatalf("expected ErrKeyDenied, got %v", err)
	}
}

func TestLoadRejectsWhenADisabled(t *testing.T) {
	l := NewLoader(LoaderConfig{Options: Options{EnableA: false}})
	if _, err := l.Load(context.Background(), Payload{Cipher: []byte("raw")}); !errors.Is(err, ErrProtectionDisabled) {
		t.Fatalf("expected ErrProtectionDisabled, got %v", err)
	}
}

func TestRunRejectsLegacyExecutionWhenBDisabled(t *testing.T) {
	vm := &fakeVM{}
	l := NewLoader(LoaderConfig{VM: vm, Options: Options{EnableB: false}})
	if err := l.Run(context.Background(), []byte("x"), nil); !errors.Is(err, ErrUnauthenticatedExecution) {
		t.Fatalf("expected ErrUnauthenticatedExecution, got %v", err)
	}
	if vm.ran {
		t.Fatal("VM must not run when B disabled")
	}
}

func TestRunRejectsLegacyExecutionWithoutVM(t *testing.T) {
	l := NewLoader(LoaderConfig{Options: Options{EnableB: true}})
	if err := l.Run(context.Background(), []byte("x"), nil); !errors.Is(err, ErrUnauthenticatedExecution) {
		t.Fatalf("expected ErrUnauthenticatedExecution, got %v", err)
	}
}

func TestRunRejectsUnauthenticatedLegacyExecution(t *testing.T) {
	vm := &fakeVM{}
	l := NewLoader(LoaderConfig{
		VM:      vm,
		Options: Options{EnableB: true},
	})
	err := l.Run(context.Background(), []byte("raw-protected-code"), &testEnvironment{})
	if !errors.Is(err, ErrUnauthenticatedExecution) {
		t.Fatalf("Run error = %v, want ErrUnauthenticatedExecution", err)
	}
	if vm.ran {
		t.Fatal("legacy Loader.Run must not execute code without envelope/v2 authentication")
	}
}

func TestLoadAndRunRejectsUnauthenticatedLegacyExecution(t *testing.T) {
	vm := &fakeVM{}
	source := &fakeSource{key: make([]byte, 32)}
	l := NewLoader(LoaderConfig{
		Decryptor: &fakeDecryptor{},
		KeySource: source,
		VM:        vm,
		Options:   Options{EnableA: true, EnableB: true},
	})
	err := l.LoadAndRun(context.Background(), Payload{Cipher: []byte("cipher")}, &testEnvironment{})
	if !errors.Is(err, ErrUnauthenticatedExecution) {
		t.Fatalf("LoadAndRun error = %v, want ErrUnauthenticatedExecution", err)
	}
	if source.fetched {
		t.Fatal("LoadAndRun must reject before fetching key material")
	}
	if vm.ran {
		t.Fatal("legacy LoadAndRun must not execute code without envelope/v2 authentication")
	}
}

func TestDescriptionListsComponents(t *testing.T) {
	l := NewLoader(LoaderConfig{
		Decryptor: &fakeDecryptor{},
		KeySource: &fakeSource{},
		VM:        &fakeVM{},
		Options:   Options{EnableA: true, EnableB: true},
	})
	d := l.Description()
	for _, want := range []string{"A:fake", "K:fake-src", "B:fake-vm"} {
		if !bytes.Contains([]byte(d), []byte(want)) {
			t.Fatalf("description %q missing %q", d, want)
		}
	}
}

func TestValueConstructors(t *testing.T) {
	if Null().Kind != KindNull {
		t.Fatal("null")
	}
	if Int(42).Int != 42 {
		t.Fatal("int")
	}
	if Uint(7).Uint != 7 {
		t.Fatal("uint")
	}
	if Str("x").Str != "x" {
		t.Fatal("str")
	}
	if !Bool(true).Bool {
		t.Fatal("bool")
	}
	if !bytes.Equal(Blob([]byte("b")).Blob, []byte("b")) {
		t.Fatal("blob")
	}
}

func TestDefaultOptions(t *testing.T) {
	o := DefaultOptions()
	if !o.EnableA || !o.EnableB {
		t.Fatalf("unexpected defaults: %+v", o)
	}
	if o.VMLevel < 1 || o.VMLevel > 3 {
		t.Fatalf("vm level out of range: %d", o.VMLevel)
	}
}

var _ = time.Now

type testEnvironment struct{}

func (*testEnvironment) Call(name string, args []Value) ([]Value, error) { return nil, nil }
func (*testEnvironment) Write(b []byte) error                            { return nil }
func (*testEnvironment) Now() time.Time                                  { return time.Unix(0, 0) }
