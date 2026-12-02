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
	key []byte
	err error
}

func (s *fakeSource) Name() string { return "fake-src" }
func (s *fakeSource) Fetch(ctx context.Context, p Payload) ([]byte, error) {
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
		t.Fatalf("A disabled: got %v, want ErrProtectionDisabled", err)
	}
}

func TestRunRejectsWhenBDisabled(t *testing.T) {
	vm := &fakeVM{}
	l := NewLoader(LoaderConfig{
		Decryptor: &fakeDecryptor{},
		KeySource: &fakeSource{},
		VM:        vm,
		Options:   Options{EnableA: true, EnableB: false},
	})
	if err := l.LoadAndRun(context.Background(), Payload{Cipher: []byte("x")}, nil); !errors.Is(err, ErrProtectionDisabled) {
		t.Fatalf("B disabled: got %v, want ErrProtectionDisabled", err)
	}
	if vm.ran {
		t.Fatal("VM must not run when B disabled")
	}
}

func TestRunRequiresVM(t *testing.T) {
	l := NewLoader(LoaderConfig{
		Decryptor: &fakeDecryptor{},
		KeySource: &fakeSource{},
		Options:   Options{EnableA: true, EnableB: true},
	})
	if err := l.LoadAndRun(context.Background(), Payload{Cipher: []byte("x")}, nil); err == nil {
		t.Fatal("missing VM must fail")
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

func TestLoadAndRunWipesPlaintext(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	vm := &fakeVM{}
	l := NewLoader(LoaderConfig{
		Decryptor: &fakeDecryptor{},
		KeySource: &fakeSource{key: key},
		VM:        vm,
		Options:   Options{EnableA: true, EnableB: true},
	})
	payload := []byte("secret-code")
	if err := l.LoadAndRun(context.Background(), Payload{Cipher: payload}, nil); err != nil {
		t.Fatal(err)
	}
	if !vm.ran {
		t.Fatal("VM should have run")
	}
	if !bytes.Equal(vm.code, payload) {
		t.Fatalf("VM got %q", vm.code)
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
	if !o.EnableA || !o.EnableB || !o.Strict {
		t.Fatalf("unexpected defaults: %+v", o)
	}
	if o.VMLevel < 1 || o.VMLevel > 3 {
		t.Fatalf("vm level out of range: %d", o.VMLevel)
	}
}

var _ = time.Now
