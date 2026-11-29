package b2

import (
	"context"
	"testing"
	"time"

	"github.com/AsisYu/go-app/pkg/protect"
)

type testEnv struct {
	writes [][]byte
	calls  []string
}

func (e *testEnv) Call(name string, args []protect.Value) ([]protect.Value, error) {
	e.calls = append(e.calls, name)
	return nil, nil
}
func (e *testEnv) Write(b []byte) error {
	e.writes = append(e.writes, append([]byte(nil), b...))
	return nil
}
func (e *testEnv) Now() time.Time { return time.Unix(0, 0) }

func TestSerializeParseRoundTrip(t *testing.T) {
	p := &Program{
		Version: 1,
		Entry:   1,
		States: []State{
			{ID: 1, Next: 2, Opaque: 7, Ops: []Op{{Code: OpNoop}}},
			{ID: 2, Next: 0, Opaque: 9, Ops: []Op{{Code: OpWrite}, {Code: OpCall, ArgS: "fn"}}},
		},
	}
	raw := p.Serialize()
	back, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Entry != 1 || len(back.States) != 2 {
		t.Fatal("roundtrip mismatch")
	}
	if back.States[1].Ops[1].ArgS != "fn" {
		t.Fatal("string arg lost")
	}
}

func TestRunWalksStateMachine(t *testing.T) {
	p := &Program{
		Version: 1,
		Entry:   1,
		States: []State{
			{ID: 1, Next: 2, Opaque: 3, Ops: []Op{{Code: OpNoop}}},
			{ID: 2, Next: 3, Opaque: 5, Ops: []Op{{Code: OpWrite}}},
			{ID: 3, Next: 0, Opaque: 7, Ops: []Op{{Code: OpCall, ArgS: "x"}}},
		},
	}
	env := &testEnv{}
	if err := New().Run(context.Background(), p.Serialize(), env); err != nil {
		t.Fatal(err)
	}
	if len(env.writes) != 1 {
		t.Fatalf("expected 1 write, got %d", len(env.writes))
	}
	if len(env.calls) != 1 || env.calls[0] != "x" {
		t.Fatalf("expected call x, got %v", env.calls)
	}
}

func TestRunRejectsMissingState(t *testing.T) {
	p := &Program{Version: 1, Entry: 99, States: []State{{ID: 1}}}
	if err := New().Run(context.Background(), p.Serialize(), &testEnv{}); err == nil {
		t.Fatal("missing entry state must be rejected")
	}
}

func TestOpaquePredicateAlwaysTrue(t *testing.T) {
	for _, x := range []uint32{0, 1, 2, 3, 100, 65535, 4294967295} {
		if !opaqueTrue(x) {
			t.Fatalf("opaqueTrue(%d) must be true", x)
		}
	}
}

func TestParseRejectsBadMagic(t *testing.T) {
	if _, err := Parse([]byte{0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}); err != ErrBadFormat {
		t.Fatalf("expected ErrBadFormat, got %v", err)
	}
}

func TestVMSatisfiesInterface(t *testing.T) {
	var _ protect.VM = New()
}
