package b1

import (
	"bytes"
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

func TestProgramRoundTrip(t *testing.T) {
	p := &Program{
		Version: 1,
		Code:    []byte{opNoop, opWrite, opCall, opNoop},
		Noise:   []byte{0x00, 0x01, 0x02},
		Table:   []uint32{1, 2},
	}
	raw := p.Serialize()
	back, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.Code, p.Code) || len(back.Table) != 2 {
		t.Fatal("roundtrip mismatch")
	}
}

func TestParseRejectsBadMagic(t *testing.T) {
	if _, err := Parse([]byte{0x00, 0x00, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err != ErrBadFormat {
		t.Fatalf("expected ErrBadFormat, got %v", err)
	}
}

func TestRunExecutesTableOrder(t *testing.T) {
	p := &Program{
		Version: 1,
		Code:    []byte{opNoop, opWrite, opCall, opNoop},
		Table:   []uint32{1, 2},
	}
	env := &testEnv{}
	if err := New().Run(context.Background(), p.Serialize(), env); err != nil {
		t.Fatal(err)
	}
	if len(env.writes) != 1 {
		t.Fatalf("expected 1 write, got %d", len(env.writes))
	}
	if len(env.calls) != 1 || env.calls[0] != "builtin" {
		t.Fatalf("expected builtin call, got %v", env.calls)
	}
}

func TestRunRejectsUnknownOpcode(t *testing.T) {
	p := &Program{Version: 1, Code: []byte{0xFF}, Table: []uint32{0}}
	if err := New().Run(context.Background(), p.Serialize(), &testEnv{}); err == nil {
		t.Fatal("unknown opcode must be rejected")
	}
}

func TestRunRespectsContextCancel(t *testing.T) {
	p := &Program{
		Version: 1,
		Code:    bytes.Repeat([]byte{opNoop}, 100),
		Table:   make([]uint32, 100),
	}
	for i := range p.Table {
		p.Table[i] = uint32(i)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := New().Run(ctx, p.Serialize(), &testEnv{}); err == nil {
		t.Fatal("cancelled context must abort")
	}
}

func TestMagicNotPlaintext(t *testing.T) {
	// magic 不应是可读字符串，降低被直接搜索到的概率
	if magic[0] >= 0x20 && magic[0] < 0x7F && magic[1] >= 0x20 && magic[1] < 0x7F {
		t.Fatal("magic should not be printable ascii")
	}
}

func TestVMSatisfiesInterface(t *testing.T) {
	var _ protect.VM = New()
}
