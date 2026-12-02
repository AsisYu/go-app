// Package b2 是 B 维度的第 2 档：控制流平坦化。
//
// SECURITY: b2 is an obfuscation layer, not a security or trust boundary.
// It must not be used to authorize or authenticate execution; those decisions
// belong to envelope/v2.
//
// 与 b1 的区别：b1 只打乱指令顺序，b2 把控制流改写成状态机。
//
// 原理：
//
//	原始:  A → B → C → D
//	平坦化:
//	  state = 0
//	  for {
//	    switch state {
//	    case 0: A; state = k1
//	    case k1: B; state = k2
//	    ...
//	    case END: return
//	    }
//	  }
//
// 效果：静态看是一堆互不相连的 case，看不出原本的执行顺序。
// 配合不透明谓词（永远为真的条件）进一步增加分析成本。
//
// 局限：这是混淆，不是加密。有经验的逆向者仍可还原。
// 它的定位是「拖时间」，不能替代 A。
package b2

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/AsisYu/go-app/pkg/protect"
)

// ErrBadFormat 表示字节码格式错误。
var ErrBadFormat = errors.New("b2: bad bytecode format")

// State 是状态机的一个分支。
type State struct {
	// ID 是状态标识。打包期随机生成，无规律。
	ID uint32
	// Ops 是该状态下执行的指令。
	Ops []Op
	// Next 是执行完后的下一个状态。0 表示结束。
	Next uint32
	// Opaque 是不透明谓词的种子：恒真条件由它导出。
	// 逆向者必须实际求值才能确定走向。
	Opaque uint32
}

// Op 是指令。b2 的指令集比 b1 大，但仍刻意保持小。
type Op struct {
	Code byte
	Arg  int64
	ArgS string
}

// 指令集。
const (
	OpNoop  byte = 0x10
	OpWrite byte = 0x20
	OpCall  byte = 0x30
	OpLoad  byte = 0x40
	OpStore byte = 0x41
	OpAdd   byte = 0x50
	OpJmpIf byte = 0x60
)

// Program 是 b2 的字节码。
type Program struct {
	Version byte
	States  []State
	Entry   uint32
}

var magic = [2]byte{0x8C, 0x51}

// Serialize 输出字节码。
//
// 布局：magic(2) ver(1) count(4) entry(4) [state...]
// 每个 state: id(4) next(4) opaque(4) opLen(4) [op...]
// 每个 op:    code(1) argLen(1) arg
func (p *Program) Serialize() []byte {
	out := make([]byte, 0, 64+len(p.States)*32)
	out = append(out, magic[0], magic[1], p.Version)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(p.States)))
	out = binary.LittleEndian.AppendUint32(out, p.Entry)

	for _, s := range p.States {
		out = binary.LittleEndian.AppendUint32(out, s.ID)
		out = binary.LittleEndian.AppendUint32(out, s.Next)
		out = binary.LittleEndian.AppendUint32(out, s.Opaque)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(s.Ops)))
		for _, op := range s.Ops {
			out = append(out, op.Code)
			switch op.Code {
			case OpLoad, OpStore, OpAdd, OpJmpIf:
				out = append(out, 8)
				out = binary.LittleEndian.AppendUint64(out, uint64(op.Arg))
			case OpCall:
				b := []byte(op.ArgS)
				out = append(out, byte(len(b)))
				out = append(out, b...)
			default:
				out = append(out, 0)
			}
		}
	}
	return out
}

// Parse 解析字节码。
func Parse(raw []byte) (*Program, error) {
	if len(raw) < 11 {
		return nil, ErrBadFormat
	}
	if raw[0] != magic[0] || raw[1] != magic[1] {
		return nil, ErrBadFormat
	}
	p := &Program{Version: raw[2]}
	count := binary.LittleEndian.Uint32(raw[3:7])
	p.Entry = binary.LittleEndian.Uint32(raw[7:11])
	off := 11

	p.States = make([]State, 0, count)
	for i := uint32(0); i < count; i++ {
		if off+16 > len(raw) {
			return nil, ErrBadFormat
		}
		s := State{
			ID:     binary.LittleEndian.Uint32(raw[off:]),
			Next:   binary.LittleEndian.Uint32(raw[off+4:]),
			Opaque: binary.LittleEndian.Uint32(raw[off+8:]),
		}
		opLen := binary.LittleEndian.Uint32(raw[off+12:])
		off += 16
		for j := uint32(0); j < opLen; j++ {
			if off+2 > len(raw) {
				return nil, ErrBadFormat
			}
			op := Op{Code: raw[off]}
			n := int(raw[off+1])
			off += 2
			if off+n > len(raw) {
				return nil, ErrBadFormat
			}
			payload := raw[off : off+n]
			off += n
			switch op.Code {
			case OpLoad, OpStore, OpAdd, OpJmpIf:
				if n != 8 {
					return nil, ErrBadFormat
				}
				op.Arg = int64(binary.LittleEndian.Uint64(payload))
			case OpCall:
				op.ArgS = string(payload)
			}
			s.Ops = append(s.Ops, op)
		}
		p.States = append(p.States, s)
	}
	return p, nil
}

// Digest 返回摘要。
func (p *Program) Digest() [32]byte {
	return sha256.Sum256(p.Serialize())
}

// VM 实现 protect.VM。
type VM struct{}

// New 创建 b2 虚拟机。
func New() *VM { return &VM{} }

// Name 实现 protect.VM。
func (v *VM) Name() string { return "nvvm-v1/b2" }

// Run 执行状态机。
func (v *VM) Run(ctx context.Context, code []byte, env protect.Environment) error {
	p, err := Parse(code)
	if err != nil {
		return err
	}
	if p.Version != 1 {
		return fmt.Errorf("%w: version %d", protect.ErrVMUnsupported, p.Version)
	}

	byID := make(map[uint32]*State, len(p.States))
	for i := range p.States {
		byID[p.States[i].ID] = &p.States[i]
	}

	regs := make(map[int64]int64, 8)
	stateID := p.Entry
	// 限制最大步数，防止恶意字节码死循环
	const maxSteps = 1 << 20
	for step := 0; step < maxSteps; step++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		st, ok := byID[stateID]
		if !ok {
			return ErrBadFormat
		}

		// 不透明谓词：恒为真，但需要实际计算才能确定
		// 分析者静态看不出来，只能执行或完整符号执行
		if !opaqueTrue(st.Opaque) {
			return fmt.Errorf("%w: opaque predicate failed", protect.ErrVMUnsupported)
		}

		for _, op := range st.Ops {
			if err := execOp(op, env, regs); err != nil {
				return err
			}
		}
		if st.Next == 0 {
			return nil
		}
		stateID = st.Next
	}
	return fmt.Errorf("%w: step limit exceeded", protect.ErrVMUnsupported)
}

// opaqueTrue 是恒真条件。
//
// 数学依据：对任意整数 x，x(x+1) 必为偶数（两连续整数必有一个偶数）。
// 取其高位掩码再比较，等价于判断该乘积的奇偶性，恒为 0。
//
// 逆向者静态看只能看到一个带乘法的位运算，必须实际求值才能确定走向；
// 而求值后恒为真，不影响控制流。
func opaqueTrue(x uint32) bool {
	xx := uint64(x)
	prod := xx * (xx + 1) // 恒偶数
	_ = prod & 0xFFFFFFFF // 截断到 32 位，模拟真实寄存器宽度
	return prod&1 == 0    // 恒真
}

func execOp(op Op, env protect.Environment, regs map[int64]int64) error {
	switch op.Code {
	case OpNoop:
		return nil
	case OpWrite:
		return env.Write([]byte{OpWrite})
	case OpCall:
		_, err := env.Call(op.ArgS, nil)
		return err
	case OpLoad:
		regs[op.Arg] = op.Arg
		return nil
	case OpStore:
		_, ok := regs[op.Arg]
		if !ok {
			regs[op.Arg] = 0
		}
		return nil
	case OpAdd:
		regs[op.Arg]++
		return nil
	case OpJmpIf:
		// 条件跳转：这里简化为恒真，真实指令集会有比较
		return nil
	}
	return fmt.Errorf("%w: opcode 0x%02x", protect.ErrVMUnsupported, op.Code)
}

var _ protect.VM = (*VM)(nil)
