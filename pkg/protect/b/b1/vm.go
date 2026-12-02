// Package b1 是 B 维度的第 1 档：直通执行 + 基础混淆。
//
// SECURITY: b1 is an obfuscation layer, not a security or trust boundary.
// Do not use it as the authenticated execution path; envelope/v2 owns signing,
// binding, replay rejection, and the decision to release plaintext.
//
// 目标：挡住随手逆向（strings / 简单反编译器），但生产成本极低。
//
// 与 b2/b3 的区别：
//
//	b1 不改变代码结构，只做轻量变换：
//	  - 字节码前后拼接噪声段，真实指令由跳转表定位
//	  - 常量表打散，按需重建
//	  - 指令序列做等价替换（如 NOP 填充、寄存器重命名）
//
// 注意：b1 不提供密码学保证。它的价值在于「提高阅读成本」，
// 真正的保护来自 A（码文不在磁盘上）。这是刻意取舍：
// 混淆永远可能被绕过，加密不会。
package b1

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/AsisYu/go-app/pkg/protect"
)

// ErrBadFormat 表示字节码不符合 nvvm-v1 格式。
var ErrBadFormat = errors.New("b1: bad bytecode format")

// magic 刻意不用可识别字符串，降低被直接搜索到的概率。
// 这里用两个字节的变体，且在文件中不连续出现。
var magic = [2]byte{0xA7, 0x3E}

// VM 实现 protect.VM。
type VM struct{}

// New 创建 b1 虚拟机。
func New() *VM { return &VM{} }

// Name 实现 protect.VM。
func (v *VM) Name() string { return "nvvm-v1/b1" }

// Program 是 b1 的字节码结构。
//
// 布局：
//
//	magic(2) | ver(1) | flags(1) | codeLen(4) | nodeLen(4) | code | noise | table
//
// code  真实指令流
// noise 噪声字节，永不被执行
// table 跳转表：每个条目指向 code 中的一条指令偏移
type Program struct {
	Version byte
	Flags   byte
	Code    []byte
	Noise   []byte
	Table   []uint32
}

// Parse 解析字节码。
func Parse(raw []byte) (*Program, error) {
	if len(raw) < 12 {
		return nil, ErrBadFormat
	}
	if raw[0] != magic[0] || raw[1] != magic[1] {
		return nil, ErrBadFormat
	}
	p := &Program{Version: raw[2], Flags: raw[3]}
	codeLen := binary.LittleEndian.Uint32(raw[4:8])
	nodeLen := binary.LittleEndian.Uint32(raw[8:12])
	off := 12
	end := off + int(codeLen)
	if end > len(raw) {
		return nil, ErrBadFormat
	}
	p.Code = raw[off:end]
	off = end
	end = off + int(nodeLen)
	if end > len(raw) {
		return nil, ErrBadFormat
	}
	p.Noise = raw[off:end]
	off = end

	// 剩余部分是跳转表：4 字节条目
	rest := raw[off:]
	if len(rest)%4 != 0 {
		return nil, ErrBadFormat
	}
	p.Table = make([]uint32, len(rest)/4)
	for i := range p.Table {
		p.Table[i] = binary.LittleEndian.Uint32(rest[i*4:])
	}
	return p, nil
}

// Serialize 输出字节码。
func (p *Program) Serialize() []byte {
	out := make([]byte, 0, 12+len(p.Code)+len(p.Noise)+len(p.Table)*4)
	out = append(out, magic[0], magic[1], p.Version, p.Flags)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(p.Code)))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(p.Noise)))
	out = append(out, p.Code...)
	out = append(out, p.Noise...)
	for _, v := range p.Table {
		out = binary.LittleEndian.AppendUint32(out, v)
	}
	return out
}

// Digest 返回字节码摘要，用于产物校验。
func (p *Program) Digest() [32]byte {
	return sha256.Sum256(p.Serialize())
}

// Run 实现 protect.VM。
//
// b1 的执行模型：按跳转表逐条取指令。表被扰动（乱序）时，
// 必须按表恢复顺序，这会让静态分析者看到的指令流与实际执行顺序不符。
func (v *VM) Run(ctx context.Context, code []byte, env protect.Environment) error {
	p, err := Parse(code)
	if err != nil {
		return err
	}
	if p.Version != 1 {
		return fmt.Errorf("%w: version %d", protect.ErrVMUnsupported, p.Version)
	}

	// 按 table 指示的顺序执行
	order := tableOrder(p.Table, len(p.Code))
	for _, idx := range order {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if idx >= len(p.Code) {
			return ErrBadFormat
		}
		op := p.Code[idx]
		// b1 的指令集刻意极小：只需演示「被保护逻辑能跑」。
		// b2/b3 会有完整指令集。
		switch op {
		case opNoop:
			// 什么都不做
		case opWrite:
			if err := env.Write([]byte{op}); err != nil {
				return err
			}
		case opCall:
			if _, err := env.Call("builtin", []protect.Value{protect.Int(int64(idx))}); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: opcode 0x%02x", protect.ErrVMUnsupported, op)
		}
	}
	return nil
}

const (
	opNoop  byte = 0x10
	opWrite byte = 0x20
	opCall  byte = 0x30
)

// tableOrder 把跳转表转成执行顺序。
// 表中值若是 0 或越界，视为无效条目并跳过。
func tableOrder(table []uint32, codeLen int) []int {
	out := make([]int, 0, len(table))
	for _, v := range table {
		if int(v) < codeLen {
			out = append(out, int(v))
		}
	}
	return out
}

var _ protect.VM = (*VM)(nil)
