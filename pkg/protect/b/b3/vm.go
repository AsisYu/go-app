// Package b3 是 B 维度的第 3 档：完整指令集虚拟机（预留骨架）。
//
// SECURITY: b3 is an obfuscation layer, not a security or trust boundary.
// A stronger VM changes reverse-engineering cost, not authorization; only a
// verified envelope may decide that protected code is executable.
//
// 这是 A+B 组合里成本最高的一档。完整实现需要：
//
//  1. 指令集设计（栈机 or 寄存器机）
//  2. 上层语言 → 字节码的编译器
//  3. 解释器（本包）
//  4. 指令集版本化与兼容策略
//
// 本文件只搭骨架并定义契约，不做完整实现。原因：
// 完整 VM 是 2-3 个月工程量，且必须与你的实际业务形态匹配
// （脚本语言？DSL？还是通用表达式），现在硬写会写错方向。
//
// 二次开发指引见 README.md 的「实现 b3」章节。
package b3

import (
	"context"
	"errors"
	"fmt"

	"github.com/AsisYu/go-app/pkg/protect"
)

// 错误。
var (
	ErrNotImplemented = errors.New("b3: full VM not implemented yet")
	ErrBadFormat      = errors.New("b3: bad bytecode format")
)

// Opcode 是 b3 指令集的操作码。
//
// 设计原则：
//   - 固定宽度编码（4 字节/指令），便于快速取指
//   - 栈机模型，编译简单，解释器分支预测友好
//   - 保留 0x00-0x1F 给控制流，0x20-0x3F 给算术，0x40+ 给调用与宿主交互
type Opcode byte

const (
	// 控制流
	OpNop      Opcode = 0x00
	OpHalt     Opcode = 0x01
	OpJmp      Opcode = 0x02
	OpJmpIf    Opcode = 0x03
	OpJmpIfNot Opcode = 0x04

	// 栈
	OpPushI64  Opcode = 0x10
	OpPushStr  Opcode = 0x11
	OpPushBlob Opcode = 0x12
	OpPop      Opcode = 0x13
	OpDup      Opcode = 0x14
	OpSwap     Opcode = 0x15

	// 算术与逻辑
	OpAdd Opcode = 0x20
	OpSub Opcode = 0x21
	OpMul Opcode = 0x22
	OpDiv Opcode = 0x23
	OpMod Opcode = 0x24
	OpAnd Opcode = 0x25
	OpOr  Opcode = 0x26
	OpXor Opcode = 0x27
	OpNot Opcode = 0x28
	OpEq  Opcode = 0x29
	OpLt  Opcode = 0x2A
	OpGt  Opcode = 0x2B

	// 宿主交互
	OpCallHost  Opcode = 0x40
	OpWriteHost Opcode = 0x41
	OpNow       Opcode = 0x42
)

// Instr 是一条指令。固定 8 字节：
// opcode(1) | flags(1) | pad(2) | operand(4)
type Instr struct {
	Op      Opcode
	Flags   byte
	Operand uint32
}

// Program 是 b3 字节码。
type Program struct {
	Version    byte
	Opcodes    string // 指令集标识，如 "nvvm-v1"
	Code       []Instr
	ConstPool  []protect.Value
	Entry      uint32
	StackLimit int
}

// VM 是 b3 解释器骨架。
type VM struct {
	// StackLimit 限制栈深度，防止恶意字节码耗尽内存。
	StackLimit int
	// MaxSteps 限制执行步数，防止死循环。
	MaxSteps int
}

// New 创建 b3 虚拟机。
func New() *VM {
	return &VM{StackLimit: 4096, MaxSteps: 1 << 22}
}

// Name 实现 protect.VM。
func (v *VM) Name() string { return "nvvm-v1/b3" }

// Run 实现 protect.VM。
//
// TODO(二次开发)：
//  1. 解析 Program（格式待定，建议固定宽度 + 常量池索引）
//  2. 分配栈（[]protect.Value，容量 StackLimit）
//  3. 主循环：取指 → 解码 → 执行
//  4. OpCallHost 时通过 env.Call 转发到宿主
//  5. 每 N 步检查 ctx.Err()，保证可取消
//
// 性能建议：
//   - 用 switch 而非函数指针表（Go 的 switch 跳转更快）
//   - 栈用预分配切片 + 整数栈顶指针，避免 append 的检查
//   - 常量池用切片直接索引，不做 map 查找
func (v *VM) Run(ctx context.Context, code []byte, env protect.Environment) error {
	_ = ctx
	_ = code
	_ = env
	return fmt.Errorf("%w: writing a full VM requires defining your own instruction set first",
		ErrNotImplemented)
}

var _ protect.VM = (*VM)(nil)

// Compiler 是「上层语言 → b3 字节码」的编译接口。
//
// 二次开发时需要针对你的源语言实现它。
// 例如：如果保护对象是 JS 脚本，需要写一个 JS → nvvm 的编译器；
// 如果是 Go 函数，可以用 go/ssa 作为中间表示再翻译。
type Compiler interface {
	// Compile 把源码编译成 b3 字节码。
	Compile(source []byte, opts CompileOptions) (*Program, error)
	// Language 返回支持的源语言标识。
	Language() string
}

// CompileOptions 是编译选项。
type CompileOptions struct {
	Opcodes       string
	OptimizeLevel int  // 0=不优化, 1=常量折叠, 2=再加死代码消除
	Obfuscate     bool // 是否插入不透明谓词与等价替换
}
