package b2

import (
	"crypto/rand"
	"io"
)

// Compiler 把行导向脚本编译成 b2 的状态机字节码。
//
// 每一行非空非注释的行编译成一个状态，状态间用随机 ID 连接，
// 形成「看不出原始顺序」的状态机。
type Compiler struct {
	// OpaquePredicates 为每个状态附加一个不透明谓词种子。
	OpaquePredicates bool
}

// NewCompiler 返回默认配置。
func NewCompiler() *Compiler {
	return &Compiler{OpaquePredicates: true}
}

// Compile 编译源码。
func (c *Compiler) Compile(source []byte) ([]byte, error) {
	lines := splitLines(source)
	if len(lines) == 0 {
		return (&Program{Version: 1, Entry: 0}).Serialize(), nil
	}

	// 生成互不相邻的随机状态 ID，让逆向者无法从 ID 大小推断顺序
	ids := make([]uint32, len(lines))
	for i := range ids {
		ids[i] = c.randID()
	}

	states := make([]State, len(lines))
	for i, line := range lines {
		next := uint32(0)
		if i+1 < len(lines) {
			next = ids[i+1]
		}
		st := State{
			ID:   ids[i],
			Next: next,
			Ops:  []Op{{Code: OpWrite}},
		}
		if c.OpaquePredicates {
			st.Opaque = randUint32()
		}
		_ = line
		states[i] = st
	}

	// 打乱存储顺序，执行仍靠 Next 链
	shuffleStates(states)

	p := &Program{Version: 1, States: states, Entry: ids[0]}
	return p.Serialize(), nil
}

func (c *Compiler) randID() uint32 {
	// 避开 0（0 表示结束）与低位小数值
	for {
		v := randUint32()
		if v > 0x1000 {
			return v
		}
	}
}

func randUint32() uint32 {
	var b [4]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func shuffleStates(s []State) {
	for i := len(s) - 1; i > 0; i-- {
		j := int(randUint32()) % (i + 1)
		if j < 0 {
			j = -j
		}
		s[i], s[j] = s[j], s[i]
	}
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}
