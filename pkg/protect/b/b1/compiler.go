package b1

import (
	"crypto/rand"
	"io"
)

// Compiler 把「行导向的简单脚本」编译成 b1 字节码。
//
// b1 的指令集刻意极小，因此只支持一种最简单的语义：
// 每一行非空、非注释的行，视为一次 write 操作。
//
// 这不是通用编译器 —— 它的存在是为了证明 A+B 管线连通。
// 真正的业务逻辑编译应交给 b3 的 Compiler 接口（见 b3/README）。
type Compiler struct {
	// AddNoise 在指令流后追加随机噪声字节。
	AddNoise bool
	// ShuffleTable 打乱跳转表顺序，进一步提高静态阅读成本。
	ShuffleTable bool
}

// NewCompiler 返回默认配置的编译器。
func NewCompiler() *Compiler {
	return &Compiler{AddNoise: true, ShuffleTable: true}
}

// Compile 把源码编译成 b1 字节码。
func (c *Compiler) Compile(source []byte) ([]byte, error) {
	lines := splitLines(source)

	code := make([]byte, 0, len(lines))
	table := make([]uint32, 0, len(lines))
	for range lines {
		idx := uint32(len(code))
		code = append(code, opWrite)
		table = append(table, idx)
	}

	if c.ShuffleTable && len(table) > 1 {
		shuffle(table)
	}

	var noise []byte
	if c.AddNoise && len(code) > 0 {
		noise = make([]byte, len(code))
		if _, err := io.ReadFull(rand.Reader, noise); err != nil {
			return nil, err
		}
	}

	p := &Program{
		Version: 1,
		Code:    code,
		Noise:   noise,
		Table:   table,
	}
	return p.Serialize(), nil
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == '\n' {
			line := trim(b[start:i])
			if len(line) > 0 && !isComment(line) {
				out = append(out, line)
			}
			start = i + 1
		}
	}
	if start < len(b) {
		line := trim(b[start:])
		if len(line) > 0 && !isComment(line) {
			out = append(out, line)
		}
	}
	return out
}

func trim(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\t' || b[j-1] == '\r') {
		j--
	}
	return b[i:j]
}

func isComment(b []byte) bool {
	return len(b) >= 2 && b[0] == '/' && b[1] == '/'
}

func shuffle(t []uint32) {
	for i := len(t) - 1; i > 0; i-- {
		j := int(randomUint32()) % (i + 1)
		if j < 0 {
			j = -j
		}
		t[i], t[j] = t[j], t[i]
	}
}

func randomUint32() uint32 {
	var b [4]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
