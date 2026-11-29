package main

import (
	"fmt"
	"os"
	"github.com/dop251/goja"
)

func main() {
	for _, f := range os.Args[1:] {
		src, err := os.ReadFile(f)
		if err != nil { fmt.Printf("%s: 读失败\n", f); continue }
		// 只解析不执行
		_, err = goja.Compile(f, string(src), false)
		if err != nil {
			fmt.Printf("%-30s 语法错误: %v\n", f, err)
		} else {
			fmt.Printf("%-30s ✓ 语法正确 (%d 字节)\n", f, len(src))
		}
	}
}
