// Command decodeprop 在脚本环境里求值任意表达式，用来解出混淆后的属性名。
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/dop251/goja"
)

func main() {
	script := flag.String("script", "", "脚本")
	mock   := flag.String("mock", "MOCK/frida/mock.js", "mock")
	flag.Parse()

	src, _ := os.ReadFile(*script)
	mockSrc, _ := os.ReadFile(*mock)

	vm := goja.New()
	// 让脚本执行到定义完成（会因 Frida API 报错，但函数已定义）
	func() {
		defer func() { recover() }()
		vm.RunString(string(mockSrc))
		vm.RunString(string(src))
	}()

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		expr := strings.TrimSpace(sc.Text())
		if expr == "" { continue }
		v, err := vm.RunString(expr)
		if err != nil {
			fmt.Printf("%s  → ERR %v\n", expr, err)
			continue
		}
		fmt.Printf("%s  → %q\n", expr, v.String())
	}
}
