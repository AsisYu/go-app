// Command fridatest 在 mock Frida 环境里执行脚本，验证初始化链路。
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dop251/goja"
)

func main() {
	script  := flag.String("script", "", "脚本文件")
	mock    := flag.String("mock", "MOCK/frida/mock.js", "mock Frida")
	timeout := flag.Duration("timeout", 15*time.Second, "超时")
	flag.Parse()

	src, err := os.ReadFile(*script)
	if err != nil { fmt.Println("读脚本:", err); os.Exit(1) }
	mockSrc, err := os.ReadFile(*mock)
	if err != nil { fmt.Println("读 mock:", err); os.Exit(1) }

	vm := goja.New()
	if _, err := vm.RunString(string(mockSrc)); err != nil {
		fmt.Println("mock 加载失败:", err); os.Exit(1)
	}

	done := make(chan error, 1)
	go func() {
		_, err := vm.RunString(string(src))
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			msg := err.Error()
			if i := strings.IndexByte(msg, '\n'); i > 0 { msg = msg[:i] }
			fmt.Printf("执行中断: %s\n", msg)
		} else {
			fmt.Println("执行完成（无异常）")
		}
	case <-time.After(*timeout):
		vm.Interrupt("timeout")
		fmt.Println("超时中断")
	}

	// 输出 mock 记录到的调用
	v, _ := vm.RunString("__getCalls()")
	if v != nil {
		if obj, ok := v.Export().([]any); ok {
			fmt.Printf("\n=== mock 记录 (%d 条) ===\n", len(obj))
			shown := 0
			for _, c := range obj {
				s := fmt.Sprintf("%v", c)
				// 只显示 Frida API 类调用
				if strings.Contains(s, "getModuleByName") || strings.Contains(s, "findExport") ||
					strings.Contains(s, "Interceptor") || strings.Contains(s, "send:") {
					fmt.Printf("  %s\n", s)
					shown++
					if shown >= 20 { fmt.Println("  ..."); break }
				}
			}
			if shown == 0 {
				fmt.Println("  （无 Frida API 调用，可能初始化前就失败了）")
			}
		}
	}
}
