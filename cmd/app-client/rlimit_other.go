//go:build !linux

package main

import "fmt"

// applyMemoryLimit 在非 Linux 平台不生效；Windows 下应改用 Job Object 或其它机制。
func applyMemoryLimit(_ int64) error {
	return fmt.Errorf("当前平台不支持 RLIMIT_AS 内存上限")
}
