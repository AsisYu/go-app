//go:build linux

package main

import "syscall"

// applyMemoryLimit 用 RLIMIT_AS 限制进程可映射的地址空间总量。这是粗粒度的
// 内存炸弹兜底：goja 没有硬堆上限，脚本一旦触顶，通常表现为分配失败导致进程
// 终止，而不是一个可恢复的拒绝错误。
func applyMemoryLimit(bytes int64) error {
	return syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: uint64(bytes), Max: uint64(bytes)})
}
