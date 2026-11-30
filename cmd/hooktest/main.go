// Command hooktest 打包成可分发 exe：验证 netcraft.exe 的功能函数是否可用。
//
// 用法：
//   hooktest                         自动查找进程
//   hooktest -pid 1234               指定 PID
//   hooktest -hook                   附加并监控调用（持续运行）
//
// 它做什么：
//  1. 找到 netcraft.exe
//  2. 用 RVA + 特征码双重验证 7 个功能函数
//  3. 报告每个函数的地址、反汇编、验证结果
//  4. -hook 模式下实际挂载 Interceptor，统计调用次数
package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed hook.js
var verifyScript string

//go:embed monitor.js
var monitorScript string

func main() {
	pid     := flag.Int("pid", 0, "目标 PID（0=自动）")
	name    := flag.String("name", "netcraft", "进程名关键字")
	output  := flag.String("out", "verify_result.json", "结果文件")
	monitor := flag.Bool("hook", false, "挂载 Interceptor 监控调用")
	duration:= flag.Duration("duration", 30*time.Second, "监控时长")
	scriptFile := flag.String("script", "", "外置 JS（空=内嵌）")
	fridaBin:= flag.String("frida", "frida", "frida 可执行文件路径")
	flag.Parse()

	fmt.Println("╔═══════════════════════════════════════════════════╗")
	fmt.Println("║  netcraft.exe 功能验证工具                        ║")
	fmt.Println("╚═══════════════════════════════════════════════════╝")
	fmt.Printf("  模式:   %s\n", map[bool]string{true: "监控调用", false: "静态验证"}[*monitor])
	fmt.Printf("  进程:   %s\n\n", *name)

	p, err := findProcess(*pid, *name)
	if err != nil {
		fmt.Printf("[错误] %v\n", err)
		fmt.Println("\n提示: 先启动游戏，或用 -pid 指定")
		os.Exit(1)
	}
	fmt.Printf("[1/3] 找到进程: pid=%d\n", p.pid)

	script := verifyScript
	if *monitor {
		script = monitorScript
	}
	if *scriptFile != "" {
		if ext, err := os.ReadFile(*scriptFile); err == nil {
			script = string(ext)
		}
	}

	tmp, err := os.CreateTemp("", "ncverify-*.js")
	if err != nil {
		fmt.Printf("[错误] %v\n", err)
		os.Exit(1)
	}
	defer os.Remove(tmp.Name())
	tmp.WriteString(script)
	tmp.Close()
	fmt.Printf("[2/3] 脚本已准备: %s\n", filepath.Base(tmp.Name()))

	fmt.Printf("[3/3] 执行验证...\n\n")
	args := []string{"-p", fmt.Sprint(p.pid), "-l", tmp.Name(), "-q"}
	if *monitor {
		args = append(args, "--runtime=v8")
	}
	// frida 16.0.8 自带 CLI；17.x 会让 Wine 游戏段错误
	if envF := os.Getenv("NK_FRIDA"); envF != "" && *fridaBin == "frida" {
		*fridaBin = envF
	}
	// frida CLI 解析顺序：
	//   NK_FRIDA env → PY/bin/frida16（API 兼容替身）→ PY/bin/frida → PATH frida
	if *fridaBin == "frida" {
		if envF := os.Getenv("NK_FRIDA"); envF != "" {
			*fridaBin = envF
		} else if cand := os.Getenv("NK_PYTHON"); cand != "" {
			dir := filepath.Dir(cand)
			for _, name := range []string{"frida16", "frida"} {
				if cli := filepath.Join(dir, name); fileExists(cli) {
					*fridaBin = cli
					break
				}
			}
		}
	}
	cmd := exec.Command(*fridaBin, args...)
	var outMu sync.Mutex
	var out strings.Builder
	stdoutPipe, _ := cmd.StdoutPipe()
	errPipe, _ := cmd.StderrPipe()

	done := make(chan error, 1)
	// 实时打印 + 收集（stdout）
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			line := sc.Text()
			outMu.Lock()
			out.WriteString(line + "\n")
			outMu.Unlock()
			fmt.Println(line)
		}
	}()
	// stderr 实时打印 + 收集（frida 自身错误 + 脚本 JS 错误走 stderr）
	go func() {
		sc := bufio.NewScanner(errPipe)
		for sc.Scan() {
			line := sc.Text()
			outMu.Lock()
			out.WriteString(line + "\n")
			outMu.Unlock()
			fmt.Fprintln(os.Stderr, line)
		}
	}()
	go func() { done <- cmd.Run() }()

	var runErr error
	if *monitor {
		select {
		case runErr = <-done:
		case <-time.After(*duration):
			cmd.Process.Kill()
			runErr = <-done
		}
	} else {
		runErr = <-done
	}

	text := out.String()
	fmt.Print(text)

	// 提取 JSON
	if res := extractJSON(text); res != nil {
		data, _ := json.MarshalIndent(res, "", "  ")
		os.WriteFile(*output, data, 0644)
		fmt.Printf("\n结果已写入 %s\n", *output)
	}

	if runErr != nil && !*monitor {
		fmt.Printf("\n[警告] frida 退出异常: %v\n", runErr)
	}
}

type procInfo struct {
	pid  int
	name string
}

func findProcess(pid int, name string) (*procInfo, error) {
	if pid > 0 {
		return &procInfo{pid: pid, name: "specified"}, nil
	}
	// 用 frida-ps 或 ps aux
	if out, err := exec.Command("ps", "aux").Output(); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			line := sc.Text()
			low := strings.ToLower(line)
			if strings.Contains(low, strings.ToLower(name)) && !strings.Contains(low, "grep") {
				f := strings.Fields(line)
				if len(f) > 1 {
					var p int
					fmt.Sscan(f[1], &p)
					if p > 0 {
						return &procInfo{pid: p, name: name}, nil
					}
				}
			}
		}
	}
	return nil, fmt.Errorf("未找到进程 %q", name)
}

func extractJSON(text string) map[string]any {
	var result map[string]any
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) == nil {
			result = v
		}
	}
	return result
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
