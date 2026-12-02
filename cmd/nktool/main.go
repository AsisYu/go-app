// Command nktool —— 奶块主控（Go 版）
// 通过 frida CLI 驱动 nk_master.js，替代 Python 版。
//
//	用移植自源码的加密链路 + 签发会话：
//	  nktool issue   —— 走完整 v4 协议签发（本地验证服务器）
//	  nktool run     —— attach 游戏并启动主控 JS
//	  nktool monitor —— 纯监控
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/AsisYu/go-app/pkg/lease"
)

//go:embed nk_master.js
var jsFS embed.FS

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "run":
		runCmd(os.Args[2:])
	case "monitor":
		runCmd(append(os.Args[2:], "--monitor"))
	case "issue":
		issueCmd(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`奶块主控 (Go)
  nktool run [-pid N] [--frida PATH] [--out FILE]   附加并启动主控
  nktool monitor [-pid N]                            纯监控模式
  nktool issue -card KEY -server URL                 v4 协议签发（验证加密链路）`)
}

// ─────────────────────────────────────────────
// run: 找进程 → 写 JS → frida 子进程驱动
// ─────────────────────────────────────────────
func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	pid := fs.Int("pid", 0, "目标 PID")
	fridaBin := fs.String("frida", "", "frida CLI 路径（空=自动找 python -m frida_tools.cli）")
	outPath := fs.String("out", "nk_result.json", "结果输出")
	_ = fs.Bool("monitor", false, "仅监控")
	duration := fs.Duration("d", 120*time.Second, "运行时长")
	fs.Parse(args)

	jsName := "nk_master.js"
	_ = outPath
	src, err := jsFS.ReadFile(jsName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] 内嵌脚本读取失败: %v\n", err)
		os.Exit(1)
	}

	if *pid == 0 {
		*pid = findPid()
	}
	if *pid == 0 {
		fmt.Fprintln(os.Stderr, "[!] 未找到 netcraft.exe（先启动游戏）")
		os.Exit(1)
	}
	fmt.Printf("[*] pid=%d\n", *pid)

	tmp, err := os.CreateTemp("", "nk-master-*.js")
	must(err)
	defer os.Remove(tmp.Name())
	tmp.Write(src)
	tmp.Close()

	fmt.Printf("[*] 脚本: %s\n[*] frida attach 中（Ctrl+C 结束）\n", filepath.Base(tmp.Name()))

	var cmd *exec.Cmd
	if *fridaBin != "" {
		cmd = exec.Command(*fridaBin, "-p", fmt.Sprint(*pid), "-l", tmp.Name(), "-q")
	} else {
		// frida 16.0.8 兼容 Wine 游戏注入；17.x 会把游戏搞崩
		// 优先 NK_PYTHON，其次找 PATH 里的 frida，最后 python -m
		pyBin := os.Getenv("NK_PYTHON")
		if pyBin == "" {
			if _, err := os.Stat("/usr/local/bin/frida"); err == nil {
				*fridaBin = "/usr/local/bin/frida"
			}
		}
		if pyBin != "" {
			cmd = exec.Command(pyBin, "-m", "frida_tools.repl", "-p", fmt.Sprint(*pid), "-l", tmp.Name(), "-q")
		} else {
			cmd = exec.Command(*fridaBin, "-p", fmt.Sprint(*pid), "-l", tmp.Name(), "-q")
		}
	}
	cmd.Stderr = os.Stderr
	stdout, _ := cmd.StdoutPipe()
	must(cmd.Start())

	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Text()
			fmt.Println(line)
		}
	}()

	// 定时主动查询（若脚本可用）
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	go func() {
		// frida CLI 无 RPC 通道；状态由脚本自身 setInterval 输出
		_ = ticker
	}()

	select {
	case <-done:
	case <-time.After(*duration):
		cmd.Process.Kill()
	}

	fmt.Println("\n[*] 结束")
}

func findPid() int {
	out, err := exec.Command("tasklist").Output()
	if err != nil {
		out, _ = exec.Command("ps", "aux").Output()
	}
	for _, line := range strings.Split(string(out), "\n") {
		l := strings.ToLower(line)
		// 必须含 netcraft.exe，且不是 grep/bwrap 等噪声
		if !strings.Contains(l, "netcraft.exe") {
			continue
		}
		f := strings.Fields(strings.TrimSpace(line))
		for _, fld := range f {
			var p int
			if n, err := fmt.Sscan(fld, &p); n == 1 && err == nil && p > 1 {
				return p
			}
		}
	}
	return 0
}

// ─────────────────────────────────────────────
// issue: 本地验证 v4 协议（Ed25519 签发 + 验证）
// ─────────────────────────────────────────────
func issueCmd(args []string) {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	card := fs.String("card", "netcraft_TESTCARD==", "卡密")
	device := fs.String("device", "LOCALTEST", "设备")
	server := fs.String("server", "4399x64", "服务器")
	seedHex := fs.String("seed", "", "dev-only：十六进制签名种子（仅本地自测，禁止用于真实签发）")
	fs.Parse(args)

	seed, err := resolveIssueSeed(*seedHex)
	must(err)
	if *seedHex != "" {
		fmt.Fprintln(os.Stderr, "[!] 已使用 -seed 指定确定性种子：仅限本地自测，切勿用于签发真实内容")
	} else {
		fmt.Fprintln(os.Stderr, "[!] 未指定 -seed，使用随机临时种子（不可复现，重启即失效）")
	}
	signer, err := lease.NewSignerWithKID(seed, "nktool-signing")
	must(err)

	// 临时 X25519 公钥与随机盐，构造完整、可验签的租约。
	pub, _, err := lease.NewEphemeralPair()
	must(err)
	salt := make([]byte, lease.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		must(err)
	}
	sid := lease.SubjectHash(*card + *device)

	g := lease.Grant{
		ProtocolVersion: 4,
		BuildID:         "bld-20261129",
		ClientVersion:   "1.0",
		Subject:         lease.SubjectHash(*card),
		DeviceID:        *device,
		ServerID:        *server,
		Session:         sid,
		KeyVersion:      1,
		EphemeralPub:    pub,
		Salt:            salt,
	}
	signed, err := signer.Issue(g, time.Now())
	must(err)

	v, err := lease.NewVerifierWithKeys(map[string]ed25519.PublicKey{
		signer.SigningKID(): signer.PublicKey(),
	})
	must(err)
	// Verify 校验签名 + TTL + 设备/服务器/构建/会话/密钥代/临时公钥绑定
	_, err = v.Verify(signed, lease.Expect{
		ServerID:     *server,
		SubjectHash:  lease.SubjectHash(*card),
		DeviceID:     *device,
		BuildID:      "bld-20261129",
		Session:      sid,
		KeyVersion:   1,
		EphemeralPub: pub,
	}, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] 验签失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[✓] v4 租约签发+验签通过（含绑定校验）\n")
	fmt.Printf("    payload(%d B) signature(%d B)\n", len(signed.Payload), len(signed.Signature))
}

// resolveIssueSeed 返回 32 字节 Ed25519 签名种子。seedHex 为空时生成随机
// 临时种子；非空时必须能解出恰好 32 字节。任何固定私钥都不会在代码内派生，
// 避免被复算后用于签发真实内容。
func resolveIssueSeed(seedHex string) ([]byte, error) {
	if seedHex == "" {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		return seed, nil
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, fmt.Errorf("seed 必须是十六进制字符串: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed 必须是 %d 字节（%d 个十六进制字符）", ed25519.SeedSize, ed25519.SeedSize*2)
	}
	return seed, nil
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
}
