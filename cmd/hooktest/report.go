package main

// 诊断报告：hook 失败时的兜底收集
// 1. 每条 hook 的挂载结果（成功/失败+原因）
// 2. JS 运行时错误（含栈）分类计数
// 3. 功能失败时的特征码扫描兜底定位
// 4. 全部写入 JSON + 文本日志

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// DiagnosticReport 汇总一次运行的全部诊断数据
type DiagnosticReport struct {
	StartedAt   string           `json:"started_at"`
	FinishedAt  string           `json:"finished_at"`
	PID         int              `json:"pid"`
	Base        string           `json:"base"`
	ResolvedBase string          `json:"resolved_base,omitempty"` // 动态基址
	Hooks       []HookResult     `json:"hooks"`
	JSErrors    []JSError        `json:"js_errors"`
	ScanFallback []ScanResult    `json:"scan_fallback,omitempty"`
	Verdict     string           `json:"verdict"`
}

type HookResult struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	// 失败时由扫描兜底补
	ScanAddress string `json:"scan_address,omitempty"`
	ScanHits    int    `json:"scan_hits,omitempty"`
}

type JSError struct {
	N         int    `json:"n"`
	At        string `json:"at"`
	Desc      string `json:"desc"`
	Stack     string `json:"stack,omitempty"`
}

type ScanResult struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Hits    int    `json:"hits"`
	Address string `json:"address,omitempty"`
}

type diagCollector struct {
	mu       syncMutex
	report   *DiagnosticReport
	logFile  *os.File
}

type syncMutex = chan struct{}

func newCollector(pid int, logfile string) *diagCollector {
	c := &diagCollector{
		mu: make(chan struct{}, 1),
		report: &DiagnosticReport{
			StartedAt: time.Now().Format(time.RFC3339),
			PID:       pid,
			Hooks:     []HookResult{},
			JSErrors:  []JSError{},
		},
	}
	if f, err := os.Create(logfile); err == nil {
		c.logFile = f
	}
	return c
}

func (c *diagCollector) lock()   { c.mu <- struct{}{} }
func (c *diagCollector) unlock() { <-c.mu }

func (c *diagCollector) Log(line string) {
	fmt.Println(line)
	if c.logFile != nil {
		fmt.Fprintln(c.logFile, line)
	}
}

func (c *diagCollector) SetBase(base, resolved string) {
	c.lock(); defer c.unlock()
	c.report.Base = base
	c.report.ResolvedBase = resolved
}

func (c *diagCollector) HookResult(name, addr string, ok bool, errMsg string) {
	c.lock(); defer c.unlock()
	c.report.Hooks = append(c.report.Hooks, HookResult{
		Name: name, Address: addr, OK: ok, Error: errMsg,
	})
	status := "✓"
	if !ok { status = "✗ " + errMsg }
	c.Log(fmt.Sprintf("[hook] %-42s %s", name, status))
}

func (c *diagCollector) JSError(desc, stack string) {
	c.lock(); defer c.unlock()
	e := JSError{
		N: len(c.report.JSErrors) + 1,
		At: time.Now().Format("15:04:05"),
		Desc: desc,
		Stack: stack,
	}
	c.report.JSErrors = append(c.report.JSErrors, e)
	// 每条 JS 错误都落日志
	c.Log(fmt.Sprintf("[JS错误#%d] %s", e.N, desc))
	if stack != "" {
		// 栈只留前 3 行，防刷屏
		lines := strings.Split(stack, "\n")
		if len(lines) > 3 { lines = lines[:3] }
		c.Log("    " + strings.Join(lines, "\n    "))
	}
}

func (c *diagCollector) AddScan(name, pattern string, hits int, addr string) {
	c.lock(); defer c.unlock()
	c.report.ScanFallback = append(c.report.ScanFallback, ScanResult{
		Name: name, Pattern: pattern, Hits: hits, Address: addr,
	})
}

// Finish 生成 verdict 并写 JSON + 关日志
func (c *diagCollector) Finish(outPath string) {
	c.lock(); defer c.unlock()
	c.report.FinishedAt = time.Now().Format(time.RFC3339)

	total := len(c.report.Hooks)
	ok := 0
	var failed []string
	for _, h := range c.report.Hooks {
		if h.OK { ok++ } else { failed = append(failed, h.Name) }
	}
	jsErrs := len(c.report.JSErrors)

	switch {
	case total == 0:
		c.report.Verdict = "NO_HOOKS_ATTACHED (脚本未执行或早期崩溃)"
	case ok == total && jsErrs == 0:
		c.report.Verdict = fmt.Sprintf("ALL_OK (%d/%d hooks, 0 JS errors)", ok, total)
	case ok == total:
		c.report.Verdict = fmt.Sprintf("HOOKS_OK_BUT_JS_ERRORS (%d/%d hooks, %d JS errors)", ok, total, jsErrs)
	default:
		c.report.Verdict = fmt.Sprintf("PARTIAL (%d/%d hooks, failed: %s, %d JS errors)",
			ok, total, strings.Join(failed, ","), jsErrs)
	}

	if data, err := json.MarshalIndent(c.report, "", "  "); err == nil {
		_ = os.WriteFile(outPath, data, 0644)
	}
	c.Log("[诊断] " + c.report.Verdict)
	c.Log("[诊断] 报告: " + outPath)
	if c.logFile != nil { c.logFile.Close() }
}
