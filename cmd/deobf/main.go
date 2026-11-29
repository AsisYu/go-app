package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/dop251/goja"
)

func main() {
	in := flag.String("in", "", "混淆 JS")
	out := flag.String("out", "", "输出")
	flag.Parse()
	raw, err := os.ReadFile(*in)
	if err != nil { log.Fatal(err) }
	src := string(raw)

	vm := goja.New()
	vm.Set("Process", vm.NewObject())
	vm.Set("Module", vm.NewObject())
	vm.Set("ptr", func(c goja.FunctionCall) goja.Value { return goja.Undefined() })
	vm.Set("send", func(c goja.FunctionCall) goja.Value { return goja.Undefined() })
	vm.Set("rpc", vm.NewObject())
	vm.Set("console", map[string]any{"log": func(c goja.FunctionCall) goja.Value { return goja.Undefined() }})

	if _, err := vm.RunString(src); err != nil {
		log.Printf("执行中断（预期）: %v", firstLine(err.Error()))
	}

	// 通用模式：解码调用 + 任意数量的 +'...' 字符串拼接
	callRe := regexp.MustCompile(
		`(?:a0_0x[0-9a-f]+|_0x[0-9a-f]+)\(\s*-?0x[0-9a-f]+\s*(?:,\s*-?0x[0-9a-f]+\s*)?\)` +
			`(?:\s*\+\s*["'][^"']{0,20}["'])*`)
	seen := map[string]string{}
	for _, m := range callRe.FindAllStringSubmatch(src, -1) {
		expr := m[0]
		if _, ok := seen[expr]; ok { continue }
		v, err := vm.RunString(expr)
		if err != nil { continue }
		s := v.String()
		if s != "" && s != "<undefined>" && !strings.HasPrefix(s, "function") {
			seen[expr] = s
		}
	}
	log.Printf("解出 %d 个字符串", len(seen))

	type kv struct{ k, v string }
	list := make([]kv, 0, len(seen))
	for k, v := range seen { list = append(list, kv{k, v}) }
	sort.Slice(list, func(i, j int) bool { return len(list[i].k) > len(list[j].k) })

	result := src
	for _, p := range list {
		result = strings.ReplaceAll(result, p.k, fmt.Sprintf("%q", p.v))
	}
	os.WriteFile(*out, []byte(result), 0644)
	dump, _ := json.MarshalIndent(seen, "", " ")
	os.WriteFile(*out+".strings.json", dump, 0644)
	fmt.Printf("[done] %s → %s (%d strings)\n", *in, *out, len(seen))
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i > 0 { return s[:i] }
	return s
}
