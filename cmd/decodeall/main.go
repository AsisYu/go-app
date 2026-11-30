// Command decodeall 加载混淆脚本，提取所有 a0_0x 函数，用 goja 求值全部字符串表达式。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/dop251/goja"
)

const stub = `
var __log=[];
function ptr(v){var n=0;if(typeof v==='string')n=parseInt(v,16)||0;else if(typeof v==='number')n=v;
var o={};o.add=function(x){return ptr(n+(x|0));};o.sub=function(x){return ptr(n-(x|0));};
o.readU8=function(){return 0;};o.readU16=function(){return 0;};o.readU32=function(){return 0;};
o.readS32=function(){return 0;};o.readU64=function(){return ptr(0);};o.readPointer=function(){return ptr(0);};
o.readUtf8String=function(){return "";};o.readUtf16String=function(){return "";};
o.writeU8=function(){};o.writeU16=function(){};o.writeU32=function(){};o.writePointer=function(){};
o.toInt32=function(){return n;};o.toString=function(){return "0x"+n.toString(16);};
o.compare=function(x){return 0;};o.equals=function(x){return false;};o.isNull=function(){return true;};
o.and=function(x){return o;};o.or=function(x){return o;};o.xor=function(x){return o;};
o.shl=function(x){return o;};o.shr=function(x){return o;};o.not=function(){return o;};
return o;}
function NULL(){return ptr(0);}
var Process={getModuleByName:function(n){return {base:ptr("0x140000000"),size:0x1000000,name:n,
findExportByName:function(){return ptr(0);},enumerateExports:function(){}};},
enumerateModules:function(){return [];},enumerateRanges:function(){return [];},
arch:"x64",pointerSize:8,platform:"windows",id:1,pageSize:4096};
var Module={findExportByName:function(){return ptr(0);},load:function(){return null;},
enumerateRanges:function(){return [];},enumerateExports:function(){},getExportByName:function(){return ptr(0);}};
var Interceptor={attach:function(a,c){return {detach:function(){}};},replace:function(){},
revert:function(){},flush:function(){}};
var Memory={alloc:function(s){return ptr("0x20000000");},allocUtf8String:function(){return ptr("0x20000000");},
readByteArray:function(){return [];},writeByteArray:function(){},scan:function(){return null;},
scanSync:function(){return [];},enumerateRanges:function(){return [];},patchCode:function(){},
protect:function(){return true;},queryProtection:function(){return "rwx";}};
function NativeFunction(a,r,args){var f=function(){return ptr(0);};return f;}
function NativeCallback(f,r,a){return ptr(0);}
var Thread={backtrace:function(){return [];},sleep:function(){}};
var Stalker={follow:function(){},unfollow:function(){}};
function CModule(s,o){return {get:function(n){return ptr(0);},dispose:function(){},init:function(){},exports:{}};}
function send(p){__log.push(p);}
function recv(f){}
function hexdump(){return "";}
var console={log:function(){}};
var setTimeout=function(f,t){return 0;};
var setInterval=function(f,t){return 0;};
var clearInterval=function(){};var clearTimeout=function(){};
`

func main() {
	script := flag.String("script", "", "混淆脚本")
	mode := flag.String("mode", "keys", "keys=提取表键名, eval=求值表达式")
	flag.Parse()

	src, err := os.ReadFile(*script)
	if err != nil { fmt.Println(err); os.Exit(1) }
	text := string(src)

	vm := goja.New()
	if _, err := vm.RunString(stub); err != nil {
		fmt.Println("stub err:", err); os.Exit(1)
	}
	// 执行脚本（会中断，但函数定义已注册）
	func() {
		defer func() { recover() }()
		vm.RunString(text)
	}()

	switch *mode {
	case "keys":
		// 求值所有能求值的表达式
		re := regexp.MustCompile(`(?:a0_0x[0-9a-f]+|_0x[0-9a-f]+)\([^()]{0,80}\)(?:\s*\+\s*["'][^"']*["'])*(?:\s*\+\s*["'][^"']*["'])*`)
		seen := map[string]string{}
		for _, m := range re.FindAllString(text, -1) {
			if _, ok := seen[m]; ok { continue }
			v, err := vm.RunString(m)
			if err != nil { continue }
			s := v.String()
			if s != "" && !strings.HasPrefix(s, "function") && len(s) < 200 {
				seen[m] = s
			}
		}
		// 输出
		keys := make([]string, 0, len(seen))
		for k := range seen { keys = append(keys, k) }
		sort.Strings(keys)
		out := map[string]string{}
		for _, k := range keys {
			out[k] = seen[k]
		}
		b, _ := json.MarshalIndent(out, "", " ")
		os.WriteFile("decoded.json", b, 0644)
		fmt.Printf("[ok] 解出 %d 个字符串\n", len(out))
		// 打印含关键词的
		for k, v := range out {
			if strings.Contains(v, "_") || strings.Contains(v, "send") || strings.Contains(v, "pos") {
				fmt.Printf("  %-45s → %q\n", trunc(k, 45), v)
			}
		}
	}
}

func trunc(s string, n int) string {
	if len(s) <= n { return s }
	return s[:n]
}
