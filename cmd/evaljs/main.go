// Command evaljs 在 goja 里执行 JS 片段，用于解码混淆中的字符串。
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
	script := flag.String("script", "", "混淆脚本")
	flag.Parse()

	src, err := os.ReadFile(*script)
	if err != nil { fmt.Println(err); os.Exit(1) }

	vm := goja.New()
	// 提供最小 Frida 宿主，避免执行中断
	setup := `
var __calls=[];
function ptr(v){var n=0;if(typeof v==='string')n=parseInt(v,16)||0;else if(typeof v==='number')n=v;
return {add:function(x){return ptr(n+(x|0));},sub:function(x){return ptr(n-(x|0));},
readU8:function(){return 0;},readU16:function(){return 0;},readU32:function(){return 0;},
readS32:function(){return 0;},readU64:function(){return ptr(0);},readPointer:function(){return ptr(0);},
readUtf8String:function(){return "";},readUtf16String:function(){return "";},
writeU8:function(){},writeU16:function(){},writeU32:function(){},writePointer:function(){},
toInt32:function(){return n;},toString:function(){return "0x"+n.toString(16);}};}
function NULL(){return ptr(0);}
var Process={getModuleByName:function(n){return {base:ptr("0x140000000"),size:0x1000000,name:n,
findExportByName:function(){return ptr(0);}};},enumerateModules:function(){return [];},
enumerateRanges:function(){return [];},arch:"x64",pointerSize:8,platform:"windows",id:1,pageSize:4096};
var Module={findExportByName:function(){return ptr(0);},load:function(){return null;},
enumerateRanges:function(){return [];},enumerateExports:function(){}};
var Interceptor={attach:function(a,c){__calls.push("attach");return {detach:function(){}};},
replace:function(){},revert:function(){},flush:function(){}};
var Memory={alloc:function(s){return ptr("0x20000000");},allocUtf8String:function(){return ptr("0x20000000");},
readByteArray:function(){return [];},writeByteArray:function(){},scan:function(){return null;},
scanSync:function(){return [];},enumerateRanges:function(){return [];},patchCode:function(){},
protect:function(){return true;}};
function NativeFunction(a,r,args){var f=function(){return ptr(0);};return f;}
function NativeCallback(f,r,a){return ptr(0);}
var Thread={backtrace:function(){return [];},sleep:function(){}};
var Stalker={follow:function(){},unfollow:function(){}};
function CModule(s,o){return {get:function(n){return ptr(0);},dispose:function(){},init:function(){},exports:{}};}
function send(p){__calls.push("send:"+JSON.stringify(p).slice(0,80));}
function recv(f){}
function hexdump(){return "";}
var console={log:function(){}};
var setTimeout=function(f,t){return 0;};
var setInterval=function(f,t){return 0;};
var clearInterval=function(){};
var clearTimeout=function(){};
`
	if _, err := vm.RunString(setup); err != nil {
		fmt.Println("setup err:", err); os.Exit(1)
	}
	// 执行脚本（会因缺少 API 中断，但定义已生效）
	if _, err := vm.RunString(string(src)); err != nil {
		msg := err.Error()
		if i := strings.IndexByte(msg, '\n'); i > 0 { msg = msg[:i] }
		fmt.Fprintln(os.Stderr, "[中断]", msg)
	}

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		e := strings.TrimSpace(sc.Text())
		if e == "" { continue }
		v, err := vm.RunString(e)
		if err != nil { fmt.Printf("%s  → ERR %v\n", e, err); continue }
		fmt.Printf("%s  → %q\n", e, v.String())
	}
}
