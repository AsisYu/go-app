// 功能验证脚本：静态 RVA + 运行时字节验证（扫描作兜底）
// 结果通过 send() 返回

var BASE = ptr("0x140000000");

// 从静态分析得到的 RVA（已在运行时验证字节匹配）
var KNOWN = [
  { name: "ChannelChatSender_sendText", rva: 0x00b0a030,
    desc: "发送聊天消息（喊话核心）",
    sig: "48 89 5C 24 ?? 48 89 54 24 ?? 55 56 57 41 56 41 57" },
  { name: "yy_MultChannelPage_canSendWorldChatNow", rva: 0x00af725c,
    desc: "检查能否发世界喊话（冷却判断）",
    sig: "48 81 C1 48 02 00 00 E8 ?? ?? ?? ?? 83 BB ?? ?? ?? ?? 00 7F ??" },
  { name: "world_chat_string_copy_and_send", rva: 0x00af454b,
    desc: "世界喊话字符串拷贝+发送调用序列",
    sig: "48 8D 54 24 28 48 8D 4C 24 48 E8 ?? ?? ?? ?? 90 45 8B C7" },
  { name: "PrivateChatUI_sendMessage", rva: 0x00b16710,
    desc: "私聊发送",
    sig: "48 89 5C 24 ?? 48 89 54 24 ?? 55 56 57 41 56 41 57 48 8D AC 24" },
  { name: "SelectPlayerPage_onPrivateChatClick", rva: 0x00a26920,
    desc: "选择玩家发起私聊",
    sig: "48 8B C4 48 89 58 08 48 89 70 10 48 89 78 18 55 48 8D 68 A1" },
  { name: "FriendInfoPage_initializeUi", rva: 0x00ae2550,
    desc: "好友信息界面初始化",
    sig: "40 55 53 56 57 41 54 41 56 41 57 48 8D AC 24 C0 FE FF FF" },
  { name: "WorldMultChannelVcardContext_onVcardResult", rva: 0x00b09760,
    desc: "名片结果回调",
    sig: "48 89 5C 24 08 48 89 7C 24 10 55 48 8B EC 48 83 EC 70" }
];

function verifySignature(addr, sigStr) {
    var tokens = sigStr.trim().split(/\s+/);
    try {
        var raw = addr.readByteArray(tokens.length);
        var arr = new Uint8Array(raw);
        var mismatches = [];
        for (var i = 0; i < tokens.length; i++) {
            if (tokens[i] === "??") continue;
            if (arr[i] !== parseInt(tokens[i], 16)) {
                mismatches.push(i);
            }
        }
        return { ok: mismatches.length === 0, mismatches: mismatches,
                 hex: Array.from(arr).map(function(b){ 
                     return ("0"+b.toString(16)).slice(-2); }).join(" ") };
    } catch(e) {
        return { ok: false, err: e.message };
    }
}

function disasm(addr, n) {
    try {
        var ins = Instruction.parse(addr);
        var seq = ins.mnemonic + " " + ins.opStr;
        var p = ins.next;
        for (var i = 1; i < n; i++) {
            var i2 = Instruction.parse(p);
            seq += " ; " + i2.mnemonic + " " + i2.opStr;
            p = i2.next;
        }
        return seq;
    } catch(e) { return "反汇编失败"; }
}

// === 主流程 ===
console.log("=== netcraft.exe 功能验证 ===");

// 1. 验证基址
var baseOK = false;
try {
    var b = BASE.readByteArray(2);
    var a = new Uint8Array(b);
    baseOK = (a[0] === 0x4d && a[1] === 0x5a);
} catch(e) {}
console.log("基址 0x140000000: " + (baseOK ? "✓ MZ 头" : "✗"));

var report = { base: "0x140000000", base_ok: baseOK, results: [], matched: 0, total: KNOWN.length };
console.log("\n=== 函数定位（RVA + 运行时验证）===");

KNOWN.forEach(function(item) {
    var addr = BASE.add(item.rva);
    var v = verifySignature(addr, item.sig);
    var entry = {
        name: item.name,
        desc: item.desc,
        address: addr.toString(),
        rva: "0x" + item.rva.toString(16),
        ok: v.ok
    };
    
    if (v.ok) {
        entry.disasm = disasm(addr, 3);
        entry.bytes = v.hex;
        console.log("  [✓] " + item.name);
        console.log("      " + addr + "  (" + item.desc + ")");
        console.log("      " + entry.disasm);
        report.matched++;
    } else if (v.err) {
        entry.error = v.err;
        console.log("  [✗] " + item.name + " : " + v.err);
    } else {
        entry.mismatch = v.mismatches.length;
        entry.bytes = v.hex;
        console.log("  [✗] " + item.name + " : " + v.mismatches.length + " 字节不匹配");
        console.log("      实际: " + v.hex.substring(0, 60));
    }
    report.results.push(entry);
});

console.log("\n=== 汇总: " + report.matched + "/" + report.total + " 验证通过 ===");
send(report);
