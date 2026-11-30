// ═══════════════════════════════════════════════════════════════
//  奶块工具 —— 参数结构已从反汇编确认
//
//  ChannelChatSender_sendText:
//    args[0] = this (ChannelChatSender*)
//    args[1] = std::string* 消息（+0x10=size, +0x18=cap, <16 用 SSO）
//    args[2] = 消息类型
//    args[3] = 保留
// ═══════════════════════════════════════════════════════════════

var M = Process.findModuleByName("netcraft.exe");
if (!M) Process.enumerateModules().forEach(function(m){
  if (!M && m.name.toLowerCase().indexOf("netcraft") >= 0) M = m;
});
var B = M ? M.base : ptr("0x140000000");

// 特征码唯一命中的地址
var FN = {
  sendText:  0xb0a030,
  canChat:   0xaf725c,
  privSend:  0xb16710,
  privClick: 0xa26920,
  friendUI:  0xae2550,
  vcard:     0xb09760,
};
function A(k){ return B.add(FN[k]); }

console.log("基址 " + B);

// ── MSVC std::string 读取 ──
// 布局: [0x00] union{char buf[16]; char* ptr}; [0x10] size; [0x18] capacity
function readStr(p) {
  try {
    var size = p.add(0x10).readU64().toNumber();
    var cap  = p.add(0x18).readU64().toNumber();
    if (size === 0 || size > 100000) return null;
    var data = (cap > 15) ? p.readPointer() : p;   // SSO 判断用 capacity
    if (data.isNull()) return null;
    var s = data.readUtf8String(Math.min(size + 1, 1000));
    return s;
  } catch(e) { return null; }
}

// ── MSVC std::string 写入 ──
// 只改数据，不动结构（安全）
function writeStr(p, newText) {
  try {
    var size = p.add(0x10).readU64().toNumber();
    var cap  = p.add(0x18).readU64().toNumber();
    var data = (cap > 15) ? p.readPointer() : p;
    var buf = data.readByteArray(Math.min(cap, 4096));
    var arr = new Uint8Array(buf);

    var nb = [];
    for (var i = 0; i < newText.length; i++) {
      var c = newText.charCodeAt(i);
      if (c < 0x80) nb.push(c);
      else if (c < 0x800) { nb.push(0xc0|(c>>6)); nb.push(0x80|(c&0x3f)); }
      else { nb.push(0xe0|(c>>12)); nb.push(0x80|((c>>6)&0x3f)); nb.push(0x80|(c&0x3f)); }
    }
    if (nb.length > cap) return { ok:false, msg:"内容太长 (" + nb.length + " > " + cap + ")" };

    for (var i = 0; i < nb.length; i++) arr[i] = nb[i];
    if (nb.length < arr.length) arr[nb.length] = 0;
    data.writeByteArray(arr);
    p.add(0x10).writeU64(nb.length);
    return { ok:true, len:nb.length };
  } catch(e) { return { ok:false, msg:e.message }; }
}

// ═══ 配置 ═══
var CONFIG = {
  replace: null,      // 替换发送内容，null=不替换
  logAll: true,       // 打印所有消息
};

var CNT = { sent:0, priv:0, cool:0 };

// ═══ 1. 发送消息 —— 可拦截、可改写 ═══
Interceptor.attach(A("sendText"), {
  onEnter: function(args) {
    CNT.sent++;
    var msg = readStr(args[1]);
    var type = args[2].toInt32();

    console.log("");
    console.log("┌─ 发送消息 #" + CNT.sent);
    console.log("│  this = " + args[0]);
    console.log("│  type = " + type + (type === 0 ? " (普通)" : type === 1 ? " (特殊)" : ""));
    console.log("│  msg  = " + JSON.stringify(msg));
    console.log("└─");

    // 替换内容
    if (CONFIG.replace !== null && msg) {
      var r = writeStr(args[1], CONFIG.replace);
      if (r.ok) {
        console.log("   [已替换] \"" + msg + "\" → \"" + CONFIG.replace + "\"");
      } else {
        console.log("   [替换失败] " + r.msg);
      }
    }

    send({ ev:"chat", n:CNT.sent, type:type, msg:msg });
  }
});
console.log("✓ 发送消息");

// ═══ 2. 冷却检查 ═══
Interceptor.attach(A("canChat"), {
  onEnter: function(args) {
    CNT.cool++;
    if (CNT.cool <= 3) {
      console.log("[冷却检查 #" + CNT.cool + "]");
      // 从反汇编：add rcx,0x248 之后比较 [rbx+0x1f0]
      try {
        var p = args[0].add(0x248);
        var vals = [];
        for (var k = 0x1e0; k <= 0x210; k += 4) {
          var v = p.add(k).readU32();
          if (v < 100000) vals.push("+0x" + k.toString(16) + "=" + v);
        }
        console.log("   " + vals.join("  "));
      } catch(e) {}
    }
  }
});
console.log("✓ 冷却检查");

// ═══ 3. 私聊 ═══
Interceptor.attach(A("privSend"), {
  onEnter: function(args) {
    CNT.priv++;
    var msg = readStr(args[1]);
    console.log("┌─ 私聊 #" + CNT.priv);
    console.log("│  msg = " + JSON.stringify(msg));
    console.log("└─");
    send({ ev:"priv", n:CNT.priv, msg:msg });
  }
});
console.log("✓ 私聊");

// ═══ 4. 好友界面 ═══
Interceptor.attach(A("friendUI"), {
  onEnter: function(args) {
    console.log("[好友界面] this=" + args[0]);
    // 尝试读玩家名
    try {
      var n = readStr(args[1]);
      if (n) console.log("   玩家: " + n);
    } catch(e) {}
  }
});
console.log("✓ 好友界面");

// ═══ 5. 发起私聊 ═══
Interceptor.attach(A("privClick"), {
  onEnter: function(args) {
    console.log("[发起私聊]");
    for (var i = 0; i < 3; i++) {
      var s = readStr(args[i]);
      if (s) console.log("   arg[" + i + "] = " + JSON.stringify(s));
    }
  }
});
console.log("✓ 发起私聊");

console.log("");
console.log("就绪。");
console.log("  CONFIG.replace = \"文本\"   可替换发送内容");
