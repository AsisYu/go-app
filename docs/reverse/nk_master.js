// ═══════════════════════════════════════════════════════════════
//  奶块主控 —— 自动抓对象 + 主动发消息 + 完整监控
// ═══════════════════════════════════════════════════════════════
var IMG = ptr("0x140000000");
var M = Process.findModuleByName("netcraft.exe");
var B = M ? M.base : IMG;

var FN = {
  sendText:     0xb0a030,   // ChannelChatSender_sendText
  updateItem:   0xaf4120,   // MultChannelPage::updateItemData
  privSend:     0xb16710,   // PrivateChatUI_sendMessage
  canChat:      0xaf725c,   // canSendWorldChatNow
  engine:       0x2ef0e0,   // GameEngine_GetSingleton (函数+0x10 处)
  strAssign:    0x302d70,   // std::string assign
};
function A(r){ return B.add(r); }

var S = {
  page: null,      // MultChannelPage*
  sender: null,    // ChannelChatSender*
  engine: null, client: null, pctrl: null,
  sent: 0, msgs: [],
};

console.log("基址 " + B);

// ── 0. RPC 先注册（防后续中断丢失）──
rpc.exports = {
  send: function(text, type) { return sendChat(text, type); },
  status: function() { return status(); },
};
console.log("✓ RPC 就绪");

// ── 1. 抓 MultChannelPage（保护式挂载）──
try {
  var probe = A(FN.updateItem).readByteArray(4);
  Interceptor.attach(A(FN.updateItem), {
  onEnter: function(a) {
    if (!S.page || S.page !== a[0]) {
      S.page = a[0];
      console.log("[抓到] MultChannelPage = " + a[0]);
      console.log("  +0xd0 (sender) = " + a[0].add(0xd0).readPointer());
      console.log("  +0xe0 (priv)   = " + a[0].add(0xe0).readPointer());
      var sd = a[0].add(0xd0).readPointer();
      if (!sd.isNull()) {
        S.sender = sd;
        console.log("  ✓ sender 就绪，可以主动发消息");
      }
    }
  }
  });
  console.log("✓ updateItem hook");
} catch(e) {
  console.log("⚠ updateItem 不可挂: " + e.message + "（可能尚未加载/未进世界）");
}

// ── 2. 抓 sender（备用路径）──
Interceptor.attach(A(FN.sendText), {
  onEnter: function(a) {
    if (!S.sender || S.sender !== a[0]) {
      S.sender = a[0];
      console.log("[抓到] sender (via sendText) = " + a[0]);
    }
    S.sent++;
    // 读消息
    try {
      var p = a[1];
      var size = p.add(0x10).readU64().toNumber();
      var cap = p.add(0x18).readU64().toNumber();
      var data = (cap > 15) ? p.readPointer() : p;
      var msg = data.isNull() ? "" : data.readUtf8String(Math.min(size+1, 300));
      S.msgs.push({type: a[2].toInt32(), msg: msg});
      console.log("[消息 #" + S.sent + "] type=" + a[2].toInt32() + " \"" + msg + "\"");
    } catch(e) {}
  }
});
console.log("✓ sendText hook");

// ── 3. 引擎链状态（定期检查）──
function refreshEngine() {
  try {
    var f = new NativeFunction(A(FN.engine), "pointer", []);
    S.engine = f();
    if (S.engine.isNull()) return false;
    S.client = S.engine.add(0xf0).readPointer();
    if (S.client.isNull()) return false;
    S.pctrl = S.client.add(0x248).readPointer();
    return !S.pctrl.isNull();
  } catch(e) { return false; }
}

// ── 4. 主动发送 ──
function sendChat(text, type) {
  if (!S.sender || S.sender.isNull()) return { ok:false, why:"sender 未就绪" };
  try {
    var obj = Memory.alloc(0x40);
    var assign = new NativeFunction(A(FN.strAssign), "pointer", ["pointer","pointer"]);
    assign(obj, Memory.allocUtf8String(text));
    var fn = new NativeFunction(A(FN.sendText), "void", ["pointer","pointer","int"]);
    fn(S.sender, obj, type || 0);
    return { ok:true };
  } catch(e) { return { ok:false, why:e.message }; }
}

// ── 5. 状态 ──
function status() {
  var inWorld = refreshEngine();
  return {
    inWorld: inWorld,
    page: S.page ? S.page.toString() : null,
    sender: S.sender ? S.sender.toString() : null,
    hp: (inWorld && S.pctrl) ? S.pctrl.add(0x330).readS32() : null,
    sent: S.sent,
    msgs: S.msgs.slice(-5),
  };
}

setInterval(function(){
  var st = status();
  console.log("── 状态: inWorld=" + st.inWorld +
              " page=" + (st.page||"无") +
              " hp=" + (st.hp===null?"-":st.hp) +
              " 消息=" + st.sent);
}, 15000);

// RPC 已在顶部注册
