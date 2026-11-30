// ═══════════════════════════════════════════════════════════════
//  奶块主控 —— 自动抓对象 + 主动发消息 + 完整监控
// ═══════════════════════════════════════════════════════════════

// ═══ 日志双通道：send() 可靠（console 在 attach 后可能静默）═══
var __seq = 0;
function LOG(msg) {
  __seq++;
  try { send({ t: "log", n: __seq, m: msg }); } catch(e) {}
  try { console.log(msg); } catch(e) {}
}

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
var S = { page:null, sender:null, sent:0, msgs:[], slotQ:0, copyCnt:0, itemCtxCnt:0, lightCnt:0, hudCnt:0 };
var GLOBAL_CLEAR = false;
var MINE = { patchAddr:null, original:null, applied:false };
function sendChat(text, type) { return { ok:false, why:"尚未初始化" }; }
function status() { return { inWorld:false, placeholder:true }; }
function patchMining(on) { return { ok:false, why:"尚未初始化" }; }

// ── RPC 最早注册（防后续任何中断）──
rpc.exports = {
  ping: function() { return "alive"; },
  send: function(text, type) { return sendChat(text, type); },
  status: function() { return status(); },
  setclear: function(v) { GLOBAL_CLEAR = v; return v; },
  mining: function(on) { return patchMining(on); },
  miningStatus: function() { return { applied: MINE.applied, addr: MINE.patchAddr ? MINE.patchAddr.toString() : null }; },
};

var S = {
  page: null,      // MultChannelPage*
  sender: null,    // ChannelChatSender*
  engine: null, client: null, pctrl: null,
  sent: 0, msgs: [],
};

LOG("基址 " + B);

// ── 0. RPC 先注册（防后续中断丢失）──

console.log("✓ RPC 就绪");

// ── 带重试的 attach（应对游戏早期页面保护未就绪）──
function attachRetry(addr, callbacks, name, tries) {
  if (callbacks && !callbacks.__name) callbacks.__name = name || addr.toString();
  var n = tries || 5;
  function attempt(k) {
    try {
      Interceptor.attach(addr, callbacks);
      LOG("✓ " + name + " @ " + addr);
      return true;
    } catch(e) {
      if (k < n) {
        setTimeout(function(){ attempt(k+1); }, 1000);
      } else {
        LOG("✗ " + name + ": " + e.message);
      }
    }
    return false;
  }
  attempt(0);
}



// ═══ 冷却监控/清零（反汇编语义 2026-11-30）═══
// canSendWorldChatNow: this+0x248 → 内层
//   +0x1f0 = 剩余冷却秒数   +0x50c = 剩余次数
var GLOBAL_CLEAR = false;
var canChatAddr = A(0xaf725c);
attachRetry(canChatAddr, {
  onEnter: function(args) {
    try {
      var inner = args[0].add(0x248);
      var st = inner;
      var cd = st.add(0x1f0).readS32();
      var cnt = st.add(0x50c).readS32();
      if (cd > 0 || cnt <= 0) {
        LOG("[冷却] 秒=" + cd + " 次=" + cnt);
        if (GLOBAL_CLEAR) {
          st.add(0x1f0).writeS32(0);
          st.add(0x50c).writeS32(99);
        }
      }
    } catch(e) {}
  }
}, "冷却监控");


// ═══ 秒矿（2026-11-30 反汇编定案）═══
// 位置: 0x1404a6446  7e 19 (jle +0x19) → nop nop
// 逻辑: this+0x1a0 = 剩余次数，≤0 跳过挖掘；nop 后恒执行
// 安全: 只改 2 字节，可恢复（原字节 7e 19）
var MINE = {
  patchAddr: null,       // 运行时地址
  original: null,        // 原始字节 7e 19
  applied: false,
};

function patchMining(on) {
  if (!MINE.patchAddr) {
    MINE.patchAddr = B.add(0x4a6446);
    try {
      var b = MINE.patchAddr.readByteArray(2);
      MINE.original = Array.from(new Uint8Array(b));
    } catch(e) { return { ok:false, why:"读原字节失败: " + e.message }; }
  }
  try {
    if (on) {
      // 验证当前是否为 jle (7e xx)，避免重复打补丁
      var cur = Array.from(new Uint8Array(MINE.patchAddr.readByteArray(2)));
      if (cur[0] !== 0x7e) return { ok:false, why:"当前字节非 jle (" + cur[0].toString(16) + ")，可能已打补丁或版本变化" };
      Memory.protect(MINE.patchAddr, 0x10, 'rwx');
      MINE.patchAddr.writeByteArray([0x90, 0x90]);
      MINE.applied = true;
      LOG("✓ 秒矿开启（jle→nop nop）"); return { ok:true, msg:"秒矿开启" };
    } else {
      if (MINE.original) {
        Memory.protect(MINE.patchAddr, 0x10, 'rwx');
        MINE.patchAddr.writeByteArray(MINE.original);
        MINE.applied = false;
        LOG("✓ 秒矿关闭（恢复原字节）"); return { ok:true, msg:"秒矿关闭" };
      }
      return { ok:false, why:"无原始字节记录" };
    }
  } catch(e) { return { ok:false, why:e.message }; }
}


// ═══ 搬箱/炼金/物品功能（特征码 11/11 唯一命中，2026-11-30）═══
var FNX = {
  updateSelItem:   0x3309e0,   // Client_updateSelectedPlayerItemAndNotify
  packSortOut:     0x3c3f20,   // sendPackStorageSortOut（批量整理）
  damagePercent:   0x3ba130,   // sendLocalPlayerDamagePercentMsg12
  namedAction:     0x3bf8a0,   // sendNamedActionMsg32
  itemCtx:         0x702150,   // PlayerItemContext_getSingleton
  getItemBySlot:   0x709d10,   // getMainInventoryItemBySlot
  craftAction:     0x7042c0,   // SendCraftAction（炼金/合成）
  stackCopy:       0x3f0a00,   // ItemStack_copyConstruct
  stackDestroy:    0x3f1350,   // ItemStack_destroy
  quickDelete:     0x919a90,   // QuickDeleteConfirm_confirmAndSend
  recipeRefresh:   0x817a50,   // CraftPageBase_RefreshSelectedRecipeDetail
};

// 监控这些功能（带重试）
attachRetry(A(FNX.packSortOut), { onEnter: function(a){
  console.log("[整理储物] this=" + a[0] + " arg1=" + a[1]);
}}, "整理储物");

attachRetry(A(FNX.craftAction), { onEnter: function(a){
  console.log("[炼金动作] this=" + a[0] + " arg1=" + a[1] + " arg2=" + a[2]);
}}, "炼金动作");

attachRetry(A(FNX.getItemBySlot), { onEnter: function(a){
  S.slotQ = (S.slotQ||0)+1;
  if (S.slotQ <= 3) console.log("[取背包物品] slot=" + a[1] + " → " + a[0]);
}}, "取背包物品");

attachRetry(A(FNX.itemCtx), { onEnter: function(a){
  S.itemCtxCnt = (S.itemCtxCnt||0)+1;
}}, "物品上下文");

attachRetry(A(FNX.quickDelete), { onEnter: function(a){
  console.log("[快速删除确认] this=" + a[0]);
}}, "快速删除");

attachRetry(A(FNX.recipeRefresh), { onEnter: function(a){
  console.log("[配方刷新] this=" + a[0]);
}}, "配方刷新");

attachRetry(A(FNX.stackCopy), { onEnter: function(a){
  S.copyCnt = (S.copyCnt||0)+1;
}}, "物品复制");

// status 增加计数
var __oldStatus = status;
status = function() {
  var r = __oldStatus();
  r.itemOps = {
    sortOut: S.slotQ||0, copy: S.copyCnt||0, ctx: S.itemCtxCnt||0
  };
  return r;
};


// ═══ 2026-11-30 第二批（general 特征码唯一命中）═══
attachRetry(A(0x4d24d5), { onEnter: function(a){
  S.lightCnt = (S.lightCnt||0)+1;
  if (S.lightCnt <= 3) console.log("[光照/伤害处理器] #" + S.lightCnt);
}}, "光照/伤害");

attachRetry(A(0x8d4550), { onEnter: function(a){
  S.hudCnt = (S.hudCnt||0)+1;
  if (S.hudCnt <= 3) console.log("[HUD 处理] #" + S.hudCnt);
}}, "HUD处理");

rpc.exports.setclear = function(v) { GLOBAL_CLEAR = v; return v; };
rpc.exports.mining = function(on) { return patchMining(on); };
rpc.exports.miningStatus = function() { return { applied: MINE.applied, addr: MINE.patchAddr ? MINE.patchAddr.toString() : null, original: MINE.original }; };


// ── 1. 抓 MultChannelPage（保护式挂载）──
attachRetry(A(FN.updateItem), {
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
}, "updateItem");

// ── 2. 抓 sender（备用路径）──
attachRetry(A(FN.sendText), {
  onEnter: function(a) {
    if (!S.sender || S.sender !== a[0]) {
      S.sender = a[0];
      LOG("[抓到] sender = " + a[0]);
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
      LOG("[消息 #" + S.sent + "] type=" + a[2].toInt32() + " \"" + msg + "\"");
    } catch(e) {}
  }
}, "sendText");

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
    mining: MINE.applied,
  };
}

setInterval(function(){
  var st = status();
  LOG("── 状态: inWorld=" + st.inWorld +
      " page=" + (st.page||"无") +
      " hp=" + (st.hp===null?"-":st.hp) +
      " 消息=" + st.sent);
}, 15000);

// RPC 已在顶部注册
