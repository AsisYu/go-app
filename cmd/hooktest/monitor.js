// 监控模式：挂 Interceptor，统计函数调用次数和参数
var BASE = ptr("0x140000000");

var TARGETS = [
  { name: "ChannelChatSender_sendText",            rva: 0x00b0a030, desc: "发送聊天" },
  { name: "yy_MultChannelPage_canSendWorldChatNow", rva: 0x00af725c, desc: "喊话冷却检查" },
  { name: "PrivateChatUI_sendMessage",             rva: 0x00b16710, desc: "私聊发送" },
  { name: "SelectPlayerPage_onPrivateChatClick",   rva: 0x00a26920, desc: "发起私聊" },
  { name: "FriendInfoPage_initializeUi",           rva: 0x00ae2550, desc: "好友界面" },
  { name: "WorldMultChannelVcardContext_onVcardResult", rva: 0x00b09760, desc: "名片回调" }
];

console.log("=== 监控模式 ===");
var counters = {};

TARGETS.forEach(function(t) {
    var addr = BASE.add(t.rva);
    counters[t.name] = 0;
    try {
        Interceptor.attach(addr, {
            onEnter: function(args) {
                counters[t.name]++;
                console.log("[" + t.name + "] 调用 #" + counters[t.name] +
                            "  this=" + args[0] + "  arg1=" + args[1]);
            }
        });
        console.log("  挂钩成功: " + t.name + " @ " + addr);
    } catch(e) {
        console.log("  挂钩失败: " + t.name + " : " + e.message);
    }
});

console.log("\n等待调用... (游戏内触发相关操作)");

// 每 5 秒输出统计
var rounds = 0;
var timer = setInterval(function() {
    rounds++;
    var total = 0;
    Object.keys(counters).forEach(function(k){ total += counters[k]; });
    console.log("--- 第 " + rounds + " 次统计: 总计 " + total + " 次调用 ---");
    Object.keys(counters).forEach(function(k){
        if (counters[k] > 0) console.log("    " + k + ": " + counters[k]);
    });
    if (rounds >= 5) {
        clearInterval(timer);
        send({ mode: "monitor", counters: counters, total: total });
    }
}, 5000);
