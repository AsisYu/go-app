// 服务端下发的业务脚本 —— 客户端 exe 里没有这段代码
hostLog("info", "[业务] 会话: " + hostCall("get_session").player_name);

// 模拟喊话：查冷却 → 发送
var cd = hostCall("chat_cooldown");
hostLog("info", "[业务] 冷却 " + cd.sec + "s，剩余 " + cd.remain + " 次");

if (cd.remain > 0) {
    var r = hostCall("send_chat", "这是一条测试喊话");
    hostLog("info", "[业务] 发送: " + r.msg);
}

// 模拟扫描
var scan = hostCall("scan_region", {radius: 16});
hostLog("info", "[业务] 扫描 " + scan.found + " 个矿物，耗时 " + scan.ms + "ms");

hostCall("report", {ok: true, chat: cd.remain > 0, ores: scan.found});
hostLog("info", "[业务] 完成");
