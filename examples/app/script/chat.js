// 服务端下发的业务脚本 —— 客户端 exe 里没有这段代码
hostLog("info", "[业务] 会话: " + hostCall("get_session"));

// 模拟喊话：查冷却 → 发送
var cdSec = hostCall("chat_cooldown_seconds");
var cdRemain = hostCall("chat_cooldown_remaining");
hostLog("info", "[业务] 冷却 " + cdSec + "s，剩余 " + cdRemain + " 次");

if (cdRemain > 0) {
    var r = hostCall("send_chat", "这是一条测试喊话");
    hostLog("info", "[业务] 发送: " + r);
}

// 模拟扫描
var scanFound = hostCall("scan_region", 16);
var scanMS = hostCall("scan_region_ms");
hostLog("info", "[业务] 扫描 " + scanFound + " 个矿物，耗时 " + scanMS + "ms");

hostCall("report", true, cdRemain > 0, scanFound);
hostLog("info", "[业务] 完成");
