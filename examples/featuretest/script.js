// ============================================================
// 功能测试脚本：模拟一个真实的业务功能
// 由服务端下发，客户端只有加载器
// ============================================================

hostLog("info", "=== 功能测试开始 ===");

// 1. 基础信息
var session = hostCall("get_session");
hostLog("info", "会话: " + session.session_id);
hostLog("info", "服务器: " + session.server_name);
hostLog("info", "玩家: " + session.player_name);

// 2. 列出可用能力（服务端裁剪后下发）
var caps = hostCall("list_capabilities");
hostLog("info", "能力数: " + caps.length);
for (var i = 0; i < caps.length; i++) {
    hostLog("info", "  [" + i + "] " + caps[i].name + " (v" + caps[i].version + ")");
}

// 3. 模拟一次挖掘操作（不触碰任何真实游戏）
var dig = hostCall("simulate_dig", { x: 10, y: 64, z: -20 });
hostLog("info", "挖掘结果: " + JSON.stringify(dig));

// 4. 模拟方块扫描（矿透逻辑的核心：遍历 + 筛选）
var ores = hostCall("scan_region", {
    min: { x: -8, y: 0, z: -8 },
    max: { x: 8,  y: 16, z: 8 },
});
hostLog("info", "扫描到 " + ores.found + " 个矿物，耗时 " + ores.ms + "ms");
for (var j = 0; j < ores.samples.length; j++) {
    hostLog("info", "  " + ores.samples[j]);
}

// 5. 模拟喊话：检查冷却 + 发送
var cd = hostCall("chat_cooldown");
hostLog("info", "喊话冷却剩余: " + cd.sec + " 秒，可用次数: " + cd.remain);
if (cd.remain > 0) {
    var sent = hostCall("send_chat", "测试喊话内容");
    hostLog("info", "发送结果: " + sent.ok + " (" + sent.msg + ")");
} else {
    hostLog("warn", "次数不足，跳过发送");
}

// 6. 上报最终状态
hostCall("report_state", {
    digs: 1,
    ores_found: ores.found,
    chat_sent: cd.remain > 0 ? 1 : 0,
});

hostLog("info", "=== 功能测试结束 ===");
