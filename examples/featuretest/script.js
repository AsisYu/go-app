// ============================================================
// 功能测试脚本：模拟一个真实的业务功能
// 由服务端下发，客户端只有加载器
// 宿主只暴露窄类型白名单（string/int/bool/null），不暴露对象
// ============================================================

hostLog("info", "=== 功能测试开始 ===");

var session = hostCall("get_session");
hostLog("info", "会话: " + session);

var server = hostCall("get_server");
hostLog("info", "服务器: " + server);

var player = hostCall("get_player");
hostLog("info", "玩家: " + player);

var caps = hostCall("list_capabilities");
hostLog("info", "能力: " + caps);

var dig = hostCall("simulate_dig", "10,64,-20");
hostLog("info", "挖掘结果: " + dig);

var ores = hostCall("scan_region", "-8,0,-8,8,16,8");
hostLog("info", "扫描到 " + ores + " 个矿物");

var cd = hostCall("chat_cooldown");
hostLog("info", "喊话冷却剩余: " + cd + " 秒");

var sent = hostCall("send_chat", "测试喊话内容");
hostLog("info", "发送结果: " + sent);

hostCall("report_state", "digs=1,ores=" + ores);

hostLog("info", "=== 功能测试结束 ===");
