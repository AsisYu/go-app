// 另一个业务脚本 —— 客户端代码完全不用改
hostLog("info", "[挖掘] 开始扫描区块");

var ores = hostCall("scan_region", {radius: 32});
hostLog("info", "[挖掘] 找到 " + ores.found + " 个矿");

for (var i = 1; i <= 3; i++) {
    hostLog("info", "[挖掘] 挖掘第 " + i + " 个");
}

hostCall("report", {action: "dig", count: 3, ores: ores.found});
hostLog("info", "[挖掘] 完成");
