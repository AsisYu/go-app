// 在真实游戏进程里验证符号与函数
// 用法: frida -p <pid> -l verify.js
//   或: frida netcraft.exe -l verify.js

console.log("=== 1. 模块信息 ===");
var mod = Process.getModuleByName("netcraft.exe");
console.log("模块基址: " + mod.base);
console.log("模块大小: " + mod.size);
console.log("模块路径: " + mod.path);

console.log("\n=== 2. 已验证的 6 个函数（断言字符串里有完整签名）===");
var verified = [
  ["Game::handlePointingAtNode",                   "void"],
  ["Game::processPlayerInteraction",               "void"],
  ["Inventory::deSerialize",                       "void"],
  ["MapBlock::deSerialize",                        "void"],
  ["RCharacter::init",                             "void"],
  ["UIEngine::ShowDialog",                         "pointer"],
];
verified.forEach(function(p) {
  console.log("  " + p[0] + "  (期望返回 " + p[1] + ")");
});

console.log("\n=== 3. 核心功能符号（脚本里用的名字）===");
var targets = [
  "ActivePlayer_GetName",
  "CNodeDefManager_getByContentId",
  "ClientCommonActionSender_sendNodeStorageRequestMsg53",
  "ClientCommonActionSender_sendPlayerPos",
  "ClientCommonActionSender_sendPlayerPitchYaw",
  "Client_addNodeFromServerOrPrediction",
  "Client_update",
  "GameEngine_GetSingleton",
  "GameEngine_requestCurrentWorldExit",
  "Game_handlePointingAtNode",
  "Game_processLookActions",
  "Game_processNodeDigging",
  "Game_processPlayerInteraction",
  "Game_processRotation",
  "MapBlock_deSerialize",
  "MapBlock_getNodeByRelPos",
  "Map_getNodeNoEx",
  "NetMessageManager_HandleMsgMapNodeInventoryUiDispatch",
  "PlayerController_getActivePlayer",
  "RCharacter_init",
  "UIEngine_GetSingleton",
  "UIEngine_ShowDialog",
];

var found = 0, total = targets.length;
targets.forEach(function(name) {
  var p = Module.findExportByName("netcraft.exe", name);
  if (p) {
    console.log("  [OK]   " + name + " → " + p);
    found++;
  } else {
    console.log("  [MISS] " + name);
  }
});
console.log("\n导出表命中: " + found + "/" + total);

console.log("\n=== 4. RTTI 类型（验证类存在）===");
var types = [
  "yy::GameEngine", "ClientEnvironment", "CNodeDefManager",
  "MapBlock", "Map", "Game", "Client", "Inventory",
  "PlayerAvatarManager", "ModuleEngine", "UIEngine",
  "NetMessageManager", "ChannelChatSender",
];
var rttiFound = 0;
Memory.enumerateRanges("r--").forEach(function(r) {
  // RTTI 名字在只读段
});
types.forEach(function(t) {
  // 搜索类型名字符串
  var pat = t.split("").map(function(c) {
    return c.charCodeAt(0).toString(16).padStart(2, "0");
  }).join(" ");
  var hits = Memory.scanSync(mod.base, mod.size, pat);
  if (hits.length > 0) {
    console.log("  [OK]   " + t + "  (" + hits.length + " 处引用)");
    rttiFound++;
  } else {
    console.log("  [MISS] " + t);
  }
});
console.log("\nRTTI 命中: " + rttiFound + "/" + types.length);

console.log("\n=== 5. 字符串定位（脚本可能用的方式）===");
var strings = [
  "Game::handlePointingAtNode",
  "Game::processNodeDigging",
  "ChannelChatSender",
  "ActivePlayer",
];
strings.forEach(function(s) {
  var pat = s.split("").map(function(c) {
    return c.charCodeAt(0).toString(16).padStart(2, "0");
  }).join(" ");
  var hits = Memory.scanSync(mod.base, mod.size, pat);
  console.log("  " + s + " → " + hits.length + " 处" +
              (hits.length > 0 ? "  首个: " + hits[0].address : ""));
});

console.log("\n=== 完成 ===");
