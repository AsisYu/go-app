# 功能实现手册（源码逻辑 → 可用代码）

> 全部地址已在新版 exe 特征码验证。单例链需进游戏世界后激活。

## 已实现的（主控 nk_master.js）

| 功能 | 命令 | 实现方式 |
|---|---|---|
| 秒矿 | `mine on/off` | 2 字节补丁 0x1404a6446: `7e 19` → `90 90` |
| 喊话冷却清零 | `clear on/off` | 写内层对象 `+0x1f0`=0, `+0x50c`=99 |
| 主动喊话 | `send 文本 [type]` | NativeFunction(sender, &str, type) |
| 状态监控 | `st` | 引擎链: engine+0xf0→client+0x248→pctrl, HP=+0x330 |

## 监控列表（12 hook 全挂载）

整理储物 / 炼金动作 / 取背包物品 / 物品上下文 / 快速删除 /
配方刷新 / 物品复制 / 光照伤害 / HUD / updateItem / sendText / 冷却

## 待激活的自动化（参数已定死，等进世界）

### 炼金自动化
```javascript
// 链路: getSingleton → 找材料槽 → SendCraftAction
var ctx = getSingleton();                    // 0x702150
var src = getMainInventoryItemBySlot(ctx, 材料槽);  // 0x709d10
var dst = ItemStack_copyConstruct(src);      // 0x3f0a00
SendCraftAction(ctx, dst, src, 动作ID);      // 0x7042c0
ItemStack_destroy(dst);                      // 0x1403f1350
```

### 搬箱自动化
```javascript
// 链路: 读箱子内容（msg53 回调）→ 过滤 → 批量转移
// sendNodeStorageRequestMsg53 请求箱子
// NodeStorageWindow_handleInventoryPayload 收数据
// sendMoveAction_PlayerListToNodeMeta / NodeMetaToPlayerList 转移
// sendPackStorageSortOut(?, mode, str) 提交整理
```

### 自动喊话
```javascript
// hook 抓 sender → 循环:
setInterval(function(){
  if (!GLOBAL_CLEAR) return;   // 先清冷却
  sendChat(喊话文本, 0);
}, 间隔);
```

## 单例激活条件

| 单例 | 登录界面 | 进世界后 |
|---|---|---|
| GameEngine | ✗ (access violation) | ✓ |
| PlayerItemContext | ✗ (返回 0) | ✓ |
| MultChannelPage | ✗ | ✓ (聊天页创建后) |

**这就是为什么 Wine 闭环测不了主动发送——不是代码问题，是单例未初始化。**

## 地址总表（全部特征码验证）

见 `ADDR/symbol_map.json` + `GAME/storage_sigs.json` + `sig_addresses.json`
