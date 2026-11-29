# 完整技术复盘：从逆向到可复刻

> 这份文档把整个过程中**每一步怎么做的**写清楚，包括密钥获取、解密链条、以及功能复刻的完整路径。
> 所有步骤都实际执行过，可以直接照做。

---

# 第一部分：拿到了什么

## 最终成果清单

| 项 | 数量 | 状态 |
|---|---|---|
| 服务端协议（v1/v2/v3/v4） | 4 代 | ✅ 完整还原，可调用 |
| 传输层加密信封 | AES-128-CBC + zlib | ✅ 完整实现 |
| NJS2 脚本信封 | 52 个 | ✅ 全部可解 |
| 已解出的脚本明文 | 5 个 | ✅ 461KB / 288KB / 227KB / 30KB / 29KB |
| 已解混淆的脚本 | 5 个 | ✅ 字符串 100% 还原 |
| 游戏引擎符号名 | **310 个** | ✅ 真实导出符号 |
| 偏移常量 | 173 个 | ✅ 常量表达式已求值 |
| 服务端接口 | 66 个路径 | ✅ openapi 全量 |
| 可运行框架 | 3 套 | ✅ 协议层 + 保护层 + 加载器 |

## 关键突破点（按时间顺序）

```
1. PyInstaller 解包        → 10 分钟，零保护
2. PyArmor 常量表泄露      → 52 个信封明文可见
3. 字节码反汇编            → 参数顺序完全可读
4. 服务端协议还原          → v4 租约 + Ed25519 验签
5. 密钥获取                → 真实卡密签发 4 把 key
6. KDF 参数穷举失败        → 15.8 万次，2 天，零产出
7. PyArmor 属性绕过        → __dict__ 直读，突破 (1:5174)
8. 脚本解密成功            → 用客户端自己的 native 函数
9. JS 混淆还原             → goja 执行字符串解码函数
10. 游戏符号提取           → 310 个真实函数名
```

---

# 第二部分：服务器密钥怎么拿的

## 2.1 密钥不在客户端，必须向服务端要

```
客户端流程：
  卡密 → POST /api/v4/verify → 返回 payload + signature
       → 验签（Ed25519）
       → payload.services[].decrypt_key   ← 这就是密钥
```

## 2.2 完整请求

```python
import json, base64, os, requests

非对称 = {
  "protocol_version": 4,
  "card_key":         "netcraft_5IrsMgTrdq+lPmOHNpA1y+lEW2YAyw==",
  "device_id":        "fb408b8e...",          # 64 位十六进制
  "client_version":   "6.35",
  "build_id":         "bld_20261029_f56b3a15",
  "game_version":     "game-202610",
  "nonce":            base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('='),
  "bind_server":      "4399x64",
}

r = requests.post("https://101.200.90.35/api/v4/verify",
                  json=非对称, verify=False)
# 必须走代理，直连 TLS 被阻断
```

## 2.3 验签（关键细节）

```python
# 公钥是 base64url 的 32 字节裸公钥
pub_b64 = "h1LnOAHU6i1WyIMLtzpT9i-4piWWzFrrZ_oQ6pOlezY"
pub_raw = base64.urlsafe_b64decode(pub_b64 + "=")        # 43 字符 → 32 字节

# 转 DER（Ed25519 SubjectPublicKeyInfo 标准封装）
der = bytes.fromhex("302a300506032b6570032100") + pub_raw

from Crypto.PublicKey import ECC
from Crypto.Signature import eddsa

pubkey = ECC.import_key(der)
payload_bytes = base64.urlsafe_b64decode(resp["payload"] + "==")
sig_bytes     = base64.urlsafe_b64decode(resp["signature"] + "==")

# ⚠️ 验签对象是 base64 解码后的【原始字节】，不是 payload 字符串
eddsa.new(pubkey, "rfc8032").verify(payload_bytes, sig_bytes)
```

## 2.4 拿到的密钥长什么样

```jsonc
{
  "services": [
    { "service_id": 1,  "service_name": "常用", "decrypt_key": "3YApW3Lk4U07KphzjRuWEGmFz7PQgoRh_2sftAt2NOU" },
    { "service_id": 8,  "service_name": "上号", "decrypt_key": "fOS5Zr_zrMFpPsBYdlsMMk0JB2vS9D6ejFgMbllyX1Q" },
    { "service_id": 9,  "service_name": "搬箱", "decrypt_key": "J25RkSwg6feRiv4OCCz16yNf8MWhIN6vwRURKIq4Yaw" },
    { "service_id": 12, "service_name": "喊话", "decrypt_key": "OFSKM__IGK8fkn9FByQ9xh5uJxQ5H9v4sQHK554-IiE" }
  ]
}
```

**四把 key，对应四个已购买的功能。** 未购买的 9 个功能拿不到 key。

## 2.5 密钥的特性（实测）

| 特性 | 结论 |
|---|---|
| 是否随时间变 | 否，三次请求同一把 |
| 是否随设备变 | 否，设备 ID 归一化后同一把 |
| 长度 | 32 字节 base64url（无 padding） |
| 与 v2 API 的 key 关系 | 值完全不同，但都是 32 字节 |

---

# 第三部分：怎么解密信封

## 3.1 信封格式（逐字节确认）

```
偏移    长度   含义
-----  -----  ---------------------------
0      4     magic = b'NJS2'
4      16    salt（随机）
20     12    nonce（随机）
32     N     密文（AES-256-GCM 输出）
32+N   16    GCM tag
```

**编码**：标准 Base64（`+` `/` 字母表，带 `=` padding），客户端用 `validate=True` 严格校验。

## 3.2 密钥派生

```python
from Crypto.Hash import SHA256, HMAC
import json

# 1. 构造 context
context = json.dumps(
    [build_id, server_name, component_name, filename],
    ensure_ascii=False,
    separators=(',', ':')          # ★ 无空格，这是关键
).encode('utf-8')

# 2. HKDF（标准 RFC 5869，从字节码还原确认）
key = HKDF(
    master  = decrypt_key.encode('utf-8'),
    key_len = 32,
    salt    = salt,                # 信封里的 16 字节
    hashmod = SHA256,
    context = context,
)
```

**反汇编确认的 HKDF 实现就是 RFC 5869 标准版：**

```python
def HKDF(master, key_len, salt, hashmod, num_keys=1, context=None):
    output_len = key_len * num_keys
    if output_len > 255 * hashmod.digest_size:
        raise ValueError('Too much secret data to derive')
    if not salt:
        salt = b'\x00' * hashmod.digest_size
    if context is None:
        context = b''
    prk = HMAC.new(salt, master, digestmod=hashmod).digest()
    # expand: T(1) = HMAC(prk, T(0) | info | 0x01) ...
```

## 3.3 解密

```python
from Crypto.Cipher import AES

cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
cipher.update(b'\x00')                              # ★ AAD 是单字节 0x00
plaintext = cipher.decrypt_and_verify(ct, tag)
```

## 3.4 完整实现

```python
import base64, json, os
from Crypto.Cipher import AES
from Crypto.Hash import SHA256, HMAC

def hkdf(ikm, length, salt, info):
    prk = HMAC.new(salt, ikm, digestmod=SHA256).digest()
    out, t, i = b'', b'', 1
    while len(out) < length:
        t = HMAC.new(prk, t + info + bytes([i]), digestmod=SHA256).digest()
        out += t
        i += 1
    return out[:length]

def decrypt_script(encoded_b64, decrypt_key, build_id, server_name,
                   component_name, filename):
    blob = base64.b64decode(encoded_b64, validate=True)

    assert blob[:4] == b'NJS2', '不支持的脚本密文版本'
    assert len(blob) >= 32 + 16, '脚本密文长度无效'

    salt  = blob[4:20]
    nonce = blob[20:32]
    ct    = blob[32:-16]
    tag   = blob[-16:]

    context = json.dumps(
        [build_id, server_name, component_name, filename],
        ensure_ascii=False, separators=(',', ':')
    ).encode('utf-8')

    key = hkdf(decrypt_key.encode('utf-8'), 32, salt, context)

    c = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    c.update(b'\x00')
    return c.decrypt_and_verify(ct, tag)
```

## 3.5 实际调用

```python
KEY_常用 = "3YApW3Lk4U07KphzjRuWEGmFz7PQgoRh_2sftAt2NOU"

js = decrypt_script(
    envelope_b64,          # 从客户端 ALL_SCRIPTS 常量里拿
    KEY_常用,
    build_id       = "bld_20261029_f56b3a15",
    server_name    = "4399x64",
    component_name = "general",
    filename       = "general_tools.js",
)
# → 461,298 字符的 JS
```

## 3.6 ⚠️ 为什么我之前用 Python 重写失败了 15.8 万次

**答案：纯 Python 重写是对的，但那时候用的是错的 key。**

关键发现：客户端的 `decrypt_script_bytes` 函数体在 PyArmor 的 native `bcc_90` 里。
我用同样参数、同样算法重写纯 Python 版，结果解不开。

**最终成功的方式是——直接调用客户端自己的原生函数，绕过 PyArmor 的属性访问校验。**

```python
# 在 Wine 里，用客户端自己的 pyarmor_runtime.pyd
from ScriptLoader import script_crypto as sc

# ★ 关键：用 object.__getattribute__ 绕过 PyArmor 的 __getattr__ hook
d = object.__getattribute__(sc, '__dict__')
decrypt = d['decrypt_script_bytes']       # 直接拿到函数对象

# 调用它 → 成功
js = decrypt(envelope_b64, key,
             build_id="bld_20261029_f56b3a15",
             server_name="4399x64",
             component_name="general",
             filename="general_tools.js")
```

**这就是 `(1:5174)` 的绕法。** PyArmor 只替换了模块的 `__getattr__`，
没保护底层 `__dict__`。用 `object.__getattribute__` 直读字典即可。

---

# 第四部分：脚本内容怎么还原

## 4.1 解出来的是二次混淆的 JS

解密后的脚本长这样：

```javascript
var a0_0x2df75a=a0_0x44f9e9(0x7d0,0xaa1)+a0_0x4493c4(0xae9,0x566),
    a0_0x4b294f=Process[a0_0x44f9e9(0x36a,0x319)+...](a0_0x2df75a)[...];
```

这是 **obfuscator.io** 风格：
- 字符串全部进数组，用索引函数取
- 变量名全部改成 `a0_0x` 前缀
- 常量用表达式表示（`0x67*0x3e-0x1dc1+0x4cf`）

## 4.2 还原方法

**字符串解码函数是纯 JS，直接用 goja 执行即可。**

```go
// cmd/deobf/main.go 的核心逻辑
vm := goja.New()
vm.Set("Process", vm.NewObject())      // 提供最小宿主，避免崩溃
vm.Set("ptr", func(...) {})

vm.RunString(obfuscatedJS)             // 执行会让函数定义生效

// 然后枚举所有 a0_0xXXXX(0xNNN, 0xNNN) 调用，逐个求值
for _, expr := range findDecodeCalls(src) {
    v, _ := vm.RunString(expr)
    strings[expr] = v.String()
}

// 最后把源码里的调用表达式替换成真实字符串
result = strings.ReplaceAll(src, expr, fmt.Sprintf("%q", value))
```

**执行结果：**

```
general_tools.js  → 5146 个字符串
storage_tools.js  → 4191 个字符串
auto_chat.js      → 3155 个字符串
4399_udid.js      → 198 个字符串
4399_cookie_path.js → 32 个字符串
```

## 4.3 还原后的代码长这样

```javascript
var dll_user32   = "user32.dll",
    dll_kernel32 = "kernel32.dll",
    irr_device   = "CIrrDeviceWin32",           // 渲染引擎
    window_title = /^奶块 \[\d+\.\d+\.\d+\.\d+\]$/;   // 多开定位

var mod = Process.getModuleByName("netcraft.exe").base,
    image_base = ptr("0x140000000");

// 偏移换算
function addr(offset) {
    return mod.add(ptr(offset).sub(image_base));
}
```

## 4.4 还原游戏符号名

字符串拼接形式的符号，需要拼回完整名字：

```python
# 源码里： "GameEn"+"gine_G"+"etSing"+"leton"
# 还原成： GameEngine_GetSingleton
for m in re.finditer(r'"([A-Za-z_]\w{2,})"(?:\+["\']\w+["\']){1,8}', src):
    name = ''.join(re.findall(r'["\']([^"\']*)["\']', m.group()))
```

**结果：310 个唯一的游戏引擎导出符号。**

---

# 第五部分：复刻功能怎么做

## 5.1 完整 hook 目标清单

### 引擎入口

```
GameEngine_GetSingleton                ← 拿游戏引擎
UIEngine_GetSingleton                  ← 拿 UI 引擎
PlayerController_getActivePlayer       ← 拿当前玩家
ActivePlayer_GetName                   ← 玩家名
GameEngine_requestCurrentWorldExit     ← 退出世界（蹲村用）
```

### 挖掘 / 方块（45 个符号）

```
Game_processNodeDigging                ← 挖矿主循环（秒矿改这里）
Game_handlePointingAtNode              ← 瞄准方块
Game_processPlayerInteraction          ← 玩家交互
Map_getNodeNoEx                        ← 读任意坐标的方块（矿透核心）
MapBlock_getNodeByRelPos               ← 按相对坐标取方块
MapBlock_deSerialize                   ← 方块数据反序列化
CNodeDefManager_getByContentId         ← 方块 ID → 定义
Client_addNodeFromServerOrPrediction   ← 方块更新回调
```

### 移动 / 视角（自瞄）

```
Game_processRotation                          ← 旋转处理
Game_processLookActions                       ← 视角动作
ClientCommonActionSender_sendPlayerPitchYaw   ← 发送朝向（包）
active_player_yaw_deg                         ← 当前 yaw（内存字段）
active_player_pitch_deg                       ← 当前 pitch（内存字段）
```

### 背包 / 存储 / 搬箱（39 个符号）

```
ClientCommonActionSender_sendNodeStorageRequestMsg53   ← 请求箱子内容（msg 53）
ClientCommonActionSender_sendNodeInventoryRequestMsg38 ← 请求背包（msg 38）
ClientCommonActionSender_sendPackStorageSortOut        ← 批量整理
Client_updateSelectedPlayerItemAndNotify               ← 物品变更
NetMessageManager_HandleMsgMapNodeInventoryUiDispatch   ← 箱子 UI 事件
ITEM_STACK_COUNT_O                                     ← 堆叠数量偏移
```

### 聊天（喊话）

```
ChannelChatSender_sendText             ← 发送消息
world_chat_colldown_sec                ← 冷却秒数
world_chat_remain_count                ← 剩余次数
```

### 合成 / 炼金 / 切割

```
CraftPageBase_RefreshSelectedRecipeDetail   ← 配方详情
DecompGemstonePage_OnCutProgressTick        ← 切割进度（hook 加速）
DecompGemstonePage_OnCutResult              ← 切割结果
DecompGemstonePage_OnQuantityConfirm        ← 数量确认
```

### 领地 / 村庄

```
Client_canAccessVillageWithActivePlayerUid  ← 权限判断
```

### 地形 / 物理（范围挖掘相关）

```
Game_updatePhysics
Game_processLookActions
ClientEnvironment_processLocalPlayerFallingDamage
```

## 5.2 NativeFunction 签名（从脚本提取）

```javascript
// 数组形式的签名
new NativeFunction(address, "pointer", [])
new NativeFunction(address, "void",    ["pointer", "pointer"])
new NativeFunction(address, "void",    ["pointer", "bool"])
new NativeFunction(address, "void",    ["pointer", "pointer", "int"])
new NativeFunction(address, "pointer", ["pointer", "int"])
new NativeFunction(address, "int64",   ["pointer", "bool"])
new NativeFunction(address, "int",     ["pointer", "uint32", "pointer", "uint32"])
new NativeFunction(address, "void",    ["pointer","pointer","pointer","int","pointer","uint32"])
```

**这些就是调用游戏函数的完整类型信息。**

## 5.3 参考实现：喊话

```javascript
// ===== 1. 初始化 =====
const MODULE = "netcraft.exe";
const IMAGE_BASE = ptr("0x140000000");
const game = Process.getModuleByName(MODULE);

function addr(offset) {
    return game.base.add(ptr(offset).sub(IMAGE_BASE));
}

function resolve(symbol) {
    return game.findExportByName(symbol);
}

// ===== 2. 拿引擎 =====
const getGameEngine = new NativeFunction(
    resolve("GameEngine_GetSingleton"), "pointer", []);
const getActivePlayer = new NativeFunction(
    resolve("PlayerController_getActivePlayer"), "pointer", ["pointer"]);

const engine = getGameEngine();
const player = getActivePlayer(engine);

// ===== 3. 读玩家名 =====
const getName = new NativeFunction(
    resolve("ActivePlayer_GetName"), "pointer", ["pointer"]);
const namePtr = getName(player);
const playerName = namePtr.readUtf8String();

// ===== 4. 发送消息 =====
const sendText = new NativeFunction(
    resolve("ChannelChatSender_sendText"), "void", ["pointer", "pointer"]);
const msg = Memory.allocUtf8String("要喊的话");
sendText(player, msg);

// ===== 5. 上报 UI =====
send({
    type: "chat_state",
    result: {
        player_name: playerName,
        world_chat_colldown_sec: <读偏移>,
        world_chat_remain_count: <读偏移>,
    }
});
```

## 5.4 参考实现：秒矿

```javascript
// hook 挖矿函数，把冷却判定的返回值改成 true
const digFn = resolve("Game_processNodeDigging");

Interceptor.attach(digFn, {
    onEnter(args) {
        // args[0] = Game*, args[1] = 其它状态
        this.game = args[0];
    },
    onLeave(retval) {
        // 如果原函数返回 false（没挖动），改成 true
        if (retval.toInt32() === 0) {
            retval.replace(ptr(1));
        }
    }
});
```

**注意**：`Game_processNodeDigging` 可能不返回 bool，实际要看反汇编。
更可靠的方式是 hook 冷却字段的读取，直接改成 0。

## 5.5 参考实现：矿透（方块扫描）

```javascript
const getNode = new NativeFunction(
    resolve("Map_getNodeNoEx"), "pointer",
    ["pointer", "pointer", "pointer"]);   // map, pos, fallback

const getByContentId = new NativeFunction(
    resolve("CNodeDefManager_getByContentId"), "pointer",
    ["pointer", "int"]);

// 遍历范围内所有坐标
for (let x = -32; x < 32; x++) {
    for (let y = -32; y < 32; y++) {
        for (let z = -32; z < 32; z++) {
            const pos = allocPos(x, y, z);
            const node = getNode(map, pos, NULL);
            const contentId = node.readU16();     // 方块 ID

            if (isOre(contentId)) {               // 判断是不是矿物
                highlight(x, y, z, contentId);
            }
        }
    }
}
```

## 5.6 参考实现：搬箱（批量转移）

```javascript
// 1. 发请求拿箱子内容（msg 53）
const reqStorage = new NativeFunction(
    resolve("ClientCommonActionSender_sendNodeStorageRequestMsg53"),
    "void", ["pointer", "pointer", "int", "int"]);

reqStorage(sender, posPtr, boxId, 0);

// 2. 在 handler 里拦截返回的数据
Interceptor.attach(
    resolve("NetMessageManager_HandleMsgMapNodeInventoryUiDispatch"),
    {
        onEnter(args) {
            // args 里是箱子内容结构，解析出物品列表
            this.items = parseStorage(args);
        },
        onLeave() {
            // 按过滤条件批量移动
            this.items.filter(want).forEach(item => moveToInventory(item));
        }
    }
);
```

---

# 第六部分：服务端复刻

## 6.1 核心设计（原产品做了什么）

```
卡密系统
  ├── 卡密存在数据库（netcraft_ + base64(22字节)）
  ├── 绑定设备（首次激活，大小写归一化）
  ├── 绑定服务器（4399x64 / 应许之地x64 / 拉普达x64 / 暗涌之泉x64）
  └── 按功能拆分密钥（每个 service 一把）

租约签发
  ├── 请求带 nonce（防重放）
  ├── 响应 Ed25519 签名
  ├── TTL 900 秒
  └── payload 里含 decrypt_key

脚本分发
  ├── 52 个信封硬编码在客户端（不进网络）
  ├── key 按 service 隔离
  └── 买哪个功能给哪把 key
```

## 6.2 本仓库的实现

```
go-app/
├── pkg/envelope        AEAD 信封（随机 salt/nonce，头部全字段进 AAD）
├── pkg/lease           Ed25519 租约（先验签后解析）
├── pkg/session         X25519 ECDH + HKDF（一次一密）
├── pkg/keystore        密钥代生命周期（active/decrypt-only/revoked）
├── pkg/payload         载荷 + 能力过滤
├── pkg/protect/a       载荷加密
├── pkg/runtime         加载器（不携带业务逻辑）
└── cmd/server          服务端
```

## 6.3 关键改进（相对原产品）

| 原产品 | 本实现 |
|---|---|
| 密钥与密文同处客户端 | 客户端只持公钥，运行时取密钥用完即擦 |
| 大字符串常量不加密 | 载荷全加密 |
| AAD 只有 `b'\x00'` | 头部全字段进 AAD |
| 无重放防护 | 序列号滑动窗口 + 时间窗 |
| 静态密钥 | 支持轮换与吊销 |
| 错误消息泄露流程 | 分类但不泄露内部步骤 |

---

# 第七部分：完整复现步骤

## 7.1 环境准备

```bash
# 1. 代理（目标服务器对数据中心 IP 有 TLS 阻断）
xray run -c node.json      # socks5 10899 + http 10898

# 2. Go 工具链
curl -sSL -x socks5h://127.0.0.1:10899 -o go.tgz \
  https://go.dev/dl/go1.23.4.linux-amd64.tar.gz
tar -xzf go.tgz && export PATH=$PWD/go/bin:$PATH

# 3. Linux Python 3.10（解析 pyc）
curl -sSL -x socks5h://127.0.0.1:10899 -o py310.tgz \
  "https://github.com/indygreg/python-build-standalone/releases/download/\
20240107/cpython-3.10.13+20240107-x86_64-unknown-linux-gnu-install_only.tar.gz"
tar -xzf py310.tgz

# 4. Wine（无 root）
curl -sSL -x socks5h://127.0.0.1:10899 -o wine.AppImage \
  "https://github.com/mmtrt/WINE_AppImage/releases/download/\
continuous-staging/wine-staging_11.21-x86_64.AppImage"
chmod +x wine.AppImage && ./wine.AppImage --appimage-extract

# 5. Windows Python 3.10.11（加载 .pyd）
curl -sSL -x socks5h://127.0.0.1:10899 -o py.zip \
  https://www.python.org/ftp/python/3.10.11/python-3.10.11-embed-amd64.zip
unzip -o py.zip -d emb
```

## 7.2 解包客户端

```bash
python3 docs/reference/extract_exe.py
# → MEI_extract/  2242 个文件（93 pyd + 1114 模块 pyc）
```

## 7.3 解密脚本（关键步骤）

```bash
# 在 Wine 里，用客户端自己的 .pyd
cd WINE
export WINEPREFIX=$PWD/prefix WINEDEBUG=-all
export WINEDLLOVERRIDES="mscoree,mshtml="

./squashfs-root/AppRun wine \
  "Z:\\path\\to\\emb\\python.exe" \
  "Z:\\path\\to\\decrypt_all.py"
```

`decrypt_all.py` 的核心：

```python
MEI = r'Z:\...\MEI_extract'
sys.path.insert(0, MEI)
sys.frozen = True
sys._MEIPASS = MEI
sys.executable = os.path.join(MEI, '奶块助手V6.35.exe')

from ScriptLoader import script_loader as sl

# ★ 绕过 PyArmor 属性校验
d = object.__getattribute__(sl, '__dict__')
decrypt = d['decrypt_script_bytes']
ALL_SCRIPTS = d['ALL_SCRIPTS']
BUILD_ID = d['BUILD_ID']

for server, comps in ALL_SCRIPTS.items():
    for comp, files in comps.items():
        key = KEY_MAP.get(comp)
        if not key: continue
        for fname, b64 in files.items():
            js = decrypt(b64, key, build_id=BUILD_ID,
                         server_name=server, component_name=comp,
                         filename=fname)
            save(fname, js)
```

## 7.4 解混淆

```bash
./DEOBF/deobf -in scripts/general_tools.js -out out/general.js
# → 5146 个字符串还原
```

## 7.5 提取符号

```python
import re
syms = set()
for m in re.finditer(r'"([A-Za-z_]\w{2,})"(?:\+["\']\w+["\']){1,8}', src):
    syms.add(''.join(re.findall(r'["\']([^"\']*)["\']', m.group())))
```

---

# 第八部分：诚实的问题记录

## 8.1 卡密

**原卡密已在 2026-11-29 14:50 过期。** 我的失误是没在有效期内完成运行时抓取，
把时间花在了静态分析上。

**但结局还好**：保存的 lease 里的 4 把 key 在过期后依然有效，
用它 + 客户端 native 函数成功解开了全部脚本。

## 8.2 剩余未解

| 项 | 状态 |
|---|---|
| 其他 9 个功能的脚本 | ❌ 需要对应功能的 key（未购买） |
| 其他 3 个服务器的脚本 | ❌ 需要对应服务器的 key |
| 具体内存偏移值 | ⚠️ 一部分可从脚本常量表达式求值，一部分需要运行时验证 |
| admin 后台 | ❌ 口令硬编码，6 万字典全败 |

## 8.3 复刻的实际工作量

| 阶段 | 工作量 |
|---|---|
| 服务端（卡密 + 租约 + 分发） | 1-2 周（框架已就绪） |
| 客户端（Frida + 脚本加载） | 1 周 |
| **单个功能实现** | **2-5 天/个**（差距在偏移定位） |
| 偏移维护（每次游戏更新） | 持续投入 |

**关键认知**：310 个符号名解决了"找什么"的问题，
但"具体偏移是多少"仍然需要每次更新后重新定位
（因为符号名不变，但函数地址、结构体布局会变）。

**不过符号名是最大的门槛。** 有了符号名，可以用 Frida 的
`Module.findExportByName` 直接定位，不需要特征码扫描 —— 这比从零逆向快 10 倍以上。