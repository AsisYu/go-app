# 功能测试：完整链路验证

用本仓库的加密框架跑一遍**真实业务功能**的样子：
服务端加密下发 → 客户端验签解密 → 执行脚本 → 上报结果。

## 运行

```bash
go run ./examples/featuretest
```

## 实测输出

```
[服务端] 主密钥: _R6LS8yyxzM297kB...
[服务端] 公钥:   QnwlfCuiaRBqeiyU...
[服务端] 脚本 1881 字节 → 密文 1939 字节
[服务端] 已签名（Ed25519，64 字节）
[服务端] 下发 2778 字节（含签名）

[客户端] 开始启动流程

  [info ] 载荷验签通过，长度=1939
  [info ] 解密完成，源码 1881 字节，引擎 goja/es
  [info ] === 功能测试开始 ===
  [info ] 会话: sess_demo123
  [info ] 服务器: demo-server
  [info ] 玩家: TestPlayer
  [info ] 能力数: 3
  [info ]   [0] dig (v1)
  [info ]   [1] scan (v2)
  [info ]   [2] chat (v1)
  [info ] 挖掘结果: {"ok":true,"block":"stone","duration":0.03, ...}
  [info ] 扫描到 7 个矿物，耗时 6ms
  [info ]   iron_ore @ (2, 8, 3)
  [info ]   gold_ore @ (-5, 12, 1)
  [info ]   diamond @ (7, 5, -6)
  [info ]   coal @ (0, 3, 0)
  [info ] 喊话冷却剩余: 0 秒，可用次数: 5
  [info ] 发送结果: true (已发送: 测试喊话内容)
  [info ] === 功能测试结束 ===

  simulate_dig         1 次
  scan_region          1 次
  chat_cooldown        1 次
  send_chat            1 次
  report_state         1 次
  get_session          1 次
  list_capabilities    1 次
  总计                   7 次

[统计] 全链路耗时 3.83ms（含加密/签名/解密/执行）
[统计] 内存擦除: 密钥 32 字节 + 明文 1881 字节已归零
[结果] 全部环节通过
```

## 测试覆盖

```bash
go test ./examples/featuretest -v
```

| 测试 | 验证什么 | 结果 |
|---|---|---|
| `TestFullChain` | 完整链路贯通，宿主被正确调用 | PASS |
| `TestTamperedCipherRejected` | 密文改一个字节 → 拒绝 | PASS |
| `TestWrongKeyRejected` | 错误密钥 → 拒绝 | PASS |
| `TestExpiredPayloadRejected` | 过期载荷 → 拒绝 | PASS |
| `TestScriptErrorPropagates` | 脚本语法错误 → 包装为 ErrEngineFailure | PASS |
| `TestHostUnknownFunctionFails` | 调用未注册的宿主函数 → 失败 | PASS |

## 脚本做了什么

`script.js` 模拟一个真实功能的骨架，**不触碰任何真实进程**：

```javascript
// 1. 拿会话信息
var session = hostCall("get_session");

// 2. 列出服务端裁剪后的能力
var caps = hostCall("list_capabilities");

// 3. 模拟挖掘
var dig = hostCall("simulate_dig", { x: 10, y: 64, z: -20 });

// 4. 模拟方块扫描（矿透的核心：遍历 + 筛选）
var ores = hostCall("scan_region", { min: {...}, max: {...} });

// 5. 模拟喊话：先查冷却，再发送
var cd = hostCall("chat_cooldown");
if (cd.remain > 0) hostCall("send_chat", "测试喊话内容");

// 6. 上报
hostCall("report_state", { digs: 1, ores_found: ores.found });
```

## 关键设计

### 宿主能力是白名单

脚本只能调用 `HostBridge.Call` 里注册的函数。调用未注册的名字会直接失败：

```go
func (h *featureHost) Call(name string, args []any) (any, error) {
    switch name {
    case "get_session": ...
    case "scan_region": ...
    // 未列出的一律拒绝
    }
    return nil, fmt.Errorf("unknown host function %q", name)
}
```

**脚本不能直接碰 Go 对象、文件系统、网络。** 这是沙箱的基础。

### 执行有超时

```go
engine := runtimejs.New()
engine.Timeout = 10 * time.Second
```

超时通过 `vm.Interrupt()` 强制中断，防死循环。

### 明文用完即擦

```go
defer wipe(key)     // 32 字节密钥
defer wipe(plain)   // 1881 字节明文
```

## 换成真实实现

把 `staticFetcher` 换成 HTTP 即可：

```go
loader := runtime.New(runtime.Config{
    Engine:   runtimejs.New(),
    Fetcher:  transport.NewHTTPSource(endpoint, deviceID, buildID),
    Verifier: leaseVerifier{},
    Host:     realHost{},
    Strict:   true,
})
loader.Boot(ctx, runtime.FetchRequest{...})
```

`examples/loader` 里已经有完整的 HTTP 实现，配合 `cmd/server` 可直接跑通网络链路。

## 想接真实游戏操作？

参考 [docs/reverse/PLAYBOOK.md](../../docs/reverse/PLAYBOOK.md) 第 5 节，
里面列出了 310 个游戏引擎符号和对应的 hook 方式。

**但注意**：那部分的宿主能力（`NativeFunction`、`Interceptor.attach`）
需要 Frida 运行时，本示例刻意没有接入——功能测试只验证**加密链路和脚本执行**，
不触碰任何真实进程。
