# 加载器架构（exe 不携带业务逻辑）

> 你的思路：用信封下发原程序，exe 只是解密器 + 加载器。
> 这个方向比我之前做的「加壳」对得多。

旧版 A/B 载荷只做数据保护与混淆，**不是认证或授权边界，也不能作为执行
入口**。`protect.Loader.Run` 和 `LoadAndRun` 固定返回
`ErrUnauthenticatedExecution`。本文描述的所有执行都只允许经过 envelope/v2
验签、绑定和重放检查后，由 `runtime.Loader.Execute` 发起。

## 架构

```
┌──────────────── 磁盘上的 exe（18 MB）────────────────┐
│  · 服务端 Ed25519 公钥（可公开）                      │
│  · goja JS 引擎                                       │
│  · 骨架：请求 → 验签 → 解密 → 执行 → 擦除             │
│                                                       │
│  里面没有任何业务逻辑                                 │
└───────────────────────────────────────────────────────┘
                          ↓ 每次启动
┌──────────────── 服务端 ────────────────────┐
│  · 校验设备/版本/nonce                     │
│  · 按用户生成专属变体（可插水印）          │
│  · AES-256-GCM 加密                        │
│  · Ed25519 签名                            │
│  · 记录本次下发的密文摘要（防冒认）        │
└────────────────────────────────────────────┘
```

## 关键优势

| 优势 | 说明 |
|---|---|
| exe 被拿走无损失 | 只有加载器，逆向者拿到空壳 |
| 业务逻辑随时改 | 不用重新分发 exe |
| 可按用户下发不同版本 | 每人一份带水印，泄漏可追责 |
| 可即时失效 | 服务端拒绝下发 = 程序立即不可用 |

**这比任何加壳都强**：加壳是「让磁盘上的东西难读」，这是「磁盘上根本没有」。

## 实测输出

```
[boot] 信任根: JXz77uyAImKvCZbl...
[boot] 引擎: goja/es
[boot] 开始启动流程
[done] 执行完成，宿主调用 2 次，日志 9 条
       [info] 载荷验签通过，长度=781
       [info] 解密完成，源码 723 字节，引擎 goja/es
       [info] 业务逻辑开始
       [info] hello, loader
       [info] sum = 15
       [info] host time(ms) = 1795925719473
       [info] primes < 50: 2,3,5,7,11,13,17,19,23,29,31,37,41,43,47
       [info] 业务逻辑结束
       [info] 执行完成
```

服务端日志：
```
下发程序 1DWXcB0LbB5X: 明文 723 字节 -> envelope 781 字节, key_kid=program-v1
```

## 安全校验顺序

```
1. 带外预置 Ed25519 信任根，验证 root-signed signing manifest
2. 生成客户端临时 X25519 密钥，换取签名租约
3. 先验租约签名和全部绑定项，再用 ECDH/HKDF 派生每会话密钥
4. 用签名租约的 session_id 请求 envelope/v2 程序
5. 用 signing_kid scope 限制 + TrustBundle 验签并解密
6. 只把 VerifiedPayload 交给 runtime.Execute
7. 擦除密钥与源码
```

**验签在解析与执行之前**：旧 payload/signature/key_ref 字段没有执行入口，
篡改或删除 v2 envelope 都会在进入 runtime 前失败。旧 A/B 的
`protect.Loader.Run` 也同样固定拒绝，不能作为绕过路径。

## 负面测试结果

| 攻击 | 结果 |
|---|---|
| 篡改 v2 envelope | `envelope/v2: signature verification failed` |
| 删除 v2 envelope | `program response missing envelope` |
| 只返回旧 payload/signature/key_ref | 加载器拒绝执行 |
| `/program/key` 未授权 | `401 Unauthorized` |
| `/program/key` 已授权 | `410 Gone`，不返回密钥材料 |

## 引擎选择

| 引擎 | 优点 | 缺点 |
|---|---|---|
| **goja**（当前） | 纯 Go，无 CGO，交叉编译到 Windows 无障碍 | 比 QuickJS 慢 3-5 倍 |
| QuickJS | 接近原生速度 | 需 CGO，交叉编译变复杂 |
| fake（测试用） | 零依赖，验证链路 | 不执行真实脚本 |

当前场景（每次启动执行几百行脚本）**性能不是瓶颈**，goja 够用。

## 代码结构

```
pkg/runtime/
  runtime.go       唯一执行入口：只接受 envelope/v2 VerifiedPayload
  js/engine.go     goja 实现（沙箱 + 超时中断 + 屏蔽危险全局）
  fake/engine.go   零依赖实现（测试用）
cmd/server/        /program 下发与签名密钥租约端点
examples/loader/   完整可运行演示
```

## 二次开发接口

### 换成 cgo（QuickJS）

```go
type myEngine struct{}
func (e *myEngine) Name() string { return "quickjs" }
func (e *myEngine) Execute(ctx context.Context, src []byte, host runtime.HostBridge) error {
    // 你的 QuickJS 绑定
}
```

### 换成 Lua / DSL

实现 `runtime.Engine` 即可，加载器不用改。

### 换成二进制下发（native PE/DLL）

把 `Engine.Execute` 换成「内存映射加载器」：

```go
func (e *memLoader) Execute(ctx context.Context, img []byte, host HostBridge) error {
    // Windows: NtCreateSection + ZwMapViewOfSection
    // Linux:   mmap + 手动重定位
}
```

工作量 3-6 周（重定位、导入表、TLS 回调）。

## 尚未实现（诚实说明）

| 项 | 状态 | 说明 |
|---|---|---|
| 水印注入 | ❌ | 按用户 ID 改脚本（改变量名/加死分支）—— 2-3 天 |
| 内存防 dump | ❌ | 执行时明文必然在内存，只能提高成本不能杜绝 |
| 加载器自完整性校验 | ⚠️ 占位 | `selfCheck()` 是空实现，需校验 .text 段哈希 |
| 离线模式 | ❌ | 架构本身依赖联网，无法离线 |
| 多版本灰度 | ❌ | 服务端可按 build_id 下发不同程序，未实现 |

## 必须知道的局限

**执行时刻，明文一定在内存里。** dump 工具（Process Hacker / `procdump`）能拿到。

这一点无解。但你的架构恰好缓解了它：**每次下发的密文都不同**（新 salt/nonce），dump 一次只能拿到一份，且带水印可追责。

**加壳是副产品，「业务逻辑不在磁盘上」才是真正的保护。**
