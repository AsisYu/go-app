# 加载器架构（exe 不携带业务逻辑）

> 你的思路：用信封下发原程序，exe 只是解密器 + 加载器。
> 这个方向比我之前做的「加壳」对得多。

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
[boot] 服务端公钥: JXz77uyAImKvCZbl...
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
下发程序 1DWXcB0LbB5X: 明文 723 字节 → 密文 781 字节, keyRef=program/main
```

## 安全校验顺序

```
1. 校验配置完整（缺依赖直接报错）
2. 校验载荷未过期
3. 解码 payload/signature
4. ★ 验签（未通过前不解密、不解析）
5. 请求密钥
6. AES-256-GCM 解密 + keyRef 校验
7. 交给引擎执行
8. 擦除密钥与源码
```

**第 4 步在前**：解析器漏洞、整数溢出、内存耗尽都无法在签名未通过时被触达。

## 负面测试结果

| 攻击 | 结果 |
|---|---|
| 用别人的载荷换密钥 | `403 payload not issued by this server` |
| KeyRef 不匹配 | `403` |
| 签名被篡改 | `runtime: payload signature invalid` |
| 载荷过期 | `runtime: access denied by server` |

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
  runtime.go       加载器核心（Engine/Fetcher/Verifier 均为接口）
  js/engine.go     goja 实现（沙箱 + 超时中断 + 屏蔽危险全局）
  fake/engine.go   零依赖实现（测试用）
cmd/server/        /program 与 /program/key 端点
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
