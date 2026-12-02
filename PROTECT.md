# EXE 保护框架（A+B 组合）

> 从 PyArmor 被逆向的教训反推的设计。核心结论：
> **保护要靠密码学与信任边界，不是靠代码混淆。**

## 两个正交维度

```
A 维度  载荷加密     → exe 里没有明文数据
B 维度  代码虚拟化   → exe 里没有可读逻辑
```

A 解决"数据被别人拿走"，B 解决"逻辑被别人看懂"。
两者可独立启用，也可叠加。

## 旧版 A/B 不是执行入口

A/B 组合是数据保护与代码混淆层，**不是认证或授权边界，不能作为代码执行
入口**。`pkg/protect.Loader.Run` 与 `LoadAndRun` 固定返回
`ErrUnauthenticatedExecution`；即使解密成功，也不能据此执行载荷。

唯一受支持的执行路径是 envelope/v2 验签、绑定与重放检查产生的
`VerifiedPayload`，再由 `pkg/runtime.Loader.Execute` 执行。不要把这个旧路径
重新接回 `examples/loader`、`cmd/app-client` 或其他生产入口。

## 为什么原产品失败了

| 失败点 | 后果 | 本框架的做法 |
|---|---|---|
| 大字符串常量明文可见 | 52 个信封直接被 grep 出来 | 所有载荷加密，密文里无可读结构 |
| PyInstaller 外层裸奔 | `MEI` cookie 成靶子，一行命令全拆 | 不留可识别 magic；b1/b2 的 magic 是二进制变体 |
| 函数元数据暴露 | 参数顺序、常量表、调用关系全可读 | `-ldflags "-s -w"` 剥符号；接口只暴露必要入口 |
| 保护粒度是模块 | 跨模块数据流完全可见 | 整份载荷加密，不是分模块 |
| 密钥和密文都放本地 | **拿到 exe 等于拿到钥匙** | **密钥不落盘，运行时向服务端取，用完即擦** |

## 目录

```
pkg/protect/
  protect.go        接口定义（Decryptor / KeySource / VM / Packer / Environment）
  loader.go         旧载荷解密；Run/LoadAndRun 固定拒绝未认证执行
  a/encryptor.go    A 维度实现：AES-256-GCM + HKDF，含格式版本与域分离
  b/b1/vm.go        B1：直通执行 + 跳转表扰动 + 噪声段（1 天工作量）
  b/b2/vm.go        B2：控制流平坦化 + 不透明谓词（2 周工作量）
  b/b3/vm.go        B3：完整指令集 VM（骨架 + 契约，2-3 月工程量）
  transport/keysource.go  密钥来源：HTTPS / 静态（测试用）
cmd/packer/         打包工具：明文 → 受保护产物 / Go 源码
examples/hello/     完整可运行演示
```

## 快速开始

```bash
# 1. 打包（随机生成主密钥，只显示一次）
go run ./cmd/packer -in examples/hello/payload.txt \
    -out examples/hello/payload_gen.go -go -vm 1

# 2. 运行时提供密钥
NVPROTECT_MASTER=<打包时打印的密钥> go run ./examples/hello
```

实测输出：

```
[boot] protect[[A:aes256-gcm+hkdf/v1 K:static/test-only B:nvvm-v1/b1]]
[A ok] 解密 60 字节，keyRef="default"
[B blocked] A/B 只是混淆层；执行必须经过 envelope/v2 与 pkg/runtime
[done] 全部保护环节通过
```

错误密钥：

```
[fail] A 维度解密失败: protect: payload decryption failed
```

## 产物里有什么

`payload_gen.go` 中**只有密文字节**，没有明文：

```
Cipher: []byte{0x1, 0x7, 0x64, 0x65, 0x66, ...}   ← 密文
Digest: [32]byte{0xdd, 0x4a, 0x7a, ...}           ← 明文 SHA-256
KeyRef: "default"                                 ← 密钥标识，不是密钥
Nonce:  []byte{0x6b, 0xd7, 0xaa, ...}             ← 绑定密钥请求
```

`grep "function main" payload_gen.go` → **0 命中**。

## 密文格式（A 维度）

```
version(1) | keyRefLen(1) | keyRef(n) | salt(16) | nonce(12) | ct | tag(16)

key = HKDF-SHA256(master = 32B主密钥,
                  salt = 信封内 salt,
                  info = "nvprotect/payload/" + version + 0x00 + keyRef,
                  len  = 32)
AEAD = AES-256-GCM(AAD = 上面整个头部)
```

三层校验：
1. **AEAD tag** — 密文或头部任一字节被改 → 失败
2. **keyRef 常数时间比对** — 防止替换头部诱导用错密钥
3. **SHA-256 Digest** — 防止"合法密文被声明成别的摘要"

## B 维度三档

| 档位 | 技术 | 成本 | 挡住谁 |
|---|---|---|---|
| B1 | 跳转表扰动 + 噪声段 + 非打印 magic | 1 天 | `strings` / 简单反编译 |
| B2 | 控制流平坦化 + 不透明谓词 + 随机状态 ID | 2 周 | 静态阅读，需实际求值才能定走向 |
| B3 | 自定义指令集 + 编译器 + 解释器 | 2-3 月 | 专业逆向团队 |

**注意：B1/B2/B3 是混淆，不是安全边界。** 混淆永远可能被绕过，
不得用来替代 envelope/v2 的验签、绑定与重放检查。
A/B 整体同样不是认证边界；真正的执行授权只来自 envelope/v2 的验签、
绑定和重放检查。

## 二次开发接口

### 换掉 A 维度（例如用 ChaCha20）

```go
type myDecryptor struct{}
func (d *myDecryptor) Name() string { return "chacha20/v1" }
func (d *myDecryptor) Decrypt(key []byte, p protect.Payload) ([]byte, error) { ... }
```

### 换掉密钥来源（例如接 HSM）

```go
type hsmSource struct{}
func (s *hsmSource) Fetch(ctx context.Context, p protect.Payload) ([]byte, error) { ... }
```

### 实现 B3（完整 VM）

见 `pkg/protect/b/b3/vm.go` 的 TODO 与 `Compiler` 接口。所需步骤：

1. 定指令集（栈机 or 寄存器机）
2. 写「源语言 → 字节码」的编译器
3. 实现解释器主循环
4. 版本化，保证旧字节码仍可执行

### 接入现有程序

```go
loader := protect.NewLoader(protect.LoaderConfig{
    Decryptor: protoa.New(),
    KeySource: transport.NewHTTPSource(keyURL, deviceID, buildID),
    Options:   protect.Options{EnableA: true},
})

plain, err := loader.Load(ctx, Payload())
if err != nil {
    os.Exit(1)
}
defer wipe(plain)
```

以上只能解密旧载荷，不能执行。执行的唯一入口是 `pkg/runtime`：先让
envelope/v2 返回 `VerifiedPayload`，再调用 `Loader.Execute`。

## 生产环境必做

| 项 | 说明 |
|---|---|
| **密钥服务鉴权** | `/key` 接口必须校验设备+版本+有效期，否则谁都能取 |
| **编译剥符号** | `go build -ldflags "-s -w -X main.buildID=..."` |
| **禁 panic 泄漏** | `recover()` 里不要打印堆栈，否则路径/函数名全暴露 |
| **日志脱敏** | 任何日志不得包含密钥、载荷明文、内部路径 |
| **启用 STRICT** | 保护任一步失败即拒绝启动，不要"降级继续" |
| **密钥不落盘** | 从环境变量或内存读，不写文件、不进 swap（`madvise`/`mlock`） |

## 尚未实现（诚实说明）

- **B3 完整 VM** — 只有骨架。完整实现需要你的源语言形态确定后才能写对方向。
- **反调试** — 未做。Windows 上可加 `IsDebuggerPresent`、`NtQueryInformationProcess`，但挡不住专业工具，性价比需评估。
- **完整性校验** — `Payload.Digest` 校验的是明文，但 exe 自身完整性（.text 段哈希）未做。
- **多平台** — 当前只在 Linux/Windows(PE) 验证，macOS 未测。
