# go-app

安全传输框架参考实现。**客户端不持有任何长期密钥。**

从一次逆向工程中反推的设计教训：把安全做在**协议设计**和**信任边界**上，
而不是**代码混淆**上。混淆只能提高阅读成本，不能提供密码学保证。

## 快速开始

```bash
go run ./cmd/server -addr :8443

# 另一个终端
go run ./cmd/client -server http://127.0.0.1:8443 \
    -subject demo-card-key -device device-0001 -bind server-a
```

预期输出：

```text
[1] 服务端公钥: h1LnOAHU6i1WyIML...
[2] 客户端临时公钥: 3YApW3Lk4U07Kph...
[4] 租约校验通过: subject=AbCdEf... keyver=1 有效至 10:15:00
[5] 会话密钥派生完成: fOS5Zr_zrMFpPsBY...（双方各自算出，未传输）
[6] 密文信封: 156 bytes
[7] 往返一致 ✓
[8] 重放已被拒绝 ✓
```

## 包结构

```
pkg/envelope    AEAD 信封 —— 每条消息独立 salt/nonce，头部全字段进 AAD
pkg/lease       Ed25519 租约 —— 先验签后解析，携带临时 ECDH 公钥
pkg/session     X25519 ECDH + HKDF —— 一次一密会话密钥
pkg/keystore    密钥代生命周期 —— active / decrypt-only / revoked
cmd/server      服务端：签发租约、按需下发、轮换密钥
cmd/client      客户端：验签、协商、加解密
```

## 设计要点

### 1. 前向保密

原产品的错误：主密钥静态，泄漏一次全历史可解。

这里每次会话生成新的 X25519 密钥对：

```go
pair, _ := session.NewEphemeralPair()          // 客户端一次性私钥
// 服务端把自己的临时公钥放进租约
sessKey, _ := session.DeriveSessionDeterministic(
    pair.Private(), grant.EphemeralPub, salt, "request")
```

私钥只存在于进程内存，不落盘、不上传。**签名私钥即使泄漏，也解不开历史会话。**

### 2. 头部全部进 AAD

原产品只用 `AAD = b'\x00'`，头部字段靠密钥派生间接保护——能防篡改但语义不清。

这里 `Header.MarshalBinary()` 的**每个字节**都是 AAD：

```go
aad := h.MarshalBinary()
key, _ := deriveKey(kek, h.Salt[:], aad)   // 头部也参与密钥派生
aead.Seal(out, h.Nonce[:], body, aad)       // 头部同时是 AAD
```

改 `Seq`、`TS`、`Salt`、`Nonce`、`Flags` 任何一位 → 密钥变 → 认证必失败。

### 3. 随机而非计数器

原产品用 `os.urandom(12)` 是对的（我验证过 52/52 不重复）。这里保持：

```go
io.ReadFull(rand.Reader, h.Salt[:])
io.ReadFull(rand.Reader, h.Nonce[:])
```

**不依赖持久化计数器** —— VM 克隆、容器快照、重启归零都不会撞 nonce。

### 4. 先验签后解析

```go
if !ed25519.Verify(v.pub, payload, sig) {   // 验证原始字节
    return ErrSignatureInvalid
}
json.Unmarshal(payload, &g)                 // 验签通过后才解析
```

解析器漏洞、整数溢出、内存耗尽都无法在签名未通过时被触达。

### 5. 密钥代完整生命周期

```go
ks.Generate(1, now, 0)      // 新密钥
ks.Rotate(now, 0)           // v1 → decrypt-only, v2 → active
ks.Revoke(1)                // 立即吊销，连解密都拒绝
```

配套 `/keys` 运维接口只暴露元信息（`Info` 结构里根本没有 `Key` 字段，编译期保证不泄漏）。

### 6. 长度隐藏

```go
sealer.WithPadding(256)     // 所有 ≤256 字节的明文加密后长度相同
```

原产品密文长度直通明文长度，可做流量分析。

## 与原产品对比

| 特性 | 原产品 (NJS2) | 本实现 |
|---|---|---|
| 前向保密 | ❌ 静态主密钥 | ✅ X25519 一次一密 |
| 重放防护 | ❌ 无 | ✅ 序列号滑动窗口 + 时间窗 |
| 头部 AAD | ⚠️ 仅 `b'\x00'` | ✅ 全字段 |
| 密钥吊销 | ❌ 无 | ✅ active/decrypt/revoked |
| 长度隐藏 | ❌ 无 | ✅ 可选块填充 |
| 验签顺序 | ✅ 先验签 | ✅ 先验签 |
| nonce 复用 | ✅ 随机 | ✅ 随机 |
| 客户端持有密钥 | ⚠️ 持有长期主密钥 | ✅ 仅临时私钥 |
| 代码混淆 | PyArmor (被绕过) | 无，靠密码学 |

## 性能实测

测试环境：AMD Ryzen 7 4800H / Linux / Go 1.23.4（AES-NI 可用）

### 单核吞吐（`go test -bench`）

| 场景 | 耗时 | 吞吐 | 内存分配 |
|---|---|---|---|
| Seal 1KB | 13.7 µs | 74 MB/s | 3.3 KB / 20 allocs |
| Seal 64KB | 169 µs | 388 MB/s | 75.9 KB / 20 allocs |
| Seal 460KB | 1.13 ms | **418 MB/s** | 477 KB / 20 allocs |
| Open 1KB | 11.7 µs | 87 MB/s | 3.3 KB / 23 allocs |
| Open 64KB | 151 µs | 435 MB/s | 67.9 KB / 23 allocs |
| Open 460KB | 1.19 ms | **396 MB/s** | 477 KB / 23 allocs |
| 纯 AES-GCM 460KB | 1.12 ms | 419 MB/s | 单次分配 |
| HKDF 派生 | 6.4 µs | — | 1.2 KB / 15 allocs |
| Seal 460KB ×8 goroutine | — | 460 MB/s | — |

### 与 Python 原实现对比（同一算法、同一台机器）

| 数据量 | Python Seal | Go Seal | 加速比 |
|---|---|---|---|
| 1KB | 153.9 µs (6.7 MB/s) | 13.7 µs (74 MB/s) | **11×** |
| 64KB | 429.2 µs (153 MB/s) | 169 µs (388 MB/s) | **2.5×** |
| 460KB | 2457 µs (192 MB/s) | 1127 µs (418 MB/s) | **2.2×** |

| 数据量 | Python Open | Go Open | 加速比 |
|---|---|---|---|
| 1KB | 191.3 µs (5.4 MB/s) | 11.7 µs (87 MB/s) | **16×** |
| 64KB | 420.6 µs (156 MB/s) | 151 µs (435 MB/s) | **2.8×** |
| 460KB | 2307 µs (204 MB/s) | 1190 µs (396 MB/s) | **1.9×** |

> 小消息差距最大（11-16×）：Python 的固定开销（HKDF 55 µs + 对象创建）
> 在 Go 里只要 6.4 µs。大消息被 AES-NI 吞吐拉平，仍有 2× 左右。

### 端到端 HTTP 下发（每次 1164 字节明文载荷）

| 服务端 | median | p95 | 吞吐 |
|---|---|---|---|
| Linux 原生 | 3.45 ms | 7.60 ms | **253 req/s** |
| Windows PE @ Wine | 34.3 ms | 71.9 ms | 26.7 req/s |

> Wine 慢约 9.5×，这是 Wine 的 winsock 与进程模型开销，不是加密开销。
> 加密本身在两种环境下都是微秒级 —— 瓶颈在网络与运行时。

## 测试

```bash
go test ./... -race -v
go test ./pkg/envelope -bench . -benchmem -run=^$
```

覆盖：往返、篡改拒绝（tag/密文/seq/时间戳/salt/nonce 六项）、重放、时钟偏移、
填充隐藏长度、错误密钥、超长防护、并发唯一性、低阶点攻击、域分离、密钥生命周期。

## 生产环境还需补充

| 项 | 说明 |
|---|---|
| **传输层** | 仍需 TLS 1.3，信封是应用层纵深防御，不是替代品 |
| **凭据校验** | `subject` 只是哈希，真实凭据校验逻辑要单独写 |
| **速率限制** | `/issue` 必须限流，否则可被枚举 |
| **审计日志** | 每次签发/吊销都要留痕，含来源 IP 与 subject 哈希 |
| **密钥托管** | `keystore.New()` 是内存态，生产应接 KMS/HSM 或加密落盘 |
| **时间同步** | 时钟偏移会导致 `ErrStale`，需要 NTP 或服务端时间接口 |

## License

MIT
---

## EXE 保护框架（A+B）

除传输加密外，本仓库还提供 EXE 自身的保护框架：

| 维度 | 作用 | 实现 |
|---|---|---|
| A | 载荷加密，exe 里没有明文数据 | `pkg/protect/a` |
| B1 | 直通执行 + 跳转表扰动 | `pkg/protect/b/b1` |
| B2 | 控制流平坦化 + 不透明谓词 | `pkg/protect/b/b2` |
| B3 | 完整指令集 VM（骨架） | `pkg/protect/b/b3` |

详见 [PROTECT.md](PROTECT.md)。快速体验：

```bash
go run ./cmd/packer -in examples/hello/payload.txt \
    -out examples/hello/payload_gen.go -go -vm 1
NVPROTECT_MASTER=<打印出的密钥> go run ./examples/hello
```
