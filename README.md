# go-app

安全传输框架 + EXE 保护框架 + 客户端逆向技术文档。

## 三份核心资产

| 目录 / 文档 | 内容 |
|---|---|
| [docs/](docs/README.md) | **完整技术文档**：协议规范、加密格式、逆向记录、工具链 |
| [PROTECT.md](PROTECT.md) | EXE 保护框架（载荷加密 + 代码虚拟化） |
| [LOADER.md](LOADER.md) | 加载器架构（exe 不携带业务逻辑） |

## 快速开始

```bash
# 1. 传输加密框架
go test ./... -race
go run ./cmd/server -addr :8443
# 复制服务端启动日志中的 PINNED_TRUST_ROOT
APP_TRUST_ROOT=<pinned-root> go run ./cmd/client -server http://127.0.0.1:8443

# 2. EXE 保护框架
go run ./cmd/packer -in examples/hello/payload.txt \
    -out examples/hello/payload_gen.go -go -vm 1
NVPROTECT_MASTER=<打印的密钥> go run ./examples/hello

# 3. 加载器架构
go run ./cmd/server -addr :8443
APP_TRUST_ROOT=<pinned-root> go run ./examples/loader -server http://127.0.0.1:8443 -device dev-01
```

客户端把已接受的签名 manifest generation 持久化到用户配置目录；如需在
测试或隔离环境中覆盖该位置，可设置 `APP_TRUST_STATE=/path/to/state.json`。

## 包结构

```
pkg/envelope         AEAD 信封（随机 salt/nonce，头部全字段进 AAD）
pkg/lease            Ed25519 租约（先验签后解析，携带临时 ECDH 公钥）
pkg/session          X25519 ECDH + HKDF（一次一密会话密钥）
pkg/keystore         密钥代生命周期（active/decrypt-only/revoked）
pkg/payload          下发载荷 + 能力过滤
pkg/protect/         EXE 保护接口层
pkg/protect/a                载荷加密（AES-256-GCM + HKDF）
pkg/protect/b/b1             混淆：跳转表扰动 + 噪声段（非安全边界）
pkg/protect/b/b2             混淆：控制流平坦化 + 不透明谓词（非安全边界）
pkg/protect/b/b3             混淆：完整 VM 骨架（未实现，非安全边界）
pkg/protect/transport        HTTPS 密钥源
pkg/runtime/         加载器核心（只执行 envelope/v2 VerifiedPayload）
pkg/runtime/js               goja 引擎实现
pkg/runtime/fake             零依赖测试引擎
cmd/server           服务端（租约签发 + 载荷下发）
cmd/client           传输加密演示
cmd/packer           打包工具
examples/hello       A+B 保护演示
examples/loader      加载器演示
docs/                技术文档
```

## 旧版 A/B 路径

`pkg/protect` 的 A/B 组合只用于旧载荷的数据保护与代码混淆，**不是认证或
授权边界，也不能作为代码执行入口**。`Loader.Run` 和 `Loader.LoadAndRun`
固定返回 `protect.ErrUnauthenticatedExecution`；解密成功不等于获准执行。

唯一支持的执行路径是：envelope/v2 完成验签、绑定和重放检查并返回
`VerifiedPayload`，再交给 `pkg/runtime.Loader.Execute`。业务代码不得直接
把解密结果或 VM 字节码送入执行器。

## 设计原则

**客户端不持有任何长期密钥。**

原产品的失败在于：加密信封和运行密钥同处一台机器，拿到 exe 就拿到全部材料。
本实现的密钥全部运行时获取、用完即擦。

```go
pair, _ := session.NewEphemeralPair()              // 一次性私钥，不落盘
shared, _ := pair.DeriveShared(peerPub)            // X25519 ECDH，拒绝全零
keys, _ := session.DeriveTranscriptKeys(shared, salt, session.Info{
    BuildID: build, ServerID: server, ComponentID: comp, SessionID: sid,
})
sessKey := keys.Enc                                 // K_enc，用完 wipe(sessKey)
```

## 技术文档摘要

### 协议还原度

| 项 | 状态 |
|---|---|
| v1/v2/v3/v4 协议 | ✅ 100% 可调用 |
| Ed25519 签名（含 DER 封装） | ✅ 验证通过 |
| NJS2 信封格式 | ✅ 逐字节确认 |
| HKDF + AES-256-GCM 参数 | ✅ 往返验证通过 |
| service→component 映射 | ✅ 13 项全提取 |
| **脚本明文解密** | ❌ 密钥派生在 native 层有不一致 |

详见 [docs/protocol/findings.md](docs/protocol/findings.md)。

## 测试

```bash
go test ./... -race
go test ./pkg/envelope -bench . -benchmem -run=^$
```

当前状态：13 个包，全部测试通过。

## License

MIT
