# Envelope v2 线格式与安全规范

> 状态：**已实现并入 main**（`pkg/envelope/v2`，`main @ 2c684d6`）。
> 本文描述自有载荷下发格式，与旧 NJS2 逆向记录无关；NJS2 见 [envelope.md](envelope.md)（历史资料，非现行格式）。

## 一、定位与威胁模型

Envelope v2 保护的是**服务端下发给自有客户端的载荷**（脚本 / 配置 / 规则）。它承诺：

- **来源认证**：载荷由持有受信 `signing_kid` 的服务端签发。
- **完整性**：信封内所有安全元数据与密文一起被签名，改任何一位都失败。
- **上下文绑定**：同一份 canonical header 同时进入签名、AAD 和 HKDF info，换 build/server/component/session 等上下文无法互解。
- **防重放/防降级**：持久化原子占用 + 序号高水位 + 密钥状态与有效期检查。
- **密钥分层**：签名根与加密根分离；旧 epoch 只解密不签发，吊销即拒。

不承诺（写死，避免误读）：

- 客户端进程或本机管理员被控制时，**无法阻止**密钥、明文和脚本被 dump/patch。加密只提高分析成本，不构成对抗本机控制者的安全边界。
- Go 运行时无法保证内存擦除覆盖所有副本，擦除是 best-effort。
- 崩溃恢复只保证 **at-most-once**，不承诺无事务支撑的 exactly-once。

## 二、线格式

### 2.1 外层 framing

```
+--------+----------------+------------+----------------+------------------+
| magic  | format_version | body_len   |   signature    |       body       |
|  4B    |     u32 BE     |   u32 BE   |      64B       |     body_len     |
| 'EV2\0'|       2        |  ≤ 64 MiB  | Ed25519 签名   |   canonical TLV  |
+--------+----------------+------------+----------------+------------------+
```

- `magic = "EV2\x00"`，与旧 `NJS2` / `NVJS2` 完全不同。
- `format_version = 2`，是本包唯一接受与产出的版本。
- `body_len` 上限 `MaxBodyLen = 64 MiB`；超过即 `ErrTooLarge`，且**在分配内存之前**拒绝。
- 计算方式：`len(blob) == 12 + 64 + body_len`；短了 `ErrTooShort`，多了 `ErrTrailing`。

### 2.2 body 的 canonical TLV

body 是**固定顺序、无标签、长度前缀**的 TLV 序列：每个字段为 `u32 BE 长度 || 原始值`；整数使用固定宽度，并同样带长度前缀（u32 字段值长 4，u64 字段值长 8）。

字段顺序由 `FormatVersion` 固定，**没有可选字段、没有重复字段、没有未知字段**。任何顺序变化、长度不符、多余字节都返回 `ErrCanonical` / `ErrBadVersion`。

| # | 字段 | 编码 | 说明 |
|---|---|---|---|
| 1 | `magic` | TLV = `EV2\0` | 与外层重复，纳入签名 |
| 2 | `format_version` | u32 | 固定 2 |
| 3 | `suite_id` | TLV = `ED25519_X25519_HKDFSHA256_AES256GCM` | 固定套件标识，不参与算法协商 |
| 4 | `sig_alg_id` | TLV = `ED25519` | 同上 |
| 5 | `kdf_alg_id` | TLV = `HKDF_SHA256` | 同上 |
| 6 | `aead_alg_id` | TLV = `AES256GCM` | 同上 |
| 7 | `signing_kid` | TLV 字节 | 签发密钥标识，必须命中 `VerifyKeys` |
| 8 | `key_kid` | TLV 字节 | 加密 epoch 密钥标识，必须命中 allowlist |
| 9 | `key_epoch` | u64 | 加密密钥代 |
| 10 | `build_id` | TLV 字符串 | 构建标识 |
| 11 | `server_id` | TLV 字符串 | 受众 / 服务端标识 |
| 12 | `component_id` | TLV 字符串 | 组件标识 |
| 13 | `artifact_id` | TLV 字符串 | 制品标识 |
| 14 | `session_id` | TLV 字符串 | 会话标识，参与防重放分组 |
| 15 | `device_id_hash` | TLV 字节 | 设备标识摘要 |
| 16 | `issued_at` | u64 | Unix 秒，生效起点 |
| 17 | `not_after` | u64 | Unix 秒，失效终点，必须 > `issued_at` |
| 18 | `seq` | u64 | 同一重放身份内严格递增 |
| 19 | `payload_kind` | TLV 字符串 | 非空；`config`/`rules` 类只按数据解析 |
| 20 | `engine_id` | TLV 字符串 | 执行引擎标识 |
| 21 | `vm_opcodes` | u32 | 字节码版本 / opcode 集；允许 0 |
| 22 | `caps_digest` | TLV 字节 | 能力集摘要 |
| 23 | `salt` | TLV，必须 16B | 每信封随机，HKDF salt |
| 24 | `nonce` | TLV，必须 12B | AES-GCM nonce |
| 25 | `ciphertext_len` | u32 | 必须等于下一字段实际长度 |
| 26 | `ciphertext` | TLV 字节 | AES-256-GCM 密文 |
| 27 | `tag` | TLV，必须 16B | AES-GCM tag |

必填绑定字段（`signing_kid`、`key_kid`、`device_id_hash`、`caps_digest` 以及 `build_id`、`server_id`、`component_id`、`artifact_id`、`session_id`、`payload_kind`、`engine_id`）为空或超过 `MaxBindingLen = 4 KiB` 时，`Seal` 与 `VerifyAndOpen` 都返回 `ErrBadBinding`。

## 三、签名与 AAD

两个域前缀相互独立，避免同一把密钥的签名与 AEAD 绑定被互换：

```
DomainSign = "goapp.envelope.v2.signature"
DomainAAD  = "goapp.envelope.v2.aad"
```

- **签名输入**：`DomainSign || body`，其中 body 包含完整 header（含 salt/nonce）+ `ciphertext_len` + `ciphertext` + `tag`。`signature` 本身是唯一不进签名输入的字段。
- **签名算法**：Ed25519（RFC 8032）。
- **AAD**：`DomainAAD || canonical(header)`，即与签名相同的 header 字节；验签和解密绑定完全相同的上下文。
- **验证顺序**：外层 framing 只读定长字段；**先验签，再解析 body 内部字段**。`signing_kid` 是 body 字段，因此实现用 `VerifyKeys` 中每把受信公钥尝试验签，验签成功后再要求 body 内的 `signing_kid` 与该 kid 一致（`ErrAllowlist`）。

## 四、密钥派生与加密

- 加密根密钥 `K_epoch`：32 字节，由服务端 keystore 管理，**不下发给客户端**。
- `salt`：每个信封随机 16 字节，随 header 传输并纳入签名。
- **HKDF-SHA256**：`key = HKDF-SHA256(ikm=K_epoch, salt=salt, info=canonical(header))`，输出 32 字节。
- **AES-256-GCM**：12 字节 nonce、16 字节 tag；AAD 见上节。
- 随机源失败：`Seal` 立即返回 `ErrRand`，不产出部分信封。
- 跨 Sealer nonce 复用：`Seal` 必须注入 `NonceStore`，否则返回 `ErrNoNonceStore`；同一分组内 nonce 重复返回 `ErrNonce`。

> 说明：当前实现的 `info` 直接使用完整 canonical header。规格允许后续把 `info` 收敛为 header 的显式子集或摘要，但必须与签名、AAD 使用同一份定义，不能三处各写一套。

## 五、验证状态机

`VerifyAndOpen` 的固定顺序：

```
STRUCTURAL → VERIFY → TRUST/ALLOWLIST → KEY_RESOLVE → AEAD_OPEN
           → REPLAY_RESERVE → PAYLOAD_VALIDATE → (Commit) → 返回 VerifiedPayload
```

| 阶段 | 做什么 | 失败即拒绝 |
|---|---|---|
| STRUCTURAL | 只读 magic/version/body_len/signature，检查长度与上限 | `ErrBadMagic` / `ErrBadVersion` / `ErrTooShort` / `ErrTooLarge` / `ErrTrailing` |
| VERIFY | 用受信公钥验签整段 body | `ErrSignature` |
| 解析 | 验签后严格解析 canonical TLV | `ErrCanonical` |
| ALLOWLIST | body 内 `signing_kid` 必须与验签成功的 kid 一致 | `ErrAllowlist` |
| TRUST | 查 `key_kid` allowlist 与 epoch 生命周期；检查有效期窗口 | `ErrRevoked` / `ErrKeyResolve` / `ErrStale` |
| KEY_RESOLVE | 取 32B epoch 密钥 | `ErrKeyResolve` |
| AEAD_OPEN | 派生密钥并解密 | `ErrAEAD` |
| REPLAY_RESERVE | AEAD 成功后才占用 nonce / 序号 | `ErrReplay` / `ErrSeq` / `ErrNoReplay` |
| PAYLOAD_VALIDATE | 校验 `payload_kind` 等；失败回滚占用 | `ErrBadPayload` |
| Commit | 提交占用；失败回滚 | `ErrReplay` |

关键约束：

- **前认证后占重放**：签名有效但密文损坏的信封不会占掉 nonce 或序号。
- **失败回滚**：`PAYLOAD_VALIDATE` 失败或 Commit 失败都会 `Rollback` 预留，避免一次失败顶掉后续合法信封。
- **无旁路**：没有 `skip_verify`、没有明文 fallback、没有 legacy magic 兼容路径；旧 magic 直接 `ErrBadMagic`。

## 六、密钥与信任

### 6.1 签名链

- 离线 **Ed25519 root**（放 KMS/HSM）签出 `signing_kid → 公钥` 绑定：`SigningKidMessage = SHA-256(domain || 0x00 || kid || 0x00 || pubkey)`，域为 `goapp.trust.signing-kid.v1`。
- 客户端 `trust.SigningTrust` 可 pin root 公钥、pin 具体 kid，或两者并用；空信任集返回 `ErrNoSigningKeys`。
- 同一 kid 出现冲突公钥时返回 `ErrKidConflict`，不静默覆盖。
- 服务端签发能力在 `pkg/trust/signing`，不下发到客户端包。

### 6.2 加密密钥

- `pkg/keystore.EncryptionStore` 管理 `K_epoch`：`active`（可加密可解密）、`decrypt-only`（只解密，不得再加密）、`revoked`（全拒）。
- `trust.EncryptionTrust` 同时执行 **key_kid allowlist**（构造时为空直接拒绝 `ErrEmptyAllowlist`）和 keystore 状态/有效期检查。
- 轮换：`Rotate` 生成新 epoch 并原子切换；吊销终态，默认只能通过 `Unrevoke` 恢复，且恢复的是吊销前状态，不会把 decrypt-only 悄悄提升为可加密。
- 旧 epoch 可否解密由状态与 `not_after` 决定；`decrypt-only` **不等于可执行**，执行授权由上层根据 `Header` 中的状态判断（见 T05 待办）。

## 七、防重放与序号

- **重放身份**：`(key_kid, key_epoch, session_id)`，三者都在签名内，无法伪造。
- **nonce**：同一身份内只接受一次。
- **seq**：同一身份内必须严格递增；等于或低于高水位返回 `ErrSeq`。
- 身份键采用**长度前缀**编码（`len(key_kid) || key_kid || epoch(u64) || len(session_id) || session_id`），不做 `":"` 拼接，避免构造碰撞。
- 持久化实现 `pkg/replay`：
  - append-only、CRC 帧、`fsync`；compact 通过原子 rename。
  - 单写者：Unix 用 `flock(LOCK_EX|LOCK_NB)`；非 Unix 平台没有内存回退，直接 `ErrLocked`。
  - 崩溃恢复：`Reserve` 先落盘 pending；未提交的 pending 在 TTL（默认 1 分钟）后释放；已提交记录自包含（带身份、nonce、seq），重启后仍永久占用。
  - 中间记录损坏 `ErrCorrupt`，**fail closed**；尾部半写忽略。
- 只承诺 **at-most-once**；需要重试时重新签发新信封。

## 八、错误码

| 错误 | 含义 |
|---|---|
| `ErrBadMagic` | 外层或 body magic 不是 `EV2\0` |
| `ErrBadVersion` | 版本不是 2 |
| `ErrTooShort` / `ErrTooLarge` / `ErrTrailing` | 长度不合法或超出上限 |
| `ErrCanonical` | 非规范 TLV（顺序、长度、重复、尾随） |
| `ErrSignature` | 签名验证失败 |
| `ErrAllowlist` | `signing_kid` 与验签 kid 不一致，或 `key_kid` 不在 allowlist |
| `ErrRevoked` / `ErrKeyResolve` | 密钥被吊销 / 无法解析 |
| `ErrStale` | 不在 `[issued_at, not_after]` 窗口内 |
| `ErrAEAD` | 解密或 tag 校验失败 |
| `ErrReplay` / `ErrSeq` | nonce 已用过 / 序号不递增 |
| `ErrBadPayload` / `ErrBadBinding` | `payload_kind` 非法 / 绑定字段为空或过长 |
| `ErrRand` / `ErrNonce` | 随机源失败 / nonce 已占用 |
| `ErrNoReplay` / `ErrNoNonceStore` | 未注入必需 store |

## 九、实现映射

| 能力 | 位置 |
|---|---|
| 线格式、签名、AEAD、状态机 | `pkg/envelope/v2/envelope.go` |
| 信任根 / kid / allowlist 适配 | `pkg/trust/trust.go` |
| 离线 root 签 kid（服务端） | `pkg/trust/signing/signing.go` |
| 签名 / 加密两套 keystore | `pkg/keystore/signing.go`、`pkg/keystore/encryption.go` |
| 持久化原子防重放 | `pkg/replay/store.go`、`pkg/replay/wal.go`、`pkg/replay/doc.go` |
| 测试矩阵与门禁 | `docs/testing/envelope-v2-ac-nt.md`、`scripts/envelope_v2_gate.sh`、`.github/workflows/envelope-gate.yml` |

## 十、测试与门禁

- AC-01～AC-10、NT-01～NT-10 都有命名测试，位于 `pkg/envelope/v2/ac_nt_test.go` 与 `nt09_replay_crash_restart_test.go`。
- 固定向量：RFC 8032 Ed25519 TEST 1、RFC 5869 HKDF Test Case 1、NIST AES-256-GCM 零向量。
- fuzz：`FuzzFraming`（未认证输入）与 `FuzzVerifiedOpen`（测试域内合法签名后再变异）；crasher 必须固化为回归用例。
- 门禁：`go vet`、普通测试、`-race`、按包覆盖率（默认 `COVERAGE_MIN=80`）、双层 fuzz（PR 5s，定时 15m）。
- CI：`.github/workflows/envelope-gate.yml`。

## 十一、当前边界与状态

当前基线 `e0cc361`：PR #1～#11 均已合入 main，无待合入 PR。

- **T04 运行时硬化已合入 main（PR #5）**：执行器只接受 `envelope/v2.VerifiedPayload`，删除 `Run`/`Strict`/明文旁路，HostBridge 收为类型化白名单；"只有认证载荷能执行"对整条执行链路成立。
- **T07 lease/session canonical 化已合入 main（PR #9）**：租约与会话按 canonical 结构派生，会话密钥不再依赖固定参数。
- **T05 信任作用域与密钥投递缺口已清理（PR #11）**：签名密钥组件作用域、decrypt-only 执行语义、封装侧 NonceStore 接线、demo 密钥投递缺口已收口。
- **门禁不再允许缺包**：`pkg/envelope/v2`、`pkg/keystore`、`pkg/replay`、`pkg/trust` 四个包必须存在并被测量，任一缺失即判失败，不会因包未落地而静默缩小覆盖率范围。
- 安全边界与错误面分别见 [security.md](../design/security.md) 与 [errors.md](../design/errors.md)。

## 十二、与旧 NJS2 的关系

**不兼容**。Envelope v2 只借鉴 Ed25519、HKDF-SHA256、AES-256-GCM 这些原语，线格式、绑定范围、状态机和信任模型全部重新定义。旧 NJS2 的解密、审计和攻防记录保留在 [envelope.md](envelope.md)，作为历史逆向资料，不再作为现行实现依据。

## 变更记录

| 日期 | 变更 |
|---|---|
| 2026-12-02 | 初稿。对应 main `2c684d6`（PR #1/#2/#3/#4 已合并，PR #5 未合并）。 |
