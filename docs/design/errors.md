# 错误码与失败面登记

> 状态：P0 基线
> 原则：内部错误按包限定；对外错误收敛；原因只进审计与 trace。

---

## 1. 分层原则

| 层 | 包 | 错误形态 |
|---|---|---|
| 信封 | `pkg/envelope/v2` | `Err*`，21 个 |
| 信任 | `pkg/trust` | `Err*`，含 `ErrKidConflict` |
| 重放 | `pkg/replay` | `ErrLocked`、`ErrCorrupt`、`ErrClosed`、`ErrUnknownReservation` |
| 保护 | `pkg/protect` | `Err*`，含 `ErrUnauthenticatedExecution` |
| 租约/会话 | `pkg/lease`、`pkg/session` | `Err*` |
| 服务 | `internal/domain` | `INVALID_CREDENTIAL`、`ACCOUNT_LOCKED`、`RATE_LIMITED` 等 |

日志与审计必须使用**包限定标识**（如 `envelope/v2.ErrRevoked`、`keystore.ErrRevoked`），禁止裸写 `ErrRevoked`。

---

## 2. 对外错误码

| 对外码 | HTTP | 含义 | 客户端动作 |
|---|---|---|---|
| `INVALID_CREDENTIAL` | 401/403 | 卡密、设备、账号或口令无效 | 不重试；不提示具体原因 |
| `CLIENT_UNSUPPORTED` | 426 | 构建低于最低支持版本 | 展示更新入口 |
| `BLOCKED` | 403 | 命中黑名单 | 停止并展示客服码 |
| `SIGNATURE_INVALID` | 400/401 | 签名、AEAD 或信任链失败 | 停止，可能被篡改 |
| `ENVELOPE_INVALID` | 400 | 结构、版本、TLV、绑定字段非法 | 停止，不重试 |
| `SCOPE_DENIED` | 403 | 作用域、allowlist、kid 不符 | 停止，配置问题 |
| `KEY_REVOKED` | 403 | 密钥代被吊销 | 刷新 manifest，失败则停机 |
| `STALE` | 401/409 | 租约/公告过期或未生效 | 校时后重试一次 |
| `REPLAY` | 409 | nonce 重复、seq 回退 | 不重试同一信封，重新签发 |
| `MFA_REQUIRED` | 401 | 需要二段验证 | 进入 MFA |
| `MFA_INVALID` | 401 | MFA 校验失败 | 重新输入；达阈值转锁定 |
| `ACCOUNT_LOCKED` | 423 | 登录冻结 | 展示 `locked_until` |
| `FORBIDDEN` | 403 | 无权限或跨账号访问 | 返回列表/404 |
| `RATE_LIMITED` | 429 | 超出限流 | 退避重试 |
| `INTERNAL` | 500 | 未预期错误 | 稍后重试，附 trace_id |
| `SERVICE_UNAVAILABLE` | 503 | 依赖不可用（密钥、重放库等） | 退避重试 |

规则：

- 对外码不含可枚举细节；`CARD_NOT_FOUND`、`CARD_EXPIRED`、`MULTI_LOGIN` 一律映射 `INVALID_CREDENTIAL`。
- `ErrRand`、`replay.ErrCorrupt`、`runtime.ErrEngineFailure` 对外 `INTERNAL`。
- 安全错误进独立审计流，日志字段见 `security.md` §7。

---

## 3. Envelope v2 错误映射

| 内部标识 | 阶段 | 对外码 | 可重试 |
|---|---|---|---|
| `ErrBadMagic` | STRUCTURAL | `ENVELOPE_INVALID` | 否 |
| `ErrBadVersion` | STRUCTURAL | `ENVELOPE_INVALID` | 否 |
| `ErrTooShort` / `ErrTooLarge` / `ErrTrailing` | STRUCTURAL | `ENVELOPE_INVALID` | 否 |
| `ErrCanonical` | 验签后解析 | `ENVELOPE_INVALID` | 否 |
| `ErrSignature` | VERIFY | `SIGNATURE_INVALID` | 否 |
| `ErrAllowlist` / `ErrScope` | ALLOWLIST / SCOPE | `SCOPE_DENIED` | 否 |
| `ErrRevoked` | TRUST | `KEY_REVOKED` | 刷新后 |
| `ErrKeyResolve` | KEY_RESOLVE | `SERVICE_UNAVAILABLE` | 退避后 |
| `ErrStale` | TRUST | `STALE` | 校时后一次 |
| `ErrAEAD` | AEAD_OPEN | `SIGNATURE_INVALID` | 否 |
| `ErrNoReplay` | REPLAY | `INTERNAL` | 否 |
| `ErrReplay` / `ErrSeq` / `ErrNonce` | REPLAY | `REPLAY` | 否，重新签发 |
| `ErrBadPayload` / `ErrBadBinding` | PAYLOAD | `ENVELOPE_INVALID` | 否 |
| `ErrRand` | SEAL | `INTERNAL` | 否 |
| `ErrNoNonceStore` | SEAL | `INTERNAL` | 否 |

阶段顺序固定：

```text
STRUCTURAL → VERIFY → 解析（ErrCanonical）→ TRUST/ALLOWLIST → KEY_RESOLVE → AEAD_OPEN → REPLAY_RESERVE → PAYLOAD_VALIDATE → Commit
```

在 TRUST/ALLOWLIST 内部，先做 `signing_kid` allowlist 与 signing scope，再做 `key_kid`/epoch 生命周期与有效期检查。

不变量：

1. 先认证后占重放：签名有效但密文损坏，不消耗 nonce/seq。
2. 失败回滚：`PAYLOAD_VALIDATE` 失败必须释放预留位。
3. 无旁路：无 skip_verify、无明文 fallback、无 legacy magic 兼容。

---

## 4. 其他层错误

| 层 | 错误 | 对外码 |
|---|---|---|
| `pkg/trust` | `ErrKidConflict` | `SCOPE_DENIED` |
| `pkg/trust` | `ErrManifestSignature` / `ErrRootSignature` | `SIGNATURE_INVALID` |
| `pkg/trust` | `ErrManifestExpired` / `ErrNotYetValid` | `STALE` |
| `pkg/replay` | `ErrLocked` / `ErrClosed` | `SERVICE_UNAVAILABLE` |
| `pkg/replay` | `ErrCorrupt` / `ErrUnknownReservation` | `INTERNAL` |
| `pkg/protect` | `ErrUnauthenticatedExecution` | `INTERNAL`（旧路径） |
| `pkg/protect` | `ErrKeyUnavailable` | `SERVICE_UNAVAILABLE` |
| `internal/domain` | 卡密不存在/过期/吊销/设备不符 | `INVALID_CREDENTIAL` |
| `internal/domain` | 账号锁定 | `ACCOUNT_LOCKED` |

---

## 5. 服务层错误码

| 对外码 | 触发 |
|---|---|
| `INVALID_CREDENTIAL` | 卡密、设备、账号、口令、邀请码无效 |
| `MFA_REQUIRED` / `MFA_INVALID` | 需要 MFA / 校验失败 |
| `ACCOUNT_LOCKED` | 失败达阈值 |
| `FORBIDDEN` | 权限不足、跨账号、跨资源 |
| `RATE_LIMITED` | 超限 |
| `CLIENT_UNSUPPORTED` | 构建低于最低支持版本 |
| `BLOCKED` | 黑名单命中 |
| `SERVICE_UNAVAILABLE` | 依赖不可用 |
| `INTERNAL` | 未预期 |

---

## 6. 登记表生成

- 用 `go generate` 扫描 `errors.New` 与注释标注的对外码，生成登记表；CI 校验「代码里有、登记表没写」即失败。
- 手工维护只允许补充触发条件与测试锚点，不允许新增未登记错误。
- 错误码 ↔ 命名测试 ↔ fuzz seed 三级可追溯；fuzz crasher 必须固化为回归用例。

---

## 7. 附录：参考协议错误码

`BAD_NONCE`、`BUILD_UNKNOWN`、`CLIENT_VERSION_MISMATCH`、`GAME_VERSION_MISMATCH`、`SERVER_BINDING_MISMATCH` 来自 `docs/protocol/transport.md`，是**第三方 v4 协议的逆向资产，不是本仓库实现**。

本仓库不实现这些码；如需兼容参考协议，单独开适配层，不混入主登记表。
