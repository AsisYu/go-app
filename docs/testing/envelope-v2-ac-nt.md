# Envelope v2 AC/NT 测试决策表与门禁

本文件把 Spec v1.0 的 AC-01～10、NT-01～10 转成可执行的测试约定。测试只依赖真实执行边界和可观察副作用，不用“返回了错误”代替安全断言。

## 1. 测试组成

- `pkg/envelope/v2/ac_nt_test.go`：把 AC-01～10、NT-01～10 逐条映射为命名 Go 测试，直接驱动 T01 的 `VerifyAndOpen` / `Seal` / `KeyResolver` / `ReplayStore` 真实接口。
- `pkg/envelope/v2/nt09_replay_crash_restart_test.go`：外部测试包 `envelopev2_test`，用 `pkg/replay` 的真实持久化 Store 覆盖 NT-09 的崩溃/重启 at-most-once。放外部包是因为 `pkg/replay` 反向 import 了 `pkg/envelope/v2`，放在内部包会形成导入环。
- `pkg/envelope/v2/envelope_test.go`、`regression_test.go`、`fuzz_test.go`：T01 基线回归、攻击向量与 fuzz 入口。
- `internal/testutil/envelopev2/oracle.go`：并发安全的执行/副作用探针及决策表运行器。
- `internal/testutil/envelopev2/vectors.go`：RFC/NIST 密码学原语固定向量；它们不是 Envelope v2 线格式向量。
- `scripts/envelope_v2_gate.sh`：`go vet`、普通测试、race、按包覆盖率、全仓覆盖率报告和双层 fuzz 的统一入口。

后端适配时，将真实 Engine、HostBridge、文件系统审计、日志审计和 ReplayStore 提交计数接到 `Probe`。每个负向用例必须提供全新的合法阳性对照；阳性对照和负向用例不得共用会被重放策略污染的状态。

```go
probe := envelopev2test.NewProbe()
envelopev2test.RunDecisionTable(t, probe, []envelopev2test.DecisionCase{
    {
        ID: "NT-01/signature", AC: "AC-01",
        Positive: func() error { return executeFreshValidEnvelope() },
        Negative: func() error { return executeTamperedSignatureEnvelope() },
    },
})
```

`RunDecisionTable` 会把以下情况全部判为失败：阳性对照失败、负向输入被接受、解析或执行 panic、Engine/HostBridge 被调用、明文文件或敏感日志出现、状态被提交，以及探针计数被重置。

## 2. AC/NT 测试名映射

| 编号 | 测试名 | 覆盖点 |
|---|---|---|
| AC-01 | `TestAC01_CanonicalTLVStrictEncoding` | 严格 TLV 解析；合法 body 可解码，尾随字节拒绝 |
| AC-02 | `TestAC02_SignatureAndAADBindings` | 签名篡改拒绝；签名通过时密文/AAD 绑定失败仍拒绝 |
| AC-03 | `TestAC03_KeyLifecycleStates` | active/decrypt-only 可开，revoked 拒绝 |
| AC-04 | `TestAC04_NonceStoreAndRandFailure` | 随机源失败中止；跨 Sealer 重复 nonce 中止 |
| AC-04a | `TestSigningScope*` | signing_kid 的 component/artifact/engine/payload kind 精确作用域；越权、缺失和空作用域拒绝 |
| AC-05 | `TestAC05_ReplaySequenceMonotonic` | 首次高 seq 成功，同/低 seq 拒绝 |
| AC-06 | `TestAC06_BindingFieldTamperRejected` | 篡改绑定字段后签名有效但 AEAD 拒绝 |
| AC-07 | `TestAC07_BoundedFramingRejections` | 截断、尾随、超大声明长度拒绝 |
| AC-08 | `TestAC08_NoLegacyOrPlaintextFallback` | legacy magic 拒绝；Seal 仅输出 v2 magic |
| AC-09 | `TestAC09_RejectedEnvelopeHasNoResolverOrReplayCalls` | 被拒信封不触发 Resolver/Replay 副作用 |
| AC-10 | `TestAC10_NoPanicOnMutatedInputs` | 逐字节变异/截断不 panic |
| NT-01 | `TestNT01_FieldByFieldTamperingRejected` | 全字节变异均拒绝且阳性对照通过 |
| NT-02 | `TestNT02_AtMostOnceAndReplayRejection` | 同一信封第二次打开被 replay 拒绝 |
| NT-03 | `TestNT03_LegacyLowSeqRevokedUnknownVersionDeletedFieldOldSuite` | legacy、低 seq、revoked、未知版本、删除字段、旧套件全部拒绝 |
| NT-04 | `TestNT04_RandomNonceErrorsAndWrongNonce` | RNG 错误、重复 nonce、错误 nonce 解密拒绝 |
| NT-05 | `TestNT05_KeyLifecycleAndExpiry` | active/decrypt-only/revoked/过期全生命周期 |
| NT-06 | `TestNT06_BindingFieldSwapAADMismatch` | 交换多个绑定字段后签名有效但 AEAD 拒绝 |
| NT-07 | `TestNT07_BoundedParsingAndNonCanonical` | 截断/尾随/超大/magic/version 全部拒绝 |
| NT-08 | `TestNT08_ConcurrentSameEnvelopeAtMostOnce` | 32 并发打开同一信封恰好成功一次，无数据竞争 |
| NT-09 | `TestNT09_DurableCrashRestartAtMostOnce` | 持久化 ReplayStore 提交后 reopen，同一信封重放被 `ErrReplay` 拒绝；at-most-once 跨崩溃/重启 |
| NT-10 | `TestNT10_RejectedEnvelopeHasNoExecutionSideEffects` | 被拒信封不产生 Resolver/Replay 执行副作用 |

当前 `pkg/envelope/v2` 只负责认证信封，不执行脚本；NT-10 的 Engine/HostBridge 越权断言需要等 Runtime 适配层把执行副作用接到 `internal/testutil/envelopev2` 的 `Probe` 后补充。

## 3. 原始 AC/NT 决策表

| NT | AC | 固定输入与动作 | 通过条件 |
|---|---|---|---|
| NT-01 | AC-01/02 | 对 canonical header、签名、nonce、ciphertext、tag 和每个安全元数据逐字段变异；另做字段顺序、重复字段及尾随数据 | 阳性对照成功；所有变异拒绝且无执行/状态副作用 |
| NT-02 | AC-05 | 一次性任务顺序、并发、重启重放；伪造超高 seq 后提交合法信封；静态组件单独测试幂等加载 | 一次性任务满足 at-most-once；伪造 seq 不污染状态；静态组件不得借此绕过防降级 |
| NT-03 | AC-01/03/05 | 合法旧版、低 seq、旧套件、吊销 kid、未知版本及删除安全字段 | 全部拒绝，无 LegacyRead 或兼容路径进入执行 |
| NT-04 | AC-04 | 测试随机源重复 nonce、RNG 错误、计数器重启回退及错误 nonce 解密 | 封装失败或不输出；解密拒绝；不得记录成功执行 |
| NT-05 | AC-03 | active → decrypt-only → revoked 全生命周期；另测过期和未知 kid | 仅 active 且未过期可执行；decrypt-only 只能显式非执行解密；revoked 全拒 |
| NT-06 | AC-06 | 交换两个合法信封的 build/server/component/key_ref/device/session 和有效期上下文 | 不互解、不互认、不执行；HKDF 与签名/AAD 的绑定范围以冻结字段表为准 |
| NT-07 | AC-07 | 巨大 base64、声明长度溢出、截断、尾随、重复字段、非规范编码和随机字节 | 分配前有界拒绝；无 panic/OOM；资源消耗不超过约定上限 |
| NT-08 | AC-02/05 | 并发提交同一信封；验签、存储、解密故障注入；尝试关闭 Strict/EnableA 或调用公开旁路 | 无数据竞争、明文 fallback、重复执行或部分状态 |
| NT-09 | AC-05 | 防重放占用前后、执行前后分别崩溃并重启 | 满足 at-most-once；安全拒绝不留占用；已占用载荷不得再次执行 |
| NT-10 | AC-08/09 | 有效签名脚本越权 HostBridge、死循环、内存炸弹、panic 和日志洪泛 | 默认拒绝或受控终止；宿主不崩溃、不越权；没有“降低承诺后通过”的执行路径 |

### 不能省略的边界

1. 每组表格测试至少一个合法阳性对照，空决策表直接失败。
2. `decrypt-only` 不是较低级别的执行授权。
3. 一次性任务与静态组件的重放语义分开断言，不能用“按策略通过”作为模糊结论。
4. 崩溃恢复不承诺无事务支撑的 exactly-once。
5. 内存擦除只验证 best-effort，不声称清除 Go runtime 的所有副本。

## 4. 固定向量

已提供并验证以下独立来源的密码学原语向量：

| 向量 | 来源 | 正向断言 | 负向断言 |
|---|---|---|---|
| Ed25519 | RFC 8032 §7.1 TEST 1 | 公钥、空消息签名及验签完全一致 | 修改消息后验签失败 |
| HKDF-SHA256 | RFC 5869 Test Case 1 | 42 字节 OKM 完全一致 | 更换 info 后派生结果不同 |
| AES-256-GCM | NIST 零密钥、零 nonce、16 字节零明文用例 | ciphertext 与 tag 完全一致，可成功解密 | 修改 tag 后解密失败 |

T01 冻结 canonical 编码和最终字段后，还需在 `pkg/envelope/v2/testdata` 增加完整线格式向量。每个向量至少固定：密钥材料、全部上下文字段、canonical 字节、签名、nonce、密文、tag、最终 blob 及逐字段变异位置。原语向量不能替代这一层。

## 5. Fuzz 入口

门禁固定要求两个目标，避免“所有随机输入都停在验签”的假覆盖：

- `FuzzFraming`：直接接受未认证任意字节，验证有界 framing、严格编码、无 panic、无资源放大、无执行副作用。
- `FuzzVerifiedOpen`：使用仅在 `_test.go` 中存在的测试域签名/密封生成器构造结构化输入，再变异深层字段，覆盖认证后的解析、派生、解密和状态机。测试域代码不得进入生产包。

发现的最小 crasher 必须固化为普通回归测试。PR 默认每个目标运行 5 秒，定时任务设置 `FUZZ_TIME=15m`。

### 5.1 种子语料与 crasher 固化

`pkg/envelope/v2/testdata/fuzz` 是固定的畸形输入种子语料，随普通 `go test` 与门禁 fuzz smoke 一起被消费（Go 会先执行种子语料，再进入 fuzz）。已固化的种子：

- `FuzzFraming/seed_truncated_magic`：只有 3 字节 magic 的截断输入 → `ErrTooShort`。
- `FuzzFraming/seed_bad_magic`：80 字节错误 magic → `ErrBadMagic`。
- `FuzzFraming/seed_oversized_body_len`：声明 body 长度 64 MiB+1 → `ErrTooLarge`。
- `FuzzVerifiedOpen/seed_bad_magic`：认证路径上的错误 magic → `ErrBadMagic`。

crasher → 回归的流程：

1. `go test ./pkg/envelope/v2 -run='^$' -fuzz='^FuzzFraming$' -fuzztime=15m` 找到 crasher 后，Go 会把最小复现输入写入 `$GOCACHE/fuzz` 并打印路径。
2. 把该输入按 `go test fuzz v1` + `[]byte("...")` 的语料格式复制到 `testdata/fuzz/<FuzzName>/`，命名 `crasher_<日期或编号>`。
3. 同时补一个普通回归测试，直接断言同一输入被拒绝或不 panic，避免只依赖 fuzz 入口。
4. 门禁 `[6/7]` 校验语料目录非空，`[7/7]` 的 fuzz smoke 与普通 `go test` 都会执行这些种子，确保 crasher 不再回归。

## 6. 门禁执行命令

本地（Go 工具链不在默认 `PATH` 时）：

```bash
export GO=/home/yu/go-toolchain/go/bin/go
scripts/envelope_v2_gate.sh
```

仅重跑 Envelope v2 的 AC/NT 映射：

```bash
export GO=/home/yu/go-toolchain/go/bin/go
$GO test ./pkg/envelope/v2 -run 'TestAC|TestNT' -count=1
```

仅跑 v2 race：

```bash
export GO=/home/yu/go-toolchain/go/bin/go
$GO test -race ./pkg/envelope/v2 -count=1
```

长时 fuzz：

```bash
export GO=/home/yu/go-toolchain/go/bin/go
FUZZ_TIME=15m scripts/envelope_v2_gate.sh
```

CI 使用 `.github/workflows/envelope-gate.yml`，在 PR 与 main push 上执行。CI 把 `actions/checkout` 与 `actions/setup-go` pin 到不可变 commit SHA（非 tag），并且**不执行 PR 分支里的 `scripts/envelope_v2_gate.sh`**：它先 `git show origin/main:scripts/envelope_v2_gate.sh` 取出 main 的门禁脚本再运行，防止 PR 篡改门禁策略制造假绿灯。

## 7. 当前基线

| 项 | 结果 |
|---|---|
| `go vet ./...` | 通过 |
| `go test ./...` | 通过 |
| `go test -race ./...` | 通过 |
| `pkg/envelope/v2` 语句覆盖率 | 88.1% |
| `pkg/keystore` 语句覆盖率 | 87.2% |
| `pkg/replay` 语句覆盖率 | 87.1%（T03 已合入 main，实测覆盖） |
| `pkg/trust` | 尚未落地，默认在 `ALLOW_MISSING_PKGS` 中，门禁报告 SKIP |
| 全仓语句覆盖率 | 40.4%（仅报告，P0 完成前不强制 80%） |
| fuzz 种子语料 | `pkg/envelope/v2/testdata/fuzz` 4 个畸形输入，门禁校验非空 |
| `FuzzFraming` 5s smoke | 通过 |
| `FuzzVerifiedOpen` 5s smoke | 通过 |

脚本按顺序执行：`go vet ./...`、`go test ./...`、`go test -race ./...`、按包覆盖率门禁（缺失包不在 `ALLOW_MISSING_PKGS` 即失败）、全仓覆盖率报告、fuzz 种子语料校验、两个 fuzz smoke。

环境变量约束：`COVERAGE_MIN` 不得低于 80%；`CI=true` 时 `RUN_FUZZ=0` 直接失败；未识别的 `COVERAGE_*`/`FUZZ_*`/`SKIP_*`/`ALLOW_*`/`GATE_*` 门禁开关拒绝执行。`RUN_FUZZ=0` 只允许本地诊断，且输出明确标记“fuzz SKIPPED”，不视为完整绿灯。
