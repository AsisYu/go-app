# Envelope v2 AC/NT 测试决策表与门禁

本文件把 Spec v1.0 的 AC-01～10、NT-01～10 转成可执行的测试约定。测试只依赖真实执行边界和可观察副作用，不用“返回了错误”代替安全断言。

## 1. 测试组成

- `internal/testutil/envelopev2/oracle.go`：并发安全的执行/副作用探针及决策表运行器。
- `internal/testutil/envelopev2/vectors.go`：RFC/NIST 密码学原语固定向量；它们不是 Envelope v2 线格式向量。
- `scripts/envelope_v2_gate.sh`：全量测试、race、全仓覆盖率和双层 fuzz 的统一入口。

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

## 2. AC 与 NT 追踪矩阵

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

## 3. 固定向量

已提供并验证以下独立来源的密码学原语向量：

| 向量 | 来源 | 正向断言 | 负向断言 |
|---|---|---|---|
| Ed25519 | RFC 8032 §7.1 TEST 1 | 公钥、空消息签名及验签完全一致 | 修改消息后验签失败 |
| HKDF-SHA256 | RFC 5869 Test Case 1 | 42 字节 OKM 完全一致 | 更换 info 后派生结果不同 |
| AES-256-GCM | NIST 零密钥、零 nonce、16 字节零明文用例 | ciphertext 与 tag 完全一致，可成功解密 | 修改 tag 后解密失败 |

T01 冻结 canonical 编码和最终字段后，还需在 `pkg/envelope/v2/testdata` 增加完整线格式向量。每个向量至少固定：密钥材料、全部上下文字段、canonical 字节、签名、nonce、密文、tag、最终 blob 及逐字段变异位置。原语向量不能替代这一层。

## 4. Fuzz 入口

门禁固定要求两个目标，避免“所有随机输入都停在验签”的假覆盖：

- `FuzzFraming`：直接接受未认证任意字节，验证有界 framing、严格编码、无 panic、无资源放大、无执行副作用。
- `FuzzVerifiedOpen`：使用仅在 `_test.go` 中存在的测试域签名/密封生成器构造结构化输入，再变异深层字段，覆盖认证后的解析、派生、解密和状态机。测试域代码不得进入生产包。

发现的最小 crasher 必须固化为普通回归测试。PR 默认每个目标运行 5 秒，定时任务设置 `FUZZ_TIME=15m`。

## 5. CI 门禁

```bash
scripts/envelope_v2_gate.sh
# 定时长时 fuzz
FUZZ_TIME=15m scripts/envelope_v2_gate.sh
```

脚本按顺序执行：

1. `go test ./...`
2. `go test -race ./...`
3. 全仓 `go test -coverprofile` 与 `go tool cover`，总语句覆盖率必须 **≥80%**；不得通过排除旧包或生成包凑过阈值。
4. `FuzzFraming`、`FuzzVerifiedOpen` 两个 fuzz smoke。

故障注入、并发、重启和崩溃恢复用例必须命名为普通 Go 测试，因此会进入第 1、2 步，而不是只在本机手工执行。`RUN_FUZZ=0` 只允许本地诊断，CI 不得设置。
