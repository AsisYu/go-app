# goapp 测试策略（P0）

> 状态：P0 基线
> 关联：`fullstack-spec.md` §7 定义 AC；`security.md` 定义 SEC-01～SEC-11 与失败关闭矩阵；`docs/testing/envelope-v2-ac-nt.md` 是 Envelope v2 的权威子矩阵。
> 本文只定义 P0 测试层级、映射、证据与放行条件；不复制 Envelope 子矩阵。

---

## 1. 测试层级与 CI 门禁

### 1.1 层级

| 层级 | 范围 | 运行时机 |
|---|---|---|
| 单元 | 领域纯函数、错误映射、规范化、签名域、策略判定 | 每次 PR |
| 契约 | `api/openapi.yaml` → `oapi-codegen` / `openapi-typescript` 再生成 diff | 每次 PR |
| 集成 | 真实 PostgreSQL + 真实 MinIO/S3 + HTTP 路由 | 每次 PR（冒烟）/ main（全量） |
| E2E | 真实 serve + worker + DB + S3，Web 与客户端脚本 | main / 发布前 |
| 安全负向与并发 | 认证、授权、EV2、公告、上报、审计 | 每次 PR（核心）/ nightly（全量） |
| 故障注入与时钟 | 依赖失败、崩溃恢复、时间边界 | nightly / 发布前 |
| Envelope 门禁 | AC-01～10、NT-01～10、fuzz | 每次 PR（5s fuzz）/ nightly（15m） |

### 1.2 P0 CI 门禁

| 门禁 | 命令 / 入口 | 失败即阻塞 |
|---|---|---|
| 静态检查 | `go vet ./...` | 是 |
| 依赖规则 | `depguard` 或 `go list -deps` 校验 `architecture.md` 三条硬规则 | 是 |
| 单元与集成 | `go test ./...` | 是 |
| 竞态 | `go test -race ./...` | 是 |
| 契约同步 | 重新生成 Go/TS 类型后 `git diff --exit-code` | 是 |
| 迁移 | 空 PostgreSQL 执行 `goapp migrate up` + 固定种子集成测试 | 是 |
| Envelope 门禁 | `scripts/envelope_v2_gate.sh` / `.github/workflows/envelope-gate.yml` | 是 |
| 覆盖率 | `pkg/envelope/v2`、`pkg/keystore`、`pkg/replay`、`pkg/trust` 每包 ≥ 80%；全仓只报告 | 包级阻塞 |
| fuzz | PR 两个目标各 5s；nightly 15m | crasher 阻塞 |

P0 门禁明确不包含：WebAuthn、TPM/设备证明、ClamAV、Redis、River、多租户隔离。它们不是 P0 依赖，也不得作为 P0 放行条件。

### 1.3 分层运行策略

- PR：静态检查、依赖规则、契约、单元、集成冒烟、安全核心负向、Envelope 5s fuzz。
- main：全量集成、E2E、`-race` 全仓、覆盖率报告。
- nightly：长时 fuzz、全量故障注入、时钟边界、崩溃恢复、worker 幂等。
- 发布前：P0 AC 证据齐全 + 发布放行清单（§9）。

---

## 2. P0 AC ↔ 用例 ↔ 证据映射

### 2.1 证据约定

| 证据 | 内容 | 位置 |
|---|---|---|
| `junit.xml` | 每个 CI 任务的测试结果 | `evidence/<run-id>/<job>/junit.xml` |
| HTTP 序列 | 请求/响应、状态码、脱敏后的错误码 | `evidence/<run-id>/http/*.json` |
| 数据库快照 | 关键表查询结果、约束冲突日志 | `evidence/<run-id>/db/*.sql` |
| 审计快照 | 审计行导出与脱敏扫描 | `evidence/<run-id>/audit/*.json` |
| 覆盖率 | 包级与全仓 profile | `evidence/<run-id>/coverage/*.out` |
| 门禁日志 | vet、race、契约、迁移、fuzz 输出 | `evidence/<run-id>/gate/*.log` |

证据随发布记录归档；任何敏感值（卡密原文、硬件值、密钥、会话 token）不得进入证据文件。

### 2.2 映射表

| AC | 用例 | 层级 | 证据 |
|---|---|---|---|
| AC-A2 / SEC-01 | `TC-AUTH-01` 账号枚举、dummy hash 计时、5/10 次渐进锁定 | 集成 | 响应/状态码/耗时样本、`junit.xml`、锁定审计 |
| AC-A1 / SEC-02 | `TC-AUTH-02` 首绑受限路由、MFA 完成、sid 轮换 | 集成 | HTTP 序列、旧 Cookie 失效断言 |
| SEC-03 / AC-A4 | `TC-AUTHZ-01` CSRF/Origin 拒绝、跨账号 404 | 集成 | 请求矩阵、404/403 对照 |
| AC-A3 | `TC-INV-01` 邀请单次、过期、复用 | 集成 | 状态码 + 审计 |
| AC-A5 / SEC-04 | `TC-CARD-01` HMAC 落库、原文一次、统一错误 | 集成 | 表快照、响应、错误码 |
| AC-A6 | 并发生成不超扣；P0 只验证批次上限，配额生成属 P1 | 集成/并发 | 并发计数、约束冲突日志；P1 放行前补齐 |
| AC-A7 / SEC-09 | `TC-NOTICE-01` 篡改/换 kid/回退 generation/304 复验 | 集成 + E2E | 验签失败审计、缓存状态 |
| AC-A8 | `TC-BUILD-01` 旧构建在 `/verify`、`/program` 被拒 | 集成 | `426` 响应、构建日志 |
| AC-A9 | `TC-REBIND-01` 换绑频次拒绝并审计 | 集成 | 绑定表、审计 |
| AC-C1 | `TC-DEV-01` 重启/重装后 device_id 不变 | E2E | 两次采集哈希一致 |
| AC-C2 | `TC-DEV-02` 更换系统盘走人工换绑 | E2E | 不自动绑定断言 |
| AC-C3 / SEC-05 | `TC-DEV-03` 落库与日志扫描无原始硬件值 | 集成 | 表/日志扫描报告 |
| AC-C4 | `TC-DEV-04` 虚拟机标记 `weak` | 单元/集成 | `quality` 字段 |
| AC-C5 | `TC-NOTICE-02` 验签失败不展示、清缓存、上报 | E2E | 客户端状态、上报记录 |
| AC-C6 / SEC-07 / SEC-08 | `TC-PROGRAM-01` 验签失败不执行；`caps ⊆ 授权`；`seq` 递增 | 集成 + Envelope 子矩阵 | 执行探针计数、错误映射；详见 §3 |
| AC-C7 / SEC-10 | `TC-REPORT-01` 队列有界、`event_id` 去重、未认证拒绝 | 集成 | 队列计数、`reports` 行数 |
| AC-S1 | `TC-RESTART-01` 重启后卡密/绑定/会话保留 | 集成 | 重启前后查询 |
| AC-S2 / SEC-06 | `TC-FAIL-01` 黑名单/卡密/设备查询失败 fail closed | 故障注入 | `503` + 无租约/无信封 |
| AC-S3 / SEC-11 | `TC-AUDIT-01` 高风险操作审计与脱敏 | 集成 | 审计行、敏感字段扫描 |

注：`AC-A6` 的“配额”属于 P1 代理生成；P0 只覆盖 admin 批量创建的上限与并发一致性，不能据此声明 P1 配额已验收。

---

## 3. Envelope 子矩阵引用

Envelope v2 的 AC-01～AC-10、NT-01～NT-10、固定向量、fuzz 与门禁以 `docs/testing/envelope-v2-ac-nt.md` 为唯一来源，本文不复制其表格或测试名。

本仓库只补充两类集成断言：

1. 服务端接线：`/program` 只把 `VerifyAndOpen` 成功后的 `VerifiedPayload` 交给执行器；任何 `Err*` 都不得触发 Engine/HostBridge。
2. 运行时可观测：被拒信封不新增执行探针计数、不写明文文件、不产生敏感日志；ReplayStore 不可用时返回 `SERVICE_UNAVAILABLE` 且不签发新信封。

当前边界（与 `envelope-v2.md` §11、`traceability.json` 一致）：

- `pkg/runtime` 收口到 `VerifiedPayload` 的 T04 尚未合入；合入前“拒绝即不执行”只对 `VerifyAndOpen` 成立，端到端断言要等 runtime 适配。
- `decrypt-only` 的执行授权语义与签名作用域仍属 T05；NT-05、NT-10 在矩阵中标记 `partial`，不因 P0 文档写成已覆盖。

---

## 4. API / 数据库 / 对象存储集成测试

### 4.1 测试基座

- 真实 PostgreSQL：每次运行在空库执行 `goapp migrate up`，使用固定种子；不用 mock 替代唯一约束、外键与事务。
- 真实 MinIO/S3：每轮使用独立 bucket 前缀；测试结束清理，不共享对象。
- 真实 HTTP：启动 `goapp serve`，必要时同时启动 `goapp worker`；不使用内存路由替代中间件。
- 隔离：每个用例独立 schema 或独立数据前缀；并发用例使用不同卡密、设备与会话。

### 4.2 API 断言

- 契约：状态码、错误码、`next_action`、`details` 只含允许字段；与 `errors.md` 登记表一致。
- 认证：未登录、受限会话、过期会话、被强制下线的会话分别断言。
- 授权：代理按 `agent_id` 过滤；跨账号 404；`audit:read`、`card:manage` 等权限码逐项验证。
- 输入边界：分页上限、批量大小、请求体上限、卡密格式、公告正文与 URL 白名单。
- 幂等：`event_id`、批次创建、outbox `dedupe_key` 重复提交的结果一致。

### 4.3 数据库断言

- 唯一约束：`cards.card_key_hash`、`reports.event_id`、`outbox_events.dedupe_key`、`devices.fingerprint_hash`。
- 单活动绑定：同一 card 同时最多一条 `active` 绑定。
- 单调性：`client_sessions.seq` 在会话内递增；`client_notice_revisions.generation` 全局递增。
- 原子性：批次与卡密同事务；事务回滚后无半成品批次。
- 审计：`audit_events` 只允许 INSERT；更新/删除在权限或触发器层被拒。
- 迁移：空库 `up` 成功；成对 `down` 可执行；大索引使用 `CREATE INDEX CONCURRENTLY` 的单独文件可重复运行。

### 4.4 对象存储断言

- 上传后 `sha256`、`size` 与 `artifacts` 登记一致；不一致拒绝发布。
- 撤回制品不再对新会话下发；已签发信封在 `not_after` 前仍可验证（按 `envelope-v2.md`）。
- 下载地址只允许配置的 HTTPS 域；`javascript:`、`data:`、非白名单域拒绝。
- 预签名 URL 不泄露长期凭证；过期后不可用。

---

## 5. 登录、邀请、卡密、公告、内容、上报 E2E

E2E 使用真实 `serve` + `worker` + PostgreSQL + MinIO，客户端用脚本驱动，断言以服务端状态与数据库为准，不以 UI 提示为准。

| 场景 | 步骤 | 关键断言 |
|---|---|---|
| 管理员首登 | CLI 创建 admin → 登录 → `bind_mfa` → 绑定 TOTP → 完整会话 | 绑定前管理路由被拒；绑定后 sid 轮换 |
| 邀请代理 | admin 邀请 → 代理接受 → 登录 | 邀请单次有效；复用 404/410；跨账号 404 |
| 卡密生命周期 | 生成批次 → 一次性下载 → 客户端验证绑定 → 租约 → 再验证 → 吊销 | 原文只返回一次；吊销后新验证拒绝；已发租约到期失效 |
| 公告发布 | admin 发布 → 客户端拉取 → 验签 → 缓存 → 304 | 低 generation 拒绝；304 仍复验签名；篡改不展示 |
| 内容下发 | 发布制品 → 客户端 `/program` → EV2 验签解密 → 执行探针 | 失败不执行；`caps ⊆ 授权`；`seq` 递增 |
| 强更 | 发布最低版本高于客户端构建 → `/verify`、`/program` | 服务端拒绝旧构建；不依赖客户端弹窗 |
| 上报 | 客户端批量上报 → 重复 `event_id` → 未认证上报 | 重复不增行；未认证拒绝；离线队列超限丢最旧并计数 |
| 黑名单 / 设备封禁 | 设备或卡密入黑名单 → 客户端验证 | 返回 `BLOCKED`；理由只进审计 |
| 强制下线 | admin 强制下线代理 → 旧 Cookie 请求 | 立即失效；`session_generation` 递增 |

E2E 证据：HTTP 请求/响应序列、数据库关键表快照、审计行、客户端上报与队列计数。

---

## 6. 安全负向与并发矩阵

### 6.1 负向矩阵

| 面 | 负向输入 | 通过条件 |
|---|---|---|
| 登录 | 不存在账号、错误口令、错误 TOTP、重放 TOTP step | 响应/状态码/耗时不可区分；重放被拒；达阈值锁定 |
| 会话 | 缺失/错误 CSRF、跨 Origin、过期 sid、强制下线后的旧 sid | 全部拒绝；不泄露账号是否存在 |
| 授权 | 代理读他人卡密/公告、猜 uuid、改归属字段 | 404；服务端过滤生效；无数据泄露 |
| 卡密 | 枚举、过期、吊销、设备不符、换绑超频 | 统一 `INVALID_CREDENTIAL`；换绑超频拒绝并审计 |
| 设备 | 伪造组件、空/占位值、VM、原始值回传 | 规范化后匹配；`weak` 标记；原始值不落库 |
| 公告 | 改 payload、换 kid、低 generation、过期、HTML/`javascript:` 链接、304 缓存投毒 | 验签/版本/链接校验拒绝；不展示 |
| 内容 | 篡改、重放、低 seq、错误作用域、旧密钥、明文 fallback | 不进入执行引擎；无执行副作用（Envelope 子矩阵） |
| 上报 | 无会话证明、伪造 `event_id`、重复批量、超限载荷 | 拒绝或去重；不产生重复记录 |
| 审计 | 尝试更新/删除审计、注入敏感字段 | 写入被拒；详情已脱敏 |

每个负向用例必须配一个全新的合法阳性对照；不得共用会被重放或锁定策略污染的夹具。安全断言看副作用（行数、引擎调用、审计），不能只断言“返回了错误”。

### 6.2 并发矩阵

| 场景 | 并发度 | 断言 |
|---|---|---|
| 同一信封并发打开 | 32 | 恰好一次成功，其余 `REPLAY`；无数据竞争 |
| 批次/配额生成 | 并发请求 | 不超上限；事务回滚无半成品（AC-A6 的配额部分在 P1 落地后补齐） |
| 同一卡换绑 | 并发请求 | 只有一次成功；频次计数正确 |
| 同一 `event_id` 上报 | 并发请求 | 唯一约束只落一行 |
| 强制下线与在途请求 | 并发 | 旧会话不产生后续副作用 |
| sid 轮换与并发请求 | 并发 | 旧 sid 不被复活；新 sid 唯一 |

并发断言以数据库最终状态与探针计数为准，不用日志顺序推断。

---

## 7. 故障注入与时钟测试

### 7.1 故障注入

| 注入点 | 方式 | 期望 |
|---|---|---|
| PostgreSQL 不可用/超时 | 断开连接、注入超时 | `/verify`、`/program` 返回 `SERVICE_UNAVAILABLE`，不签发租约/信封 |
| 最低版本配置读取失败 | 删除/锁表/注入错误 | 拒绝请求，不放行旧构建 |
| 黑名单查询失败 | 注入查询错误 | 拒绝，默认拒绝优先 |
| ReplayStore 锁/损坏/关闭 | 占用 flock、破坏中间帧、关闭 store | `ErrLocked`/`ErrCorrupt`/`ErrClosed` → 拒绝；不内存放行 |
| keystore/KMS 不可用 | 注入解析失败 | `KEY_REVOKED` 或 `SERVICE_UNAVAILABLE`；不签发 |
| RNG 失败 | 测试 seam 注入错误 | `ErrRand`；不输出部分信封 |
| MinIO 失败 | 返回 5xx/超时 | 制品发布失败；不登记半成品 |
| 公告接口失败 | 5xx/慢响应 | 客户端用缓存或跳过；强更/黑名单仍由服务端关闭 |
| 上报接口失败 | 5xx/超时 | 客户端有界重试；不阻断执行；计数可见 |

故障注入只在测试构建中启用，生产不得有跳过验签或降级的开关。

### 7.2 时钟测试

- 领域层通过可注入时钟取时间，禁止在业务判定中直接调用 `time.Now()`。
- 覆盖边界：租约 15 分钟到期；Web 会话 idle 30 分钟/absolute 8 小时；锁定 15 分钟；公告 `starts_at`/`ends_at`/`not_after`；TOTP step 重放；换绑 30 天窗口；审计 180 天保留；outbox `run_at`。
- 断言边界两侧：到期前 1 秒可用，到期后 1 秒拒绝；`304` 在缓存过期后不得跳过复验。
- 崩溃恢复：ReplayStore 提交前后、执行前后分别重启；断言 at-most-once，已提交载荷不得再次执行（引用 Envelope 子矩阵 NT-09）。
- 服务重启：卡密、设备绑定、会话、公告 generation 保留（AC-S1）。

---

## 8. flaky、隔离、修复与复测规则

- 禁止用自动重试掩盖不稳定：失败先复现，再修。
- 发现 flaky 后 24 小时内建 issue、标注 owner 并隔离；隔离必须显式 skip 并带链接，不得静默删除。
- 安全用例不得隔离：SEC 相关失败要么修复，要么阻塞发布；不允许以“偶发”放行。
- 每个测试独立数据：独立 schema/前缀、独立卡密、独立设备、独立 bucket；不依赖执行顺序与共享全局状态。
- 同步用事件或带上限的轮询，不用固定 `sleep`；随机与时间种子记录在证据中，失败可复现。
- 修复规则：定位根因 → 补回归用例 → 连续运行 50 次通过 → 解除隔离；回归用例保留。
- 复测规则：修复后重跑所在层级 + 相关安全矩阵；涉及迁移或契约时重跑全量 gate；证据附在发布记录。
- 超时与资源：单测默认短超时；集成与 E2E 设上限，超时视为失败，不无限等待。

---

## 9. 发布放行条件

P0 发布必须同时满足：

1. `fullstack-spec.md` §7 的 P0 AC 与本文 §2 映射的用例全部通过，证据齐全。
2. `security.md` §7 失败关闭矩阵逐项有故障注入证据；SEC-01～SEC-11 无失败项。
3. Envelope 门禁 `scripts/envelope_v2_gate.sh` 通过：`go vet`、普通测试、`-race`、包级覆盖率、fuzz 种子与 smoke；详见 `docs/testing/envelope-v2-ac-nt.md` §6～§7。
4. 架构依赖规则通过；契约再生成无 diff；空库迁移与集成测试通过。
5. 无被隔离的安全用例；无未修复的 `SEC` 失败；无敏感值出现在数据库、日志或审计的扫描结果。
6. 发布记录包含：commit、测试运行 ID、覆盖率报告、fuzz 结果、故障注入结果、审计查询证据。

不作为 P0 放行条件：WebAuthn、TPM/设备证明、ClamAV、Redis、River、多租户隔离、代理配额生成（P1）、自更新与灰度（P2）。这些能力即使未实现，也不阻塞 P0；但不得在 P0 文档或 UI 中标记为已具备。
