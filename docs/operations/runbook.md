# 运维手册（P0）

> 状态：P0 基线
> 适用：`goapp serve`、`goapp worker`、`goapp migrate`、`verify-web`、PostgreSQL、对象存储
> 关联：[架构](../design/architecture.md)、[全栈规格](../design/fullstack-spec.md)、[数据模型](../design/data-model.md)、[错误码](../design/errors.md)

---

## 1. 生产拓扑与访问入口

```text
Client ─┐
Web ────┼─> Caddy / Nginx（TLS 1.3、限流、安全头）
        │        ├─ /            → verify-web 静态 dist
        │        ├─ /api/v1/*    → goapp serve（管理面）
        │        └─ /api/v4/*, /program, /report, /pubkey, /signing/keys
        │                        → goapp serve（客户端面）
        └─> goapp worker（advisory lock 单实例）→ PostgreSQL / 对象存储
```

| 路径 | 去向 | 说明 |
|---|---|---|
| `/` | Web dist | SPA 路由回退到 `index.html`，带缓存指纹 |
| `/api/v1/*` | `serve` 管理面 | Cookie 会话 + CSRF，仅 admin/agent |
| `/api/v4/*`、`/program`、`/report`、`/pubkey`、`/signing/keys` | `serve` 客户端面 | 自有 EV2；不接受浏览器 Cookie |
| `/health`、`/metrics` | `serve` | **只在内网暴露**，LB 不对外转发 |
| `/internal/deploy-events` | `serve` | 部署回调，只允许内网 / 部署系统来源，见 §7 |

- `serve` 无状态，可多实例水平扩展；`worker` 由 PostgreSQL advisory lock 保证同一时刻单实例执行。
- 数据库迁移只由 `goapp migrate` 独立执行，服务启动不自动迁移。

## 2. 环境分级与配置注入

| 环境 | 用途 | 要求 |
|---|---|---|
| dev | 本地开发 / 单机 compose | 可用自签证书；允许 fake 对象存储 |
| staging | 发布前验证，拓扑与 prod 一致 | 独立数据库与 bucket；禁止连 prod 资源 |
| prod | 生产 | TLS 1.3；admin 强制 TOTP；变更走发布单 |

- 配置统一由环境变量注入（12-factor）：数据库 DSN、对象存储端点与凭据、监听地址、限流阈值、部署回调 HMAC secret。
- 密钥材料（签名私钥、加密 KEK、TOTP 加密密钥）只从 KMS / 密钥管理服务读取，**不得写入仓库、镜像、配置文件、日志或环境转储**。
- 镜像构建不携带任何环境配置；同一镜像 tag 在 dev/staging/prod 提升，禁止按环境重新打包。
- 配置变更与密钥轮换必须留审计；任何 secret 误提交按泄露处理，立即轮换，不能只删提交。

## 3. 部署顺序与滚动发布

固定顺序：**migrate → serve → worker**。

1. `goapp migrate up`：只做向后兼容的 expand 迁移；执行前确认迁移与回滚脚本成对存在。
2. 滚动发布 `serve`：逐实例替换，`maxUnavailable=0`、`maxSurge=1`；新实例通过健康检查后才摘除旧实例，并等待在途请求排空。
3. 发布 `worker`：确认新 `serve` 已稳定；worker 使用同一版本 tag，避免新旧任务语义混跑。
4. 观察 10 分钟：错误率、P99、重放拒绝、outbox 积压、密钥解析失败。

健康检查：`/health` 为深检（数据库 ping、重放库可写、密钥 resolver 可用、对象存储可达、迁移版本匹配）；任一关键依赖不可用返回 `503`，LB 不得把流量导入该实例。liveness 只看进程存活，不能用深检结果触发重启风暴。

## 4. 回滚

| 对象 | 做法 |
|---|---|
| 服务镜像 | 回滚到上一个已知良好 tag；`serve` 与 `worker` 一起回退，保持同版本 |
| Web dist | 原子切回上一份构建产物；确认 `index.html` 与静态资源缓存版本一致 |
| 数据库 | 应用可回退到兼容 expand 迁移的上一版本；**破坏性 / contract 迁移禁止回滚**，只能前滚修复 |

- 发布前保留上一版镜像 tag 与 Web dist 版本号，回滚不重新构建。
- 迁移遵循 expand → backfill → switch → contract：应用回滚只发生在 expand 阶段完成、contract 尚未执行时。
- 若已执行破坏性迁移且必须恢复，走 §5 的备份恢复，不做逆向 SQL 回滚。
- 回滚后同样观察错误率与 P99，并记录回滚原因与影响范围。

## 5. 备份与恢复

- **PostgreSQL**：每日全量备份 + 持续 WAL 归档，支持按时间点恢复（PITR）；备份加密并异地保存，保留至少 30 天。
- **对象存储**：bucket 开启版本化，制品以 `sha256` 校验；误删可回滚到上一版本，删除走生命周期而非直接清空。
- **恢复演练**：每季度在隔离环境执行一次全量恢复 + PITR 演练，记录实测 RTO/RPO；未演练过的备份不视为可用备份。
- 恢复步骤：确认恢复点 → 恢复全量 → 回放 WAL 到目标时间 → 校验迁移版本与关键表计数 → 挂回应用 → 冒烟验证。
- 目标：RPO ≤ 15 分钟（WAL 归档延迟），RTO ≤ 2 小时；跨地域备份按需另配。

## 6. 应急处置

所有操作记录 `audit_events`（actor、action、target、result、trace_id），并对受影响对象说明恢复方式。

| 场景 | 操作 |
|---|---|
| 停用代理 | 账号置 `disabled`；删除该代理全部 Web 会话并递增 `session_generation`，旧 Cookie 立即失效；卡密仍有效但不能登录 |
| 注销会话 / 强制下线 | 删除 `web_sessions` 记录并递增 `session_generation`；客户端会话按 `card_id` / `device_id` 删除，必要时同步作废未到期租约 |
| 封禁设备 | `devices.status=blocked`，同时在 `access_rules` 写 deny；终止该设备现有客户端会话；后续 `/verify`、`/program` 一律拒绝 |
| 撤回公告 | 公告置 `recalled`，停止新下发；已缓存客户端在 `cache_ttl` 内仍可能展示，需紧急失效时发新 revision 并提升 generation |
| 吊销签名 KID | 在信任清单中把该 KID 标为 revoked 并广播新 manifest；用新 KID 重新签发受影响内容；客户端收到 `KEY_REVOKED` 后刷新清单 |
| 关闭客户端入口 | 在 LB 拒绝 `/api/v4/*`、`/program`、`/report`、`/pubkey`，或由 `serve` 返回 `503 SERVICE_UNAVAILABLE`；保留 `/api/v1/*` 供管理端处置 |

- 客户端入口关闭属于高影响操作：先公告、记录审批人，恢复时按入口逐项放开并验证。
- 处置后核对审计与指标，确认没有遗漏的活跃会话或已撤销密钥仍在签发。

## 7. 部署事件契约

部署系统在每次发布/回滚后调用 `POST /internal/deploy-events`。

- **鉴权**：请求头 `X-Deploy-Signature: sha256=<hex>`，对**原始请求体**用共享 secret 做 HMAC-SHA256；附 `X-Deploy-Timestamp`，超出允许窗口（如 5 分钟）拒绝，比较使用常量时间。签名失败返回 `401`，绝不落库。
- **字段**：`event_id`（全局唯一）、`type`（`deploy.start` / `deploy.finish` / `rollback`）、`service`（`serve` / `worker` / `web` / `migrate`）、`version`（镜像 tag 或 dist 版本）、`commit`、`environment`、`actor`、`occurred_at`、`trace_id`、`payload`。
- **幂等**：以 `event_id` 唯一约束去重；重复投递返回成功且不重复处理。按 `occurred_at` 排序，拒绝过旧或与当前环境状态冲突的事件。
- 处理成功返回 `202`；字段非法返回 `400`；只接受内网来源，公网不可达。

## 8. 观测与 SLO

- `/health`：深检输出各依赖状态，供 LB 与值班使用；失败细节只进日志，不对外暴露内部拓扑。
- `/metrics`：Prometheus 指标至少覆盖请求延迟直方图、错误率、重放拒绝、密钥解析失败、outbox 积压、数据库连接池。
- 日志：结构化 `log/slog`，字段含 `trace_id`、`request_id`、`route`、`status`、`latency_ms`、脱敏后的 actor/card；错误使用包限定标识（如 `envelope/v2.ErrRevoked`）。禁止记录卡密明文、原始硬件值、会话密钥、签名私钥。
- **SLO**：`/verify` P99 < 300ms，`/program` P99 < 500ms，月可用性 ≥ 99.9%。
- 告警：错误率、P99、`/health` 失败、证书到期、WAL 归档延迟、outbox 积压持续增长。

## 9. 发布检查清单

- [ ] 目标 commit 已在 main，Envelope v2 门禁与 CI 全绿。
- [ ] 迁移与回滚脚本成对评审；确认本次只含向后兼容变更。
- [ ] 发布前备份完成并抽验可恢复。
- [ ] 目标环境配置与密钥齐备，镜像内无任何 secret。
- [ ] staging 冒烟通过（登录、验证、内容下发、上报）。
- [ ] 按 migrate → serve → worker 顺序发布，健康检查全绿。
- [ ] 观察指标与日志 10 分钟，确认 SLO 未劣化。
- [ ] 记录上一版镜像 tag 与 Web dist 版本，回滚方案就绪。
- [ ] 发布事件已上报 `/internal/deploy-events`，审计可查。
- [ ] 对外公告与值班交接完成。
