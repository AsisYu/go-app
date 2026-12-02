# 设计决策记录（ADR）

> 记录已采纳的架构与产品决策，供实现与评审对齐。
> 关联：[全栈规格](../fullstack-spec.md)、[架构](../architecture.md)、[数据模型](../data-model.md)、[错误码](../errors.md)

| ID | 日期 | 决策 | 理由 | 状态 |
|---|---|---|---|---|
| D-001 | 2026-12-02 | 平台不做出售、订单、支付、结算；只做 admin、代理、卡密、内容与公告。 | 聚焦卡密权威与内容下发这一核心闭环，交易类能力不属于当前平台职责。 | accepted |
| D-002 | 2026-12-02 | 服务端全 Go，不使用 Python / FastAPI。 | 一个仓库、一个镜像、三个命令；单一语言栈降低部署与依赖复杂度。 | accepted |
| D-003 | 2026-12-02 | Web 使用独立仓库 `AsisYu/verify-web`，单个 Vue SPA，admin/agent 按角色路由。 | 前后端分离发布；单 SPA 复用组件与鉴权，契约由 `openapi-typescript` 生成并锁定 `contract-vX.Y.Z`。 | accepted |
| D-004 | 2026-12-02 | 卡密批次只在创建响应中一次性返回原文，不支持二次导出；响应丢失则废弃整批重新生成。 | 库中只存 HMAC 哈希，原文不落库；响应丢失时整批作废重发，避免明文扩散与二次泄露面。 | accepted |
| D-005 | 2026-12-02 | Admin MFA 在 P0 使用 TOTP；WebAuthn 放 P1。 | TOTP 组件成熟、客户端无需额外支持；WebAuthn 依赖更多端侧能力，延后。 | accepted |
| D-006 | 2026-12-02 | P0 组件收敛为 chi、oapi-codegen、pgx/sqlc/goose、scs、cron+outbox、minio-go、slog+Prometheus；Redis/River/Casbin/ClamAV/OTel 暂缓。 | 单机依赖最少；outbox + advisory lock 已满足调度需求，避免过早引入额外中间件。 | accepted |
| D-007 | 2026-12-02 | 设备标识 P0 使用稳定硬件组件精确匹配 + 人工换绑；加权匹配放 P1。 | 精确匹配误绑风险低、可解释；加权匹配需要更多真实样本再评估。 | accepted |
| D-008 | 2026-12-02 | P0 不做多租户；代理是账号层级，但必须做对象级隔离。 | 代理不是租户，跨账号访问一律 404；对象级隔离不因单租户而放松。 | accepted |
| D-009 | 2026-12-02 | 公告拆成客户端签名公告（`client_notice_revisions`）与代理内部公告（`internal_notices`），端点与签名策略分开。 | 客户端公告需要独立签名域 `app-notice-v1` 与防回退 generation；内部公告走 Cookie 会话，不签名。 | accepted |
| D-010 | 2026-12-02 | 强更与黑名单的最终阻断在服务端 `/verify`、`/program`，客户端提示不是安全边界。 | 客户端可被绕过或调试，只有服务端拒绝旧构建与黑名单命中才构成强制约束。 | accepted |

## 追加规则

新决策按编号追加，不删除旧条目；被取代的决策标为 `superseded` 并指向新编号。
