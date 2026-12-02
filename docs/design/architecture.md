# goapp 全栈架构

> 状态：P0 基线
> 基线：`origin/main @ e0cc361`
> 关联：`fullstack-spec.md` 定义功能；本文定义模块、边界、数据流与部署。

---

## 1. 形态

- 一个 Go 仓库、一个镜像、三个命令：`goapp serve`、`goapp worker`、`goapp migrate`。
- 模块化单体，不做微服务、服务网格、微前端。
- Web 独立仓库 `AsisYu/verify-web`，单个 Vue SPA，admin 与 agent 通过路由与权限区分。

```mermaid
flowchart LR
    WEB["verify-web<br/>Vue SPA"] -->|"/api/v1 + Cookie"| API
    CLI["app-client"] -->|"/api/v4 + EV2"| API
    API["goapp serve"] --> DOM["领域服务<br/>代理 / 卡密 / 公告 / 制品 / 设备 / 审计"]
    DOM --> PG[(PostgreSQL)]
    DOM --> S3[(MinIO / S3)]
    WORKER["goapp worker<br/>cron + outbox"] --> PG
    WORKER --> S3
    API -.-> AUTH["clientauth / clientcontent<br/>EV2 唯一实现"]
```

---

## 2. 目录与依赖规则

```text
cmd/app-server            组装 serve；不含业务逻辑
cmd/worker                组装 worker
cmd/migrate               组装 migrate
internal/httpapi/client   客户端面路由：/pubkey /api/v4/* /program /report
internal/httpapi/web      管理面路由：/api/v1/*
internal/clientauth       客户端认证端口与 EV2 实现
internal/clientcontent    内容签发端口与 EV2 实现
internal/domain           代理、卡密、公告、制品、设备、审计
internal/repo             PostgreSQL / 对象存储适配
internal/jobs             outbox 任务
pkg/envelope/v2           信封线格式（核心资产）
pkg/lease pkg/session     租约与密钥协商
pkg/trust pkg/keystore    签名清单与密钥生命周期
pkg/replay                持久化重放库
pkg/runtime               执行器与宿主桥
```

三条硬规则：

1. `internal/domain`、`internal/httpapi/web`、`internal/repo` 不得 import `pkg/envelope/v2`、`pkg/lease`、`pkg/session`、`pkg/trust/signing`。
2. EV2 只出现在 `internal/clientauth`、`internal/clientcontent` 及其实现中。
3. 客户端认证升级时新增 `/api/v5` 适配器，领域层只继续依赖 `Principal`。

CI 用 `depguard` 或 `go list -deps` 执行上述规则，违反即失败。

---

## 3. 客户端认证端口

```go
type Principal struct {
    CardID      string
    DeviceID    string
    SessionID   string
    Caps        []string
    AuthVersion int
    ExpiresAt   time.Time
}

type Authenticator interface {
    Authenticate(ctx context.Context, r *http.Request) (Principal, error)
}

type ContentIssuer interface {
    Issue(ctx context.Context, p Principal, artifact Artifact) ([]byte, error)
}
```

- P0 只有 `auth/ev2` 一个实现；不建插件注册器、不做动态发现、不并行双适配器。
- 认证与内容签发拆成两个接口，不合并。
- 未来 `/api/v5` 再写第二个实现；领域层不改。
- 适配器必须通过统一的契约测试与失败面用例。

```mermaid
flowchart TB
    R["HTTP Route"] --> A["Authenticator"]
    A --> E["auth/ev2"]
    A --> C["CardService / DeviceService"]
    A --> P["Principal"]
    P --> B["业务 Handler"]
    B --> I["ContentIssuer"]
    I --> E
```

---

## 4. 认证与授权

### 4.1 Web

- Cookie 会话：`__Host-sid`，HttpOnly/Secure/SameSite=Lax/Path=/。
- CSRF：`__Host-csrf` 可读 Cookie + `X-CSRF-Token`，所有已认证非 GET 请求校验；另加 Origin 校验。
- 登录响应使用 `next_action`：`authenticated` / `mfa_required` / `bind_mfa`。
- 会话 idle 30 分钟、absolute 8 小时；登录、MFA 完成、权限变化后轮换 sid。
- 强制下线递增 `session_generation`，旧 Cookie 立即失效。
- P0 权限码见 `fullstack-spec.md`；角色与权限存 `users.role`，不再建多对多表。

### 4.2 客户端

- 卡密 + 设备指纹 → 服务端校验 → 一次性 ECDH + HKDF → 15 分钟租约。
- `Principal` 由认证适配器产出，领域层只消费它。
- `/program` 校验 session、制品权益、build、component、`caps ⊆ 会话授权`，并分配持久化递增 `seq`。
- `/report` 必须带会话证明与 `event_id`。

---

## 5. 数据流

### 5.1 客户端启动

见 `fullstack-spec.md` §5.1。关键点：

- 公告先于卡密验证拉取，只返回全局/构建级。
- 强更与黑名单的最终阻断在 `/verify`、`/program`，客户端展示不是安全边界。
- 内容验签失败不执行；重放拒绝不降级。

### 5.2 公告发布

```mermaid
sequenceDiagram
    participant A as Admin SPA
    participant API as Web API
    participant DB as PostgreSQL
    participant W as Worker
    participant C as Client

    A->>API: 创建/发布客户端公告
    API->>DB: 写 revision + generation
    API->>DB: 签名 feed（app-notice-v1）
    API-->>A: 发布结果
    W->>DB: 刷新公告缓存任务
    C->>API: GET /api/v4/notice
    API-->>C: 签名 feed + ETag
    C->>C: 验签 → 缓存 → 展示
```

### 5.3 异步任务

P0 使用 `outbox_events` 表 + `robfig/cron/v3` 扫描 + PostgreSQL advisory lock 选主；不引入 River/Redis。

八类任务：`client_notice_refresh`、`internal_notice_fanout`、`report_normalize`、`card_expiry`、`session_expiry`、`lease_cleanup`、`audit_retention`、`artifact_cache_refresh`。

所有任务必须幂等；`attempts`、`run_at`、`last_error` 落表；`FOR UPDATE SKIP LOCKED` 抢占。

---

## 6. 组件清单

### 6.1 P0 采用

| 能力 | 组件 |
|---|---|
| HTTP | `chi/v5` |
| 契约 | `oapi-codegen` + `openapi-typescript` |
| DB | PostgreSQL + `pgx/v5` + `sqlc` + `goose` |
| Web 会话 | `alexedwards/scs/v2` + PostgreSQL store |
| MFA | `pquerna/otp`（TOTP）；WebAuthn P1 |
| 调度 | `robfig/cron/v3` + outbox |
| 对象存储 | `minio-go/v7` |
| 观测 | `log/slog` + Prometheus |
| 设备采集 | `gopsutil` + 平台原生读取 |
| Web | Vue 3 + Vite + TypeScript + Pinia + Element Plus |
| 客户端认证 | 现有 EV2，收进 `clientauth` / `clientcontent` |

### 6.2 暂缓

Redis、River、Casbin、WebAuthn、ClamAV、OpenTelemetry、TPM/设备证明、后量子、自更新、灰度、多地域。

### 6.3 不采用

Keycloak、Ory Kratos、Zitadel、Temporal、Kafka、微服务、服务网格、微前端、全栈脚手架（gin-vue-admin 一类）、共享签名域。

---

## 7. 部署拓扑

```mermaid
flowchart TB
    LB["Caddy / Nginx<br/>TLS 1.3 + 限流 + 安全头"] --> S1["goapp serve"]
    LB --> WEB["verify-web 静态 dist"]
    S1 --> PG[(PostgreSQL)]
    S1 --> S3[(MinIO / S3)]
    W["goapp worker"] --> PG
    W --> S3
    S1 --> PROM["Prometheus"]
    S1 --> LOG["结构化日志"]
```

- 同域：`/` → Web dist，`/api/v1/*` → 管理面，`/api/v4/*`、`/program`、`/report`、`/pubkey`、`/signing/keys` → 客户端面。
- `serve` 无状态，可多实例；`worker` 由 advisory lock 保证单实例执行。
- 迁移由 `goapp migrate` 独立执行，服务启动不自动迁移。

---

## 8. 仓库与契约

| 仓库 | 内容 |
|---|---|
| `AsisYu/go-app` | Go 服务端、客户端、协议、文档、`api/openapi.yaml` |
| `AsisYu/verify-web` | 单个 Vue SPA、`docs/ux-spec.md`、`docs/contract-sync.md` |

契约链路：

```text
api/openapi.yaml（手写唯一来源）
  → oapi-codegen（Go 接口与类型）
  → openapi-typescript（verify-web packages/api-types）
  → CI: 重新生成 + git diff --exit-code
```

跨仓同步使用 `contract-vX.Y.Z` tag；verify-web 锁定该 tag，不复制 YAML。

客户端协议仍以 `docs/protocol/envelope-v2.md` + `pkg/envelope/v2` 为权威，EV2 在 OpenAPI 中仅以 opaque base64 string 出现。

---

## 9. 安全边界

- 本机被控制、客户端被调试时，不承诺脚本与密钥不可提取。
- 硬件指纹是连续性证据，不是认证。
- 公告签名域 `app-notice-v1` 与脚本签名作用域分离。
- 强更与黑名单的最终阻断在服务端。
- 失败一律关闭：卡密/设备/黑名单查询失败、验签失败、密钥状态异常、重放失败均拒绝。

详见 `security.md`。
