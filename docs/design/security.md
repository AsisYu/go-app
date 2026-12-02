# goapp 安全设计（P0）

> 状态：P0 基线
> 关联：`fullstack-spec.md` 定义功能与验收；`architecture.md` 定义模块边界；`errors.md` 定义失败面；`data-model.md` 定义落库字段。
> 本文只约束 P0。P1/P2 项仅作标注，不构成 P0 已具备的能力。

---

## 1. 目标、P0 范围与不做的承诺

### 1.1 安全目标

- 服务端是唯一信任根：卡密、设备绑定、构建支持、黑名单、能力集与制品权益都由服务端判定。
- 机密只以不可逆形式或包裹形式落库；原文只在必要的一次性响应中出现。
- 下发内容具备来源认证、完整性、上下文绑定与防重放/防降级。
- 管理面与代理面按对象授权，跨账号请求不可枚举。
- 安全失败一律关闭，并留下可追溯的追加式审计。

### 1.2 P0 范围

| 域 | P0 内容 |
|---|---|
| 管理面 | Argon2id 口令、TOTP 强制、受限首绑会话、CSRF/Origin、会话轮换与强制下线 |
| 代理面 | 邀请激活、登录、仅本人数据、跨账号 404 |
| 卡密 | 128 bit 随机、HMAC 存储、一次性导出、吊销、换绑 |
| 设备 | 组件哈希精确匹配、`quality=weak` 标记、人工换绑 |
| 客户端 | 卡密 + 设备验证、15 分钟租约、EV2 内容、公告验签、强更、上报 |
| 审计 | 高风险操作追加写、脱敏、可查询 |

### 1.3 明确不做的安全承诺

- 本机被控制、客户端被调试时，不承诺脚本和密钥不可提取。加密只提高分析成本。
- 硬件指纹只是设备连续性证据，不是认证。
- TLS 保护传输；EV2 保护内容来源、完整性和上下文绑定。
- P0 不做多租户；代理不是租户，但代理数据必须对象级隔离。
- 不承诺 exactly-once；重放与崩溃恢复语义是 at-most-once。
- 不承诺 Go 运行时内存擦除覆盖全部副本；擦除按 best-effort 处理。
- WebAuthn、ClamAV、TPM、后量子、自更新只列 P1/P2，不作为 P0 已具备的安全能力。

---

## 2. 资产与信任边界

### 2.1 资产

| 资产 | 所在 | 保护方式 |
|---|---|---|
| 卡密原文 | 创建响应、客户端 | 只出现一次；不入库、不进日志 |
| 卡密 HMAC | PostgreSQL | `HMAC-SHA256(pepper, normalized_key)` |
| 口令 | PostgreSQL | Argon2id，每用户 salt |
| TOTP secret | PostgreSQL | KMS/KEK 包裹 |
| Web 会话与 CSRF token | Cookie、`web_sessions` | HttpOnly/Secure；`session_generation` 失效 |
| 客户端会话密钥 | 客户端内存 | 一次性 ECDH + HKDF 派生；服务端不持久化 |
| 签名私钥 / 离线 root | KMS/HSM、`pkg/trust/signing` | 不下发客户端 |
| 加密 epoch 密钥 | keystore | 不下发客户端；active/decrypt-only/revoked |
| 制品与信封 | 对象存储、传输 | SHA256 校验 + EV2 |
| 审计 | PostgreSQL | 只 INSERT、脱敏、保留 180 天 |
| 设备指纹 | PostgreSQL | 只存组件哈希与 `fingerprint_hash` |

### 2.2 信任边界

```mermaid
flowchart LR
  subgraph U["不可信：用户设备"]
    C["客户端进程<br/>卡密 / 会话密钥 / 脚本"]
    B["Admin / Agent 浏览器"]
  end
  subgraph E["边界：TLS 终止"]
    LB["Caddy / Nginx<br/>TLS 1.3 + 限流 + 安全头"]
  end
  subgraph T["受信服务区"]
    API["goapp serve"]
    W["goapp worker"]
    PG[(PostgreSQL)]
    S3[(MinIO / S3)]
  end
  subgraph K["密钥域"]
    KMS["KMS / KEK"]
    ROOT["离线 Ed25519 root<br/>KMS / HSM"]
  end
  C -->|"EV2 + TLS"| LB
  B -->|"Cookie + CSRF + TLS"| LB
  LB --> API
  API --> PG
  API --> S3
  W --> PG
  W --> S3
  API --> KMS
  ROOT -->|"签发 signing_kid 绑定"| API
```

边界判定：

- 客户端所在主机不可信：任何下发到客户端的密钥都可能被提取，服务端不得把客户端结论当授权依据。
- TLS 只解决传输机密性与完整性，不解决内容来源；内容来源由 EV2 与公告签名解决。
- PostgreSQL 与对象存储位于服务端信任区；数据库或存储被完全控制不在 P0 威胁模型内，但机密落库仍需最小化以缩小泄露面。
- 管理面与客户端面共享同一信任根，但使用不同的凭证体系与授权路径。

---

## 3. 账号、MFA、Web Session 与代理隔离

### 3.1 登录与 MFA

- 口令校验固定使用 Argon2id；账号不存在时执行同参数 dummy hash，响应、状态码与耗时不可区分（SEC-01）。
- 登录响应只返回 `next_action`：`authenticated` / `mfa_required` / `bind_mfa`，不返回布尔状态位与 `remaining_attempts`。
- 失败 5 次延迟 30 秒；10 次冻结 15 分钟并告警；锁定返回 `423 ACCOUNT_LOCKED`，`locked_until` 只放错误 `details`。
- TOTP 校验拒绝 `last_used_step` 及之前的码，防止同窗口重放；secret 由 KMS/KEK 包裹后落 `totp_credentials.secret_enc`。
- Admin 未完成 MFA 时只有受限会话：仅可访问首绑流程与 `/auth/me`，其余管理路由返回 `MFA_REQUIRED`（SEC-02）。
- 登录完成、MFA 完成、权限变化后轮换 sid；旧 sid 立即失效。

### 3.2 Web 会话与 CSRF

- Cookie `__Host-sid`：HttpOnly、Secure、SameSite=Lax、Path=/；`__Host-csrf` 为可读 Cookie，配合 `X-CSRF-Token`。
- 所有已认证非 GET 请求同时校验 CSRF token 与 `Origin`；任一缺失或不匹配即拒绝（SEC-03）。
- idle 30 分钟、absolute 8 小时；敏感操作要求 5 分钟内重新认证。
- 强制下线删除会话并递增 `users.session_generation`，旧 Cookie 立即失效。
- 会话存储使用 `scs` + PostgreSQL；会话 token 与 CSRF token 不进日志。

### 3.3 代理对象级隔离

- 代理是账号层级，不是租户；P0 单租户，不建独立 schema、独立数据库或租户路由。
- 所有代理查询在服务端按 `Principal` 的 `agent_id` 追加过滤，不信任前端传入的归属字段。
- 跨账号读取返回 `404`，不返回 `403`，避免通过状态码枚举他人资源（SEC-03、AC-A4）。
- 代理只能看到自己的卡密、公告、登录历史与用量；P0 代理生成卡密为 P1，不在释放范围。
- 停用代理立即吊销其全部 Web 会话；卡密状态不变，但无法再登录管理面。

---

## 4. 卡密、设备指纹与黑名单

### 4.1 卡密

- 128 bit 随机熵，格式 `GOAPP-` + 分组大写；规范化后计算 `HMAC-SHA256(pepper, key)`。
- 数据库只存 `cards.card_key_hash`、`last4`、状态与有效期；原文只在批次创建响应返回一次（SEC-04、SEC-05）。
- 响应丢失时废弃整批、重新生成并审计；P0 不支持二次导出。
- 校验对外统一 `INVALID_CREDENTIAL`：不存在、过期、吊销、设备不符不区分；列表只显示掩码与 last4。
- 吊销立即拒绝新租约；已签发租约到期失效。续期修改 `expires_at` 并审计前后值。
- 换绑清空当前活动绑定；每卡 30 天最多 1 次，超限拒绝并审计（AC-A9）。

### 4.2 设备指纹

- 采集 Windows SMBIOS UUID、主板序列号、系统盘序列号、MachineGuid；Linux DMI `product_uuid`、`board_serial`、磁盘序列号、`machine-id`。
- 规范化：去空格、大写、剔除空值、全 0/全 F、`To be filled by O.E.M.` 等占位值。
- 只存组件哈希与 `devices.fingerprint_hash`；原始值不落库、不进日志、不进上报载荷（SEC-05）。
- P0 使用稳定组件组合精确匹配；不匹配要求人工换绑，不自动迁移绑定。
- 虚拟机或无可信 DMI 标记 `quality=weak`，允许绑定但后台标记，供人工复核。
- 对外设备码为 `DEV-` + base32(device_id 前 10 字节)。
- 硬件指纹可伪造，只是连续性证据，不是认证因子。

### 4.3 黑名单

- `access_rules` 支持 `device` / `card` / `ip` 三类主体，主体规范化后哈希存储，原始值不落库。
- 默认拒绝优先；白名单模式默认关闭；规则带生效与过期时间。
- `/verify` 与 `/program` 都检查黑名单；查询失败按失败关闭处理（AC-S2、SEC-06）。
- 命中返回 `BLOCKED`，具体规则与理由只进审计，不返回客户端。

---

## 5. 客户端认证、EV2、公告签名与强更

### 5.1 卡密验证与会话

- 请求携带卡密、设备指纹、`build_id`、`bind_server`、客户端一次性公钥与 nonce。
- 服务端校验卡密状态、设备匹配、构建支持、黑名单与限流；首次激活写绑定，之后校验现有绑定。
- 通过后签发 15 分钟租约，并用一次性 ECDH + HKDF 派生会话密钥；`client_sessions` 只存 `session_id_hash`、`card_id`、`device_id`、`caps`、`seq`、`key_epoch`。
- `bind_server` 由服务端权威绑定，客户端声明不构成授权。
- 认证与内容授权分离：认证只回答“是谁”，`/program` 还要回答“能取什么、能不能执行”。

### 5.2 EV2 内容保护

- EV2 线格式、算法与状态机以 `docs/protocol/envelope-v2.md` 为准；本节只固定安全结论。
- Ed25519 签名覆盖完整 body（含 header、密文与 tag）；签名、AAD 与 HKDF `info` 使用同一份 canonical header，换 build/server/component/session 无法互解。
- 加密 epoch 密钥不下发客户端；`active` 可签可解，`decrypt-only` 只解密且不等于可执行，`revoked` 全拒。
- 重放身份为 `(key_kid, key_epoch, session_id)`，nonce 一次性、`seq` 严格递增；持久化存储不可用时拒绝，不降级为内存放行。
- 验证失败不执行、不落明文、不产生执行副作用；错误按 `errors.md` 映射，日志使用包限定标识。

### 5.3 公告签名与强更

- 公告整包使用独立签名域 `app-notice-v1` 签 `revision + generation + payload`；该域与脚本签名作用域必须分开，不复用密钥、kid 或域前缀（SEC-09）。
- 客户端持久化 `generation`，拒绝低 generation；`304` 仍校验本地缓存签名与有效期，不能只凭缓存命中就展示。
- 公告验签失败：不展示、不降级、清缓存并上报；正文只允许纯文本/受限 Markdown，下载地址只允许配置的 HTTPS 域，禁止 HTML 与 `javascript:`。
- 强更与黑名单的最终阻断在服务端 `/verify` 和 `/program`；客户端展示更新页只是体验，不是安全边界。
- 公告接口故障允许客户端使用缓存或跳过展示（fail-open），但该例外不覆盖卡密、内容与强更判定（见 §7）。

### 5.4 上报

- `/report` 必须带会话证明与 `event_id`；服务端按 `event_id` 唯一约束去重，重复上报不产生重复记录（SEC-10）。
- 未认证、会话过期或作用域不符的上报拒绝；上报内容脱敏，不接收原始硬件值与卡密。
- 客户端离线队列有界，超限丢最旧并计数；上报失败不阻断本地执行，也不改变授权结论。

---

## 6. 密钥与秘密生命周期

| 秘密 | 生成 | 存储 | 使用边界 | 轮换 / 吊销 |
|---|---|---|---|---|
| 卡密 pepper | KMS/秘密管理生成 | KMS，版本化 | 仅服务端计算 HMAC | 双版本并行校验，迁移完成后吊销旧版本 |
| 口令哈希 | 用户注册/改密 | `users.password_hash` | 仅登录校验 | 参数升级时登录重哈希 |
| TOTP secret | 首绑生成 | `totp_credentials.secret_enc`，KMS/KEK 包裹 | 仅绑定用户校验 | 重置即删除旧 secret 并审计 |
| Web 会话 token | `scs` 生成 | PostgreSQL | 仅 Cookie 携带 | 登录、MFA、权限变化轮换；强制下线删除 |
| CSRF token | 会话建立时生成 | Cookie + 会话 | 非 GET 校验 | 随 sid 轮换 |
| 客户端会话密钥 | ECDH + HKDF | 客户端内存；服务端不持久化 | 单会话、15 分钟 | 会话过期即失效 |
| 签名私钥 | 离线/受控生成 | KMS/HSM；服务端 `pkg/trust/signing` | 只签不发 | 新 kid 并行、旧 kid 过期后移除 |
| 离线签名 root | 离线仪式 | KMS/HSM | 只签 `signing_kid` 绑定 | 更换 root 需客户端信任集升级 |
| 加密 epoch 密钥 | keystore `Rotate` | keystore | 只用于 EV2 | `active → decrypt-only → revoked`；恢复不提升权限 |
| 制品 | 上传生成 | 对象存储 | EV2 封装后下发 | 撤回停止新下发，已发信封到期失效 |

规则：

- 原始卡密、硬件值、会话密钥、签名私钥、明文载荷不进数据库列、不进日志、不进审计详情、不进 URL 查询参数（SEC-05）。
- 密钥操作（轮换、吊销、恢复、kid 变更）必须审计，记录 actor、目标 kid/epoch、结果与 trace_id，不记录密钥材料（SEC-11）。
- 私钥只在服务端签名路径可见；`internal/domain` 与 Web 层不得 import 签名包（`architecture.md` 依赖规则）。
- 解密密钥与签名密钥分层，任一泄露不自动扩大另一层权限。
- P1/P2 才考虑 WebAuthn、TPM/设备证明、后量子迁移与自更新签名；P0 不把它们写进发布门槛。

---

## 7. 失败关闭矩阵与审计字段

### 7.1 失败关闭矩阵

| 场景 | 触发点 | 行为 | 对外码 | 审计 |
|---|---|---|---|---|
| 卡密/设备查询失败 | `/verify`、`/program` | 拒绝签发租约/信封，不猜测结果 | `SERVICE_UNAVAILABLE` | 记录 trace_id 与阶段 |
| 最低版本查询失败 | `/verify`、`/program` | 拒绝请求；不因读不到配置而放行旧构建 | `SERVICE_UNAVAILABLE` | 记录设置键与失败原因 |
| 黑名单查询失败 | `/verify`、`/program` | 拒绝；默认拒绝优先 | `SERVICE_UNAVAILABLE` | 记录规则类型与主体哈希 |
| manifest/公告验签失败 | 服务端发布、客户端接收 | 不发布、不下发、不展示；客户端清缓存并上报 | `SIGNATURE_INVALID` | 记录 kid、generation、来源 |
| Envelope 验签/密钥/重放失败 | `/program`、执行前 | 不进入执行引擎，不落明文，不产生执行副作用 | 按 `errors.md` 映射 | 包限定错误标识 |
| ReplayStore 不可用 | 服务端签发、客户端验证 | 拒绝签发/执行；不回退到内存放行 | `SERVICE_UNAVAILABLE` | 记录 store 状态 |
| 上报失败 | `/report`、客户端队列 | 不阻断执行；队列有界、丢最旧计数；服务端不记录未认证上报 | `SERVICE_UNAVAILABLE` / `INTERNAL` | 仅记录服务端拒绝原因 |
| 公告接口失败 | 客户端启动 | 允许用缓存或跳过展示；强更与黑名单仍由 `/verify`、`/program` 关闭 | 无（客户端本地处理） | 上报拉取失败计数 |

说明：

- 失败关闭的判定点是服务端授权路径，不是客户端 UI。
- 唯一的 fail-open 例外是公告展示与客户端上报队列；两者都不参与卡密、内容、强更、黑名单的授权判定。
- `INVALID_CREDENTIAL` 只用于凭证无效，不用于依赖故障；依赖故障用 `SERVICE_UNAVAILABLE`，避免把故障误报成凭证问题。

### 7.2 审计字段

`audit_events` 追加写，只允许 INSERT：

| 字段 | 内容 |
|---|---|
| `actor` | 用户 / 代理 / system |
| `action` | 登录、MFA、邀请、卡密生成/吊销/换绑、公告发布/撤回、制品发布/撤回、强制下线、密钥轮换/吊销 |
| `target` | 对象类型与脱敏标识 |
| `result` | 成功 / 拒绝 / 失败原因分类 |
| `trace_id` | 与请求、日志、错误响应一致的追踪 ID |
| `ip_hash` | 规范化 IP 的带 pepper 哈希，不存原文 |
| `detail` | 脱敏详情；不含卡密、硬件值、密钥、明文载荷 |
| `created_at` | 服务端时间 |

- 审计与业务写入同事务或经 outbox 保证最终必达；失败不静默吞掉。
- 安全错误使用包限定标识（如 `envelope/v2.ErrReplay`、`keystore.ErrRevoked`），禁止裸写 `ErrRevoked`。
- 审计保留 180 天；查询按权限码 `audit:read`，导出为 P1。

---

## 8. P0 安全验收与测试映射

| ID | 验收条件 | 关联 | 测试映射 |
|---|---|---|---|
| SEC-01 | 账号不存在与口令错误不可区分；渐进锁定。 | AC-A2 | `testing.md` §2、§6；登录枚举/计时/锁定用例 |
| SEC-02 | Admin 未完成 MFA 只能访问首绑与 `/auth/me`；登录/MFA 后轮换 sid。 | AC-A1 | `testing.md` §2、§5；受限会话与 sid 轮换用例 |
| SEC-03 | Web 非 GET 缺 CSRF 或 Origin 校验失败拒绝；跨账号返回 404。 | AC-A4 | `testing.md` §2、§6；CSRF/Origin/IDOR 用例 |
| SEC-04 | 卡密只存 HMAC；原文只出现一次；无效统一 `INVALID_CREDENTIAL`。 | AC-A5 | `testing.md` §2、§4、§5 |
| SEC-05 | 原始卡密、硬件值、会话密钥、签名私钥、明文载荷不进库或日志。 | AC-C3 | `testing.md` §2、§4、§6；落库/日志扫描 |
| SEC-06 | `/verify` 检查卡密、设备、构建、黑名单；关键查询失败 fail closed。 | AC-S2 | `testing.md` §2、§7；依赖故障注入 |
| SEC-07 | `/program` 校验 session、制品权益、`caps ⊆ 授权`、服务端递增 `seq`。 | AC-C6、AC-S2 | `testing.md` §2、§5、§6 |
| SEC-08 | 被篡改、重放、低 seq、错误作用域、旧密钥的 envelope 不进入执行引擎。 | AC-C6 | 见 `docs/testing/envelope-v2-ac-nt.md`；`testing.md` §3 只做引用与集成补位 |
| SEC-09 | 公告独立签名域、generation 防回退、304 仍复验；HTML/非法链接不生效。 | AC-A7、AC-C5 | `testing.md` §2、§5、§6 |
| SEC-10 | `/report` 必须带会话证明与 `event_id`，重复不产生重复记录。 | AC-C7 | `testing.md` §2、§4、§5、§6 |
| SEC-11 | 登录、邀请、卡密、公告、制品、换绑、强制下线、密钥操作有追加式审计且脱敏。 | AC-S3 | `testing.md` §2、§4、§6 |

P0 不纳入验收的能力：WebAuthn、ClamAV、TPM/设备证明、后量子、自更新、Redis/River、多租户。它们只在 P1/P2 规划中出现，不阻塞 P0 发布。
