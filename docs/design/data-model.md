# 数据模型（P0）

> 状态：P0 基线
> 数据库：PostgreSQL
> 迁移：`goose`，由 `goapp migrate` 独立执行，服务启动不自动迁移。

---

## 1. 关系图

```mermaid
erDiagram
    USERS ||--o{ WEB_SESSIONS : has
    USERS ||--o{ TOTP_CREDENTIALS : has
    USERS ||--o{ CARD_BATCHES : creates
    CARD_BATCHES ||--o{ CARDS : contains
    CARDS ||--o{ DEVICE_BINDINGS : binds
    DEVICES ||--o{ DEVICE_BINDINGS : binds
    CARDS ||--o{ REPORTS : attributed
    CLIENT_SESSIONS ||--o{ REPORTS : reports
    USERS ||--o{ AUDIT_EVENTS : acts
```

---

## 2. 表定义

### 2.1 `users`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| username | text | UNIQUE, NOT NULL |
| password_hash | text | NOT NULL（Argon2id） |
| role | text | `admin` / `agent` |
| status | text | `invited` / `active` / `disabled` |
| agent_code | text | agent 可选，UNIQUE |
| invitation_token_hash | bytea | 邀请码哈希，单次 |
| invitation_expires_at | timestamptz | 24 小时 |
| created_at / updated_at | timestamptz | NOT NULL |

### 2.2 `web_sessions`

`scs` 会话存储：`token`（PK）、`data`（bytea）、`expiry`（timestamptz）。另在用户上维护 `session_generation`，强制下线时递增。

### 2.3 `totp_credentials`

| 列 | 类型 | 约束 |
|---|---|---|
| user_id | uuid | PK, FK users |
| secret_enc | bytea | KMS/KEK 包裹 |
| confirmed_at | timestamptz | NULL 表示未完成 |
| last_used_step | bigint | 重放拒绝 |

### 2.4 `card_batches`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| batch_no | text | UNIQUE |
| agent_id | uuid | FK users，可空 |
| quantity | int | ≤ 5000 |
| validity_policy | jsonb | 天数/固定到期 |
| status | text | `created` / `revoked` |
| created_by | uuid | FK users |
| created_at | timestamptz | NOT NULL |

### 2.5 `cards`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| batch_id | uuid | FK card_batches |
| agent_id | uuid | FK users，可空 |
| card_key_hash | bytea | UNIQUE, NOT NULL |
| last4 | text | 列表展示 |
| status | text | `unused` / `active` / `expired` / `revoked` |
| expires_at | timestamptz | NOT NULL |
| created_at / updated_at | timestamptz | NOT NULL |

### 2.6 `devices`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| device_code | text | UNIQUE，`DEV-` + base32 |
| fingerprint_hash | bytea | UNIQUE, NOT NULL |
| components_json | jsonb | 只存组件哈希 |
| quality | text | `strong` / `weak` |
| status | text | `active` / `blocked` |
| first_seen / last_seen | timestamptz | NOT NULL |

### 2.7 `device_bindings`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| card_id | uuid | FK cards |
| device_id | uuid | FK devices |
| status | text | `active` / `revoked` |
| bound_at | timestamptz | NOT NULL |
| revoked_at | timestamptz | NULL |

约束：同一 card 同时最多一条 `active`。

### 2.8 `client_sessions`

| 列 | 类型 | 约束 |
|---|---|---|
| session_id_hash | bytea | PK |
| card_id | uuid | FK cards |
| device_id | uuid | FK devices |
| server_id | text | 权威绑定 |
| build_id | text | |
| caps | text[] | 服务端授权结果 |
| seq | bigint | 会话内单调递增 |
| key_epoch | bigint | |
| expires_at | timestamptz | 15 分钟 |

### 2.9 `client_notice_revisions`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| notice_id | uuid | 同一公告 |
| revision | int | |
| generation | bigint | 全局单调递增 |
| payload_json | jsonb | 公告内容 |
| signature | bytea | `app-notice-v1` |
| kid | text | |
| status | text | `draft` / `published` / `recalled` |
| starts_at / ends_at | timestamptz | |
| not_after | timestamptz | |

### 2.10 `internal_notices`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| audience_type | text | `all_agents` / `agent` |
| audience_id | uuid | 可空 |
| title / body | text | |
| status | text | `published` / `recalled` |
| starts_at / ends_at | timestamptz | |

已读记录可放 `notice_reads(notice_id, user_id, read_at)`；P0 只增一张轻表。

### 2.11 `artifacts`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| artifact_key | text | 与 version 联合唯一 |
| version | text | |
| component | text | |
| capability | text | |
| object_key | text | 对象存储 |
| sha256 | bytea | NOT NULL |
| size | bigint | |
| status | text | `draft` / `active` / `revoked` |

### 2.12 `reports`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| event_id | text | UNIQUE |
| card_id | uuid | |
| device_id | uuid | |
| session_id_hash | bytea | |
| event_type | text | |
| payload | jsonb | 脱敏 |
| received_at | timestamptz | |

### 2.13 `audit_events`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| actor | text | user/agent/system |
| action | text | |
| target | text | |
| result | text | |
| trace_id | text | |
| ip_hash | bytea | |
| detail | jsonb | 脱敏 |
| created_at | timestamptz | |

只允许 INSERT。

### 2.14 `outbox_events`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| dedupe_key | text | UNIQUE |
| event_type | text | 八类任务 |
| payload | jsonb | |
| status | text | `pending` / `running` / `done` / `failed` |
| attempts | int | |
| run_at | timestamptz | |
| locked_at | timestamptz | |
| last_error | text | |

worker 用 `FOR UPDATE SKIP LOCKED` 抢占。

### 2.15 `app_settings`

`key`（PK）、`value`（jsonb）、`version`、`updated_by`、`updated_at`。

### 2.16 `access_rules`

| 列 | 类型 | 约束 |
|---|---|---|
| id | uuid | PK |
| subject_type | text | `device` / `card` / `ip` |
| subject_hash | bytea | 规范化后哈希 |
| effect | text | `deny` / `allow` |
| starts_at / expires_at | timestamptz | |
| reason | text | 内部 |
| created_by | uuid | |

默认拒绝优先；白名单模式默认关闭。

---

## 3. 关键约束

- `cards.card_key_hash`、`reports.event_id`、`outbox_events.dedupe_key`、`devices.fingerprint_hash` 唯一。
- 卡密批次与卡密在同一事务创建；原文只在创建响应出现。
- `client_sessions.seq` 按会话持久化递增，禁止固定 `1`。
- `client_notice_revisions.generation` 全局单调递增。
- `artifacts(artifact_key, version)` 唯一，发布后不可原地修改。
- `audit_events` 只允许 INSERT。
- 原始卡密、硬件值、TOTP secret 明文、会话密钥、签名私钥不得进入业务列或日志。

---

## 4. 保留与清理

| 数据 | 保留 |
|---|---|
| 审计 | 180 天 |
| 上报明细 | 90 天 |
| Web 会话 | 过期即删 |
| 客户端会话/租约 | 过期即删 |
| 卡密 | 状态保留；哈希不删除 |
| 公告 revision | 保留，撤回只改状态 |
| outbox 完成记录 | 30 天 |

---

## 5. 迁移规则

- 初始 schema 一个 migration。
- CI 在空 PostgreSQL 上执行 up，并用固定种子跑集成测试。
- 后续遵循 expand → backfill → switch → contract。
- 大索引使用 `CREATE INDEX CONCURRENTLY`，单独文件。
- 首个 admin 由 CLI 创建，不写进 migration。
- 迁移脚本与回滚脚本成对提交。
