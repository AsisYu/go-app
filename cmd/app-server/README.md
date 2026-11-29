# 应用服务端

持有 Ed25519 私钥、主密钥、脚本库存。客户端向它请求一切。

## 使用

```bash
# 必须固定主密钥，否则重启后旧密文解不开
export APP_MASTER="你的32字节base64url密钥"

app-server -addr :8443 -scripts ./scripts
```

参数：

| 参数 | 说明 |
|---|---|
| `-addr` | 监听地址 |
| `-scripts` | 脚本目录 |
| `-cert` / `-key` | TLS 证书（留空则 HTTP） |
| `-cards` | 逗号分隔的卡密（留空自动生成一个） |

## 生成主密钥

```bash
head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '='
```

## 接口

| 端点 | 用途 |
|---|---|
| `GET /pubkey` | 返回验签公钥 |
| `POST /api/v4/verify` | 卡密验证 + 签发租约 |
| `POST /program` | 下发加密脚本 |
| `POST /program/key` | 下发解密密钥（校验载荷是本机签发的） |
| `POST /report` | 接收客户端上报 |
| `GET /health` | 健康检查 |

## 实测输出

```
═══════════════════════════════════════════
  APP 服务端
═══════════════════════════════════════════
  监听:      127.0.0.1:8443
  公钥:      rhnxHtyDAR7OgtXhg_p_DnVzNG6WvMHRu1ZSvxfhrSw
  脚本目录:  ./scripts
  卡密数:    1
═══════════════════════════════════════════
```

运行日志：

```
[签发] netcraft_49L*** (subject OAspOsR7hedd) 会话=FgOBgOPGbTTzl_vW 租约15分钟
[下发] chat.js: 716 字节明文 → 773 字节密文
[上报] map[data:map[chat:true ok:true ores:7] device:vpU6I8J7bqF-vbAvOXQUHw]
```

## 防冒认请求

`/program/key` 会校验请求里的 `payload` 是否为本机签发过的密文：

```go
for _, p := range s.issued {
    if p.KeyRef == req.KeyRef && string(p.Cipher) == string(want) {
        found = true
    }
}
if !found {
    // 403 payload not issued by this server
}
```

**用别人的载荷换不到密钥。**

## 生产环境必做

| 项 | 说明 |
|---|---|
| 卡密存数据库 | 当前是内存 map，重启丢失 |
| APP_MASTER 固定 | 否则重启后旧密文无法解密 |
| 启用 TLS | `-cert` / `-key` |
| 限流 | 当前无限速，生产应加 |
| 审计日志 | 记录签发/下发/拒绝 |
