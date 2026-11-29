# 应用加载器

真实的用户端 exe。**里面没有任何业务逻辑。**

## 它只做五件事

```
1. GET  /pubkey          取验签公钥
2. POST /api/v4/verify   卡密换租约
3. POST /program         请求加密脚本
4. 验签 → 解密 → goja 执行
5. POST /report          上报结果
```

## 使用

```bash
# Windows
app-client.exe -server https://your-server:8443 -card netcraft_xxx

# Linux
app-client-linux -server http://127.0.0.1:8443 -card netcraft_xxx
```

参数：

| 参数 | 说明 |
|---|---|
| `-server` | 服务端地址 |
| `-card` | 卡密（或用环境变量 `APP_CARD`） |
| `-device` | 设备 ID，留空自动生成 |
| `-script` | 要执行的脚本名，默认 `chat.js` |
| `-v` | 详细日志 |
| `-version` | 显示版本 |

## 编译

```bash
# Linux
go build -ldflags "-s -w -X main.version=1.0.0 -X main.buildID=bld-1" -o app-client ./cmd/app-client

# Windows
GOOS=windows GOARCH=amd64 go build \
  -ldflags "-s -w -X main.version=1.0.0 -X main.buildID=bld-1" \
  -o app-client.exe ./cmd/app-client
```

## 防逆向验证

**已验证：exe 里不含业务逻辑。**

```bash
# 业务脚本的特征字符串，在客户端 exe 里零出现
$ strings app-client.exe | grep -c "\[业务\]"
0

# 宿主函数名也是零出现（编译器合并了字符串常量）
$ strings app-client.exe | grep -c "scan_region"
0
```

**客户端 exe 里只有：**
- Ed25519 验签代码
- AES-GCM 解密代码
- goja JS 引擎（13MB，占绝大部分体积）
- 宿主函数白名单的**分发逻辑**（不含函数名字符串）

**逆向这个 exe 得不到任何业务信息。** 必须要服务端的密钥才能解密脚本。

## 换业务不用改客户端

实测：同一个 exe，服务端下发不同脚本：

```
[下发] chat.js: 716 字节明文 → 773 字节密文
[下发] dig.js:  417 字节明文 → 473 字节密文

客户端输出：
  [业务] 会话: DemoPlayer / 冷却 0s，剩余 5 次 / 已发送: ...
  [挖掘] 开始扫描区块 / 找到 7 个矿 / 挖掘第 1 个 ...
```

**这是这套架构最大的价值：客户端一次分发，业务随时更新。**
