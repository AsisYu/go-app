# 真机验证结果（Windows 10.0.26300）

> 用户机器实测，全部通过。

## 环境

```
系统:    Windows 10.0.26300.9974
游戏:    F:\netcraft_m4399\bin\netcraft.exe
大小:    82.5 MB (86,532,096 字节)
进程:    PID 35332
Python:  64 位
Frida:   17.28.1
```

## 关键数据

```
实际基址:    0x7ff6f6130000
文件基址:    0x140000000
重定位偏移:  +0x7ff5b6130000  ← Windows ASLR
```

**这证明了：地址计算正确，只是需要动态基址。**

## 验证结果：7/7

| 函数 | 运行时地址（去掉重定位） | 反汇编 |
|---|---|---|
| `ChannelChatSender_sendText` | `0x7ff6f6c3a030` | `mov [rsp+8], rbx ; mov [rsp+0x10], rdx ; push rbp` |
| `yy_MultChannelPage_canSendWorldChatNow` | `0x7ff6f6c2725c` | **`add rcx, 0x248 ; call ... ; cmp dword [rbx+0x1f0], 0`** |
| `world_chat_string_copy_and_send` | `0x7ff6f6c2454b` | `lea rdx, [rsp+0x28] ; lea rcx, [rsp+0x48] ; call 0x7ff6f6429150` |
| `PrivateChatUI_sendMessage` | `0x7ff6f6c46710` | `mov [rsp+0x20], rbx ; mov [rsp+0x10], rdx ; push rbp` |
| `SelectPlayerPage_onPrivateChatClick` | `0x7ff6f6b56920` | `mov rax, rsp ; mov [rax+8], rbx ; mov [rax+0x10], rsi` |
| `FriendInfoPage_initializeUi` | `0x7ff6f6c12550` | `push rbp ; push rbx ; push rsi` |
| `WorldMultChannelVcardContext_onVcardResult` | `0x7ff6f6c39760` | `mov [rsp+8], rbx ; mov [rsp+0x10], rdi ; push rbp` |

## 从反汇编反推的关键偏移

### 1. 喊话冷却判定

```asm
yy_MultChannelPage_canSendWorldChatNow:
  add rcx, 0x248                    ← this + 0x248 才是真正对象
  call 0x7ff6f6e80800               ← 某个检查函数
  cmp dword ptr [rbx + 0x1f0], 0    ← 冷却计数在 +0x1f0
```

**结论：**
- 冷却字段偏移 = `+0x1f0`
- 该结构在 `this + 0x248` 处

### 2. 喊话发送序列

```asm
world_chat_string_copy_and_send:
  lea rdx, [rsp + 0x28]             ← 目标缓冲区
  lea rcx, [rsp + 0x48]             ← 源字符串
  call 0x7ff6f6429150               ← 字符串拷贝（StdString::copyConstructor）
  ... 45 8B C7 ...                  ← 后续参数准备
  call ChannelChatSender_sendText   ← 发送
```

**结论：** 这就是"拷贝字符串 → 调用 sendText"的完整序列。

## 为什么之前 Wine 里能过、真机不过

| 环境 | 加载基址 | 结果 |
|---|---|---|
| Wine 11.21 | `0x140000000`（首选基址） | 偶然正确 |
| Windows 10 | `0x7ff6f6130000`（ASLR） | **需要动态基址** |

**这是实现缺陷，已修复。** 现在两个环境都能用。

## 已修复的代码

```javascript
// 旧（错）：硬编码
var BASE = ptr("0x140000000");

// 新（对）：动态获取
var mod = Process.findModuleByName("netcraft.exe");
var BASE = mod.base;
var addr = BASE.add(rva);   // rva 是静态分析得到的偏移
```

## 结论

```
✅ 7 个函数地址完全正确
✅ 字节与静态分析 100% 匹配
✅ 反汇编揭示了关键结构偏移
✅ 可以开始写真实功能
```

**逆向成果有效。** 不是"看起来对"，是"真机上确实对"。
