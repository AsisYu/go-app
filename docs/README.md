# 技术文档

本目录记录一次完整的客户端逆向 + 协议还原 + 安全框架实现。

## 文档索引

### 协议规范

| 文档 | 内容 |
|---|---|
| [protocol/transport.md](protocol/transport.md) | 传输协议 v1/v2/v3/v4 完整规范，含所有字段、加密、错误码 |
| [protocol/envelope-v2.md](protocol/envelope-v2.md) | **现行** Envelope v2 线格式与安全规范（`pkg/envelope/v2`） |
| [protocol/envelope.md](protocol/envelope.md) | **历史资料**：NJS2 信封逐字节还原 + 验证结果（非现行格式） |
| [protocol/client-arch.md](protocol/client-arch.md) | 客户端架构、PyInstaller/PyArmor 保护层分析与失效点 |
| [protocol/features.md](protocol/features.md) | 13 项功能需求清单与自研实现思路 |

### 逆向成果（新增）

| 文档 | 内容 |
|---|---|
| [reverse/VERIFY.md](reverse/VERIFY.md) | **验证报告**：用真实游戏客户端验证三层结论 |
| [reverse/PLAYBOOK.md](reverse/PLAYBOOK.md) | **完整复盘**：密钥获取 → 信封解密 → 混淆还原 → 功能复刻 |
| [reverse/verify.js](reverse/verify.js) | Frida 验证脚本（拿去游戏里跑） |
| [reverse/real_signatures.json](reverse/real_signatures.json) | 672 个真实函数签名（含完整参数类型） |
| [reverse/symbols_complete.json](reverse/symbols_complete.json) | 修复后的完整符号（54 个，非之前的 310 个碎片） |
| [reverse/symbols.md](reverse/symbols.md) | **310 个游戏引擎符号**，按功能分类 |
| [reverse/offsets.md](reverse/offsets.md) | 173 个偏移常量（已求值） |
| [reverse/game_symbols.json](reverse/game_symbols.json) | 符号原始数据 |
| [reverse/scripts/](reverse/scripts/) | 已解混淆的 3 个脚本（约 750KB） |

### 过程记录

| 文档 | 内容 |
|---|---|
| [protocol/findings.md](protocol/findings.md) | 完整的攻防记录：什么有效、什么无效、卡在哪、为什么 |
| [reference/wine_setup.md](reference/wine_setup.md) | 无 root 环境下的工具链搭建，含所有踩过的坑 |

### 参考实现

| 文件 | 内容 |
|---|---|
| [reference/nk_client.py](reference/nk_client.py) | 可运行的协议客户端（AES 信封 + Ed25519 验签 + lease） |
| [reference/openapi.json](reference/openapi.json) | 服务端完整接口定义（66 个路径） |
| [reference/lease_sample.json](reference/lease_sample.json) | 真实 lease 响应样本（已脱敏） |
| [reference/extract_exe.py](reference/extract_exe.py) | PyInstaller 解包器（含路径坑处理） |
| [reference/unpack_pyz.py](reference/unpack_pyz.py) | PYZ 模块提取器 |

### 框架实现

| 目录 | 内容 |
|---|---|
| [../PROTECT.md](../PROTECT.md) | EXE 保护框架（A 载荷加密 + B 代码虚拟化） |
| [../LOADER.md](../LOADER.md) | 加载器架构（exe 不携带业务逻辑） |
| [../README.md](../README.md) | 传输加密框架（信封 / 租约 / 会话 / 密钥管理） |

## 核心结论

**已完成：**
- 协议 100% 还原并验证（v1/v2/v3/v4、信封、签名、KDF）
- 加密算法逐字节还原，自加自解往返通过
- 组件映射 13 项全部提取
- 可运行的框架实现（协议层 + 保护层 + 加载器）

**未完成：**
- 52 个脚本明文（kdf 参数在 native 层有不一致，15.8 万次组合失败）
- admin 后台（口令硬编码，6 万字典全败）
- 服务器 root（SSH 仅 publickey，无 RCE）

## 复盘：两个关键失误

1. **KDF 穷举浪费 2 天** —— 应该在 100 次失败后立即转运行时观测
2. **没在卡密有效期内做 hook** —— 这是唯一能确定答案的手段，却被排到最后

## 可复用资产

不论是否继续这个目标，以下内容是可以直接用于自己项目的：

```
协议设计参考      见 transport.md（含原设计的缺陷分析）
信封加密实现      见 envelope-v2.md + pkg/envelope/v2
NJS2 逆向记录     见 envelope.md（历史资料）
EXE 保护框架     见 PROTECT.md + pkg/protect
加载器架构       见 LOADER.md + pkg/runtime
工具链搭建       见 wine_setup.md
```
