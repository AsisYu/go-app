# NJS2 信封规范（脚本加密格式）

> **历史资料，非现行格式。** 本文记录的是对第三方客户端 NJS2 信封的逆向还原结果；现行实现已改为独立的 [Envelope v2](envelope-v2.md)（magic `EV2\0`，与 NJS2 不兼容）。

> 从 `ScriptLoader/script_crypto.pyc` 的字节码常量表逐字还原。
> 算法实现已通过自加自解往返验证。

## 一、字节布局

```
+--------+----------+----------+------------------+----------+
| magic  |   salt   |  nonce   |   ciphertext     |   tag    |
|   4B   |   16B    |   12B    |      N bytes     |   16B    |
| 'NJS2' |  random  |  random  | AES-256-GCM(out) | GCM tag  |
+--------+----------+----------+------------------+----------+

总长 = 4 + 16 + 12 + N + 16 = 48 + N
```

**编码**：标准 Base64（字母表含 `+` `/`，带 `=` padding），客户端用 `validate=True` 严格校验。

## 二、常量（从字节码常量表读出）

```python
ENVELOPE_MAGIC = b'NJS2'
pyarmor__75 = 16     # salt 长度
pyarmor__76 = 12     # nonce 长度
pyarmor__77 = 16     # GCM tag 长度（mac_len）
pyarmor__78 = 32     # HKDF 输出长度（AES-256 key）
pyarmor__79 = len(ENVELOPE_MAGIC) + 16 + 12 = 32   # header 长度
pyarmor__80 = b'netcraft-helper/frida-script/v2'   # 固定 context 常量
```

## 三、密钥派生

```python
# 1. 构造 context（pyarmor__70）
pyarmor__69('build_id',       build_id)        # 断言：必须是 str 且非空
pyarmor__69('server_name',    server_name)
pyarmor__69('component_name', component_name)
pyarmor__69('filename',       filename)

context = json.dumps(
    [build_id, server_name, component_name, filename],
    ensure_ascii=False,
    separators=(',', ':')
).encode('utf-8')

# 2. HKDF 派生（pyarmor__71）
key = HKDF(
    master  = decrypt_key.encode('utf-8'),
    key_len = 32,
    salt    = salt,        # 信封内的 16 字节
    hashmod = SHA256,
    context = context,     # 上面的 JSON bytes
)
```

**context 的精确形式**（`separators=(',',':')` 意味着无空格）：

```
["bld_20261029_f56b3a15","4399x64","general","general_tools.js"]
```

## 四、加解密

```python
# 加密（encrypt_script_bytes）
cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
cipher.update(b'\x00')                      # ★ AAD 是单字节 0x00
ct, tag = cipher.encrypt_and_digest(plaintext)
envelope = b'NJS2' + salt + nonce + ct + tag

# 解密（decrypt_script_bytes）
blob = base64.b64decode(encoded, validate=True)
assert len(blob) >= 32 + 16                 # 长度下限
assert blob.startswith(b'NJS2')             # magic 校验
salt  = blob[4:20]
nonce = blob[20:32]
ct    = blob[32:-16]
tag   = blob[-16:]

cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
cipher.update(b'\x00')
plaintext = cipher.decrypt_and_verify(ct, tag)
```

## 五、错误分支（官方实现里的）

按字节码里的检查顺序：

```
1. isinstance(encoded, str)    → TypeError  "encoded 必须是 str"
2. base64.b64decode(validate=True) → ScriptCryptoError "脚本密文不是有效 Base64"
3. len(blob) < HEADER + TAG    → ValueError "脚本密文长度无效"
4. !blob.startswith(MAGIC)     → ScriptCryptoError "不支持的脚本密文版本"
5. decrypt_and_verify 失败      → ScriptCryptoError "脚本密文认证失败"
```

**这五条错误消息本身就构成了完整的解密流程说明书。**

## 六、验证结果

| 验证项 | 结果 |
|---|---|
| 字节布局（magic/salt/nonce/ct/tag 偏移） | ✅ 逐字节确认 |
| 信封长度公式 `48 + N` | ✅ 52 个信封全符合 |
| salt 随机性 | ✅ 52/52 全不重复 |
| nonce 随机性 | ✅ 52/52 全不重复 |
| 自加自解往返 | ✅ 通过 |
| 五参数敏感性 | ✅ 改任一参数必然失败 |

**敏感性测试**（证明参数真的参与运算，而不是被忽略）：

```
基线自解        → 通过 ✓
错误 key        → ValueError ✓
错误 build_id   → ValueError ✓
错误 server     → ValueError ✓
错误 component  → ValueError ✓
错误 filename   → ValueError ✓
```

## 七、未解决的部分（诚实记录）

**用服务端签发的 `decrypt_key` 解不开真实的 52 个信封。**

累计约 **15.8 万次组合全部失败**。已排除的因素：

| 假设 | 排除方式 |
|---|---|
| 算法实现错 | 自加自解通过 |
| 参数不参与运算 | 五参数敏感性全过 |
| 信封提取错 | 逐字节比对 |
| base64 格式错 | 标准字母表确认 |
| salt/nonce 布局错 | 所有排列都试过 |
| master 形式错 | utf8 / b64decode / sha256 都试过 |
| context 格式错 | 21 种变体都试过 |
| AAD 错 | `\x00` / 空 / 固定常量都试过 |
| key 随时间变 | 三次请求，key 恒定 |
| key 随设备变 | 大写设备 ID 归一化后同一把 key |

**剩余的唯一解释**：`decrypt_key` 在 native 层（`__pyarmor_bcc_29284__`）里被做的处理，
与我的重建不 100% 一致。

**注意**：这不影响拿这把 key 做**别的事**（它是有效的服务端签发密钥），
只影响解开**打包时**加密的那批脚本。

可能的原因（按可能性排序）：

1. **密钥代不同**：`key_version=2` 下密钥被轮换过，bundle 用的是打包时那一代
2. **native 里有额外处理**：对 `decrypt_key` 再做一次派生（如 PBKDF、加固定前缀）
3. **component/filename 组合还有未知值**

## 八、复刻实现（Go）

见 `pkg/envelope/` 与 `pkg/protect/a/`。后者还补上了原实现缺失的安全特性：

| 原实现 | Go 实现 |
|---|---|
| AAD 仅 `b'\x00'` | 头部全字段进 AAD |
| 无重放防护 | 序列号滑动窗口 + 时间窗 |
| 无长度隐藏 | 可选块填充 |
| 静态密钥 | 支持轮换与吊销 |
| 客户端持密钥 | 密钥运行时获取，用完即擦 |

## 九、可复用的参考代码

```python
# 完整实现（已验证）
def seal(plaintext, decrypt_key, build_id, server_name, component_name, filename):
    context = json.dumps([build_id, server_name, component_name, filename],
                         ensure_ascii=False, separators=(',', ':')).encode()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = HKDF(decrypt_key.encode(), 32, salt, SHA256, context=context)
    c = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    c.update(b'\x00')
    ct, tag = c.encrypt_and_digest(plaintext)
    return base64.b64encode(b'NJS2' + salt + nonce + ct + tag).decode()

def open_envelope(encoded, decrypt_key, build_id, server_name, component_name, filename):
    blob = base64.b64decode(encoded, validate=True)
    context = json.dumps([build_id, server_name, component_name, filename],
                         ensure_ascii=False, separators=(',', ':')).encode()
    key = HKDF(decrypt_key.encode(), 32, blob[4:20], SHA256, context=context)
    c = AES.new(key, AES.MODE_GCM, nonce=blob[20:32], mac_len=16)
    c.update(b'\x00')
    return c.decrypt_and_verify(blob[32:-16], blob[-16:])
```