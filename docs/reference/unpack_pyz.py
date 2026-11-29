"""从 PYZ 提取所有模块为独立 .pyc，供 Python 3.10 直接导入。"""
import struct, marshal, zlib, os, sys, importlib.util

PYZ = 'PYZ.pyz'
OUT = 'pyc_out'
os.makedirs(OUT, exist_ok=True)

data = open(PYZ, 'rb').read()
toc_pos = struct.unpack('!I', data[8:12])[0]
toc = marshal.loads(data[toc_pos:])
print('模块数:', len(toc))

# Python 3.10 的 magic（客户端编译时用的）
MAGIC_310 = importlib.util.MAGIC_NUMBER  # 当前解释器
print('当前 magic:', MAGIC_310.hex())

ok = fail = 0
for name, (is_pkg, pos, length) in toc:
    raw = data[pos:pos+length]
    try:
        code_bytes = zlib.decompress(raw)
    except Exception:
        ok += 1
        continue
    # 写 .pyc（16 字节头 + marshal 数据）
    path = os.path.join(OUT, name.replace('.', os.sep))
    if is_pkg:
        path = os.path.join(path, '__init__')
    os.makedirs(os.path.dirname(path) or OUT, exist_ok=True)
    with open(path + '.pyc', 'wb') as f:
        f.write(MAGIC_310)
        f.write(b'\x00' * 12)
        f.write(code_bytes)
    ok += 1

print(f'提取 {ok} 个模块, 跳过 {fail}')
