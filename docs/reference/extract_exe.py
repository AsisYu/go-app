"""按 PyInstaller 运行时的方式解包成完整 _MEI 目录树（修正路径分隔符）。"""
import struct, zlib, os, marshal

EXE = '奶块助手V6.35.exe'
OUT = 'MEI_extract'

d = open(EXE,'rb').read()
j = d.rfind(b'MEI\x0c\x0b\x0a\x0b\x0e')
magic, pkglen, toc_off, toclen, pyvers = struct.unpack('!8sIIII', d[j:j+24])
ps = j + 88 - pkglen
toc = d[ps+toc_off : ps+toc_off+toclen]

entries = []
p = 0
while p < len(toc):
    elen = struct.unpack('!I', toc[p:p+4])[0]
    eb = toc[p:p+elen]
    pos, csz, usz, flag, typ = struct.unpack('!IIIBc', eb[4:18])
    name = eb[18:].rstrip(b'\0').decode('utf-8','replace')
    entries.append((name, pos, csz, usz, flag, typ))
    p += elen

def safe_path(name):
    # Windows 反斜杠 → 正斜杠
    return os.path.join(OUT, *name.replace('\\','/').split('/'))

os.makedirs(OUT, exist_ok=True)
written = 0
pyz_data = None
pyd_count = 0

for name, pos, csz, usz, flag, typ in entries:
    raw = d[ps+pos : ps+pos+csz]
    if flag == 1:
        try:
            raw = zlib.decompress(raw)
        except Exception as e:
            print(f'  跳过 {name}: {e}')
            continue
    dest = safe_path(name)
    os.makedirs(os.path.dirname(dest) or OUT, exist_ok=True)
    with open(dest,'wb') as f:
        f.write(raw)
    if name.endswith('.pyz'):
        pyz_data = raw
    if name.endswith('.pyd'):
        pyd_count += 1
    written += 1

print(f'[1] 解出 {written} 个文件（其中 {pyd_count} 个 pyd）')

if pyz_data:
    toc_pos = struct.unpack('!I', pyz_data[8:12])[0]
    itoc = marshal.loads(pyz_data[toc_pos:])
    ok = 0
    for modname, (is_pkg, mpos, mlen) in itoc:
        raw = pyz_data[mpos:mpos+mlen]
        try:
            code_bytes = zlib.decompress(raw)
        except Exception:
            continue
        parts = modname.split('.')
        if is_pkg:
            parts.append('__init__')
        path = os.path.join(OUT, *parts) + '.pyc'
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path,'wb') as f:
            f.write(b'\x6f\x0d\x0d\x0a' + b'\x00'*12 + code_bytes)
        ok += 1
    print(f'[2] 解出 {ok} 个模块 pyc')
