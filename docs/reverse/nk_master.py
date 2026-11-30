import sys, os, time, json
import frida
sys.path.insert(0, '/home/yu/dsh-web-workspace/PY310/python/lib/python3.10/site-packages')

pid = None
for a in sys.argv[1:]:
    if a.isdigit(): pid = int(a)
if not pid:
    dev = frida.get_local_device()
    for p in dev.enumerate_processes():
        if "netcraft" in p.name.lower(): pid = p.pid; break
if not pid:
    print("[!] 无进程"); sys.exit(1)

print(f"[*] pid={pid}")
s = frida.get_local_device().attach(pid)
sc = s.create_script(open('/home/yu/dsh-web-workspace/GAME/nk_master.js', encoding='utf-8').read())
ERR_COUNT = [0]
def om(m,d):
    try:
        t = m.get('type')
        if t == 'log':
            line = m.get('payload','')
            print(line)
            f.write(line + "\n"); f.flush()
        elif t == 'error':
            ERR_COUNT[0] += 1
            desc = str(m.get('description',''))[:200]
            stack = str(m.get('stack',''))[:600]
            line = f"[JS错误 #{ERR_COUNT[0]}] {desc}\n{stack}"
            print(line)
            f.write(line + "\n"); f.flush()
        elif t == 'send':
            line = "[SEND] " + json.dumps(m.get('payload'), ensure_ascii=False)[:300]
            print(line)
            f.write(line + "\n"); f.flush()
        else:
            line = f"[msg:{t}] {json.dumps(m, ensure_ascii=False, default=str)[:300]}"
            f.write(line + "\n"); f.flush()
    except Exception as e:
        try: f.write(f"[om异常] {e}\n"); f.flush()
        except: pass
sc.on('message', om)
sc.load()
api = sc.exports

# 交互循环
print("""
命令:
  st                    状态
  send <文本> [type]    主动发消息
  clear on|off          冷却清零开关
  mine on|off           秒矿开关
  st                    也显示物品操作计数（nop 挖掘次数判定）
  mine                  查看秒矿状态
  q                     退出
""")
while True:
    try:
        line = input("> ").strip()
    except EOFError:
        break
    if not line: continue
    if line == 'q':
        break
    elif line == 'st':
        print(json.dumps(api.status(), ensure_ascii=False, indent=1))
    elif line.startswith('send '):
        parts = line.split(maxsplit=2)
        text = parts[1]
        t = int(parts[2]) if len(parts) > 2 else 0
        print("  →", json.dumps(api.send(text, t), ensure_ascii=False))
    elif line == 'clear on':
        print("  →", api.setclear(True))
    elif line == 'clear off':
        print("  →", api.setclear(False))
    elif line == 'mine on':
        print("  →", json.dumps(api.mining(True), ensure_ascii=False))
    elif line == 'mine off':
        print("  →", json.dumps(api.mining(False), ensure_ascii=False))
    elif line == 'mine':
        print("  →", json.dumps(api.miningstatus(), ensure_ascii=False))
try: s.detach()
except: pass
