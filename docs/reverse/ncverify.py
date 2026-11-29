"""ncverify 的 Python 实现：完整的验证 + 监控。"""
import sys, time, json, os
sys.path.insert(0, '/home/yu/dsh-web-workspace/PY310/python/lib/python3.10/site-packages')
import frida

VERIFY = open('/home/yu/dsh-web-workspace/WORK/goapp/cmd/hooktest/hook.js', encoding='utf-8').read()
MONITOR = open('/home/yu/dsh-web-workspace/WORK/goapp/cmd/hooktest/monitor.js', encoding='utf-8').read()

def run(mode="verify", duration=30):
    dev = frida.get_local_device()
    target = None
    for p in dev.enumerate_processes():
        if 'netcraft' in p.name.lower():
            target = p; break
    if not target:
        print("[错误] 未找到 netcraft 进程")
        return None

    print(f"目标: pid={target.pid}  {target.name[:60]}")
    session = dev.attach(target.pid)
    print("附加成功\n")

    js = MONITOR if mode == "monitor" else VERIFY
    holder = {}
    script = session.create_script(js)

    def on_msg(m, d):
        if m['type'] == 'log':
            print(m['payload'])
        elif m['type'] == 'send':
            holder.update(m['payload'])

    script.on('message', on_msg)
    script.load()
    time.sleep(duration)
    try: session.detach()
    except: pass
    return holder

if __name__ == '__main__':
    mode = sys.argv[1] if len(sys.argv) > 1 else "verify"
    dur = int(sys.argv[2]) if len(sys.argv) > 2 else 15
    print("=" * 60)
    print(f"  模式: {mode}  时长: {dur}s")
    print("=" * 60)
    result = run(mode, dur)
    if result:
        out = f'/home/yu/dsh-web-workspace/GAME/verify_{mode}.json'
        json.dump(result, open(out,'w'), indent=1, ensure_ascii=False)
        print(f"\n结果: {out}")
