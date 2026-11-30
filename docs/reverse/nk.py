"""奶块工具

python nk.py                  只监控
python nk.py --replace "文本"  替换发送内容
python nk.py 38632            指定 PID
"""
import sys, os, time, json, traceback

try:
    import frida
except ImportError:
    print("请先: pip install frida"); sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "nk_log.txt")

REPLACE = None
PID = None
args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ("--replace", "-r") and i+1 < len(args):
        REPLACE = args[i+1]; i += 2
    elif args[i].isdigit():
        PID = int(args[i]); i += 1
    else:
        i += 1

if not PID:
    try:
        dev = frida.get_local_device()
        for p in dev.enumerate_processes():
            if "netcraft" in p.name.lower():
                PID = p.pid; break
    except Exception as e:
        print("[!]", e)

if not PID:
    print("[!] 找不到 netcraft.exe")
    print("    启动游戏，或: python nk.py <PID>")
    sys.exit(1)

print(f"[*] pid={PID}")
if REPLACE:
    print(f"[*] 替换模式: {REPLACE!r}")

logf = open(LOG, "w", encoding="utf-8", buffering=1)
def log(x):
    try: print(x)
    except Exception: print(str(x).encode("utf-8","replace").decode("ascii","replace"))
    try: logf.write(str(x)+"\n"); logf.flush()
    except Exception: pass

try:
    session = frida.get_local_device().attach(PID)
except Exception as e:
    print(f"[!] 附加失败: {e}"); logf.close(); sys.exit(1)

src = open(os.path.join(HERE, "nk.js"), encoding="utf-8").read()
if REPLACE:
    src = src.replace('replace: null', 'replace: ' + json.dumps(REPLACE, ensure_ascii=False))

script = session.create_script(src)

def on_msg(m, d):
    try:
        t = m.get("type")
        if t == "log": log(m.get("payload",""))
        elif t == "error":
            log("[JS错误] " + str(m.get("description","")))
            st = m.get("stack")
            if st: log("   " + str(st)[:400])
        elif t == "send": pass
    except Exception:
        log("[异常] " + traceback.format_exc()[:200])

script.on("message", on_msg)

try:
    script.load()
except Exception as e:
    log(f"[!] 加载失败: {e}"); logf.close(); sys.exit(1)

log(f"[*] 日志: {LOG}")
log("[*] 进游戏操作，Ctrl+C 退出")
log("")

try:
    while True: time.sleep(0.5)
except KeyboardInterrupt:
    log(""); log("[*] 退出")
finally:
    try: logf.close()
    except Exception: pass
    try: session.detach()
    except Exception: pass
