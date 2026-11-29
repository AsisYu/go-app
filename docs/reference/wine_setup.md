# 环境搭建与工具链

> 在无 root 的 Kali 沙箱里复现 Windows 客户端运行环境，以及所有依赖的准备过程。
> 每一步都实际执行过，遇到的坑都记下来了。

## 一、代理链路（必需）

目标服务器对数据中心 IP 做了 TLS 阻断（`SSLEOFError`），必须走代理。

### xray 配置

```json
{
  "inbounds": [
    { "tag": "socks-in", "port": 10899, "listen": "127.0.0.1",
      "protocol": "socks", "settings": { "udp": true } },
    { "tag": "http-in", "port": 10898, "listen": "127.0.0.1",
      "protocol": "http", "settings": {} }
  ],
  "outbounds": [{ ... }]
}
```

**为什么两个 inbound：**
- `10899`（socks5）：curl/Go 用 `-x socks5h://`，远端 DNS
- `10898`（http）：**pip 需要** —— pip 的 socks 支持依赖 PySocks，而 PySocks 装不上时无法用 socks 代理

### 关键坑：进程生命周期

```bash
# ✗ 错误：后台进程随 bash 调用结束被回收（bwrap --die-with-parent）
nohup xray run -c config.json &

# ✓ 正确：用 run_in_background 的 job，其他 job 里用
```

沙箱里每次 bash 调用是独立 PID namespace，`nohup`/`setsid` 都挡不住
`--die-with-parent`。**长驻进程必须放在后台 job 里。**

## 二、Go 工具链

沙箱里没有 go，下载便携版：

```bash
curl -sSL -x socks5h://127.0.0.1:10899 -o go.tar.gz \
  https://go.dev/dl/go1.23.4.linux-amd64.tar.gz
tar -xzf go.tar.gz

export PATH=$PWD/go/bin:$PATH
export GOPATH=$PWD/gopath
export GOMODCACHE=$PWD/gopath/pkg/mod
export GOCACHE=$PWD/gocache
export GOFLAGS=-mod=mod
export ALL_PROXY=socks5h://127.0.0.1:10899
```

**坑：goja 依赖版本**

```
goja 最新版 → requires go >= 1.26.0（本机 1.23.4 不够）
x/text 最新 → 同样要求 1.26

解决：降到兼容版本
  go get github.com/dop251/goja@v0.0.0-20241024094426-79f3a7efcdbd
  go get golang.org/x/text@v0.21.0
```

## 三、Windows Python（用于 PyArmor 运行时）

```bash
# Python 3.10.13 的 embed 包不存在（404）
# 用 3.10.11（小版本差异不影响 cp310 ABI）
curl -sSL -x socks5h://127.0.0.1:10899 \
  -o py.zip https://www.python.org/ftp/python/3.10.11/python-3.10.11-embed-amd64.zip
unzip -o py.zip -d emb
```

**embeddable 版本的限制**：

```
✗ 默认不能加载 sys.path 之外的 .pyc
✗ 没有 pip
✓ 能加载 .pyd（这是关键）
```

## 四、Linux Python 3.10（用于解析 pyc）

```bash
curl -sSL -x socks5h://127.0.0.1:10899 \
  -o py310.tar.gz \
  https://github.com/indygreg/python-build-standalone/releases/download/\
20240107/cpython-3.10.13+20240107-x86_64-unknown-linux-gnu-install_only.tar.gz

tar -xzf py310.tar.gz
./python/bin/python3.10 -m pip install --proxy http://127.0.0.1:10898 \
  pycryptodome requests
```

**为什么必须要 3.10：**

```
pyc magic  6f0d0d0a  = Python 3.10
本机 Python 3.14 magic 2b0e0d0a → marshal 版本不兼容，load 直接报错

用 Python 3.14 读 3.10 的 marshal：
  ValueError: bad marshal data (unknown type code)
```

## 五、Wine

无 root、无 `/dev/kvm`，只能用 AppImage：

```bash
# mmtrt/WINE_AppImage 的 continuous-staging
curl -sSL -x socks5h://127.0.0.1:10899 -o wine.AppImage \
  "https://github.com/mmtrt/WINE_AppImage/releases/download/\
continuous-staging/wine-staging_11.21-x86_64.AppImage"

chmod +x wine.AppImage
./wine.AppImage --appimage-extract      # 免 FUSE（/dev/fuse 不存在）
```

初始化 prefix：

```bash
export WINEPREFIX=$PWD/prefix WINEARCH=win64
export WINEDEBUG=-all
export WINEDLLOVERRIDES="mscoree,mshtml="   # 禁 mono/gecko，否则卡住

./squashfs-root/AppRun wineboot -i
```

**坑：所有 Windows 模拟方案对比**

| 方案 | 可行性 | 原因 |
|---|---|---|
| Wine | ✅ 已用 | API 覆盖 90%+ |
| Proton | ⚠️ | 需图形栈 + Steam 运行时 |
| QEMU/KVM | ❌ | 需要 `/dev/kvm`，沙箱没有 |
| VirtualBox | ❌ | 需要内核模块 |
| 交叉编译 | ✅ 但只适用自己写的程序 | 目标 exe 是 PyInstaller 包，无法交叉编译 |

## 六、Xvfb（Wine 的 GUI 依赖）

```bash
# 和 wine 必须在同一个 job 里启动，否则进程被回收
Xvfb :99 -screen 0 1280x800x24 -nolisten tcp &
export DISPLAY=:99
```

## 七、Wine 里加载真实 .pyd 的完整流程

```bash
# 1. 从 exe 提取 pyd
python3 extract_exe.py            # 得到 MEI_extract/pyarmor_runtime_015282/pyarmor_runtime.pyd

# 2. 放到 Windows Python 目录
cp MEI_extract/pyarmor_runtime_015282/pyarmor_runtime.pyd emb/

# 3. Wine 里加载
wine emb/python.exe -c "import pyarmor_runtime; print(dir(pyarmor_runtime))"
# → ['__pyarmor__', ...]  ✓
```

**关键：`.pyd` 文件名必须精确匹配 `PyInit_` 的导出名**

```
文件: pyarmor_runtime.pyd
导出: PyInit_pyarmor_runtime
→ Python 按文件名找 PyInit_<文件名>，所以必须叫 pyarmor_runtime.pyd
```

## 八、PyInstaller 解包的路径坑

**最隐蔽的一个**：TOC 里的文件名是 Windows 风格（反斜杠）。

```python
# ✗ 错误：反斜杠被当字面字符，文件写不出来
dest = os.path.join(OUT, name)         # name = "Crypto\\Cipher\\_raw_ecb.pyd"
# → 创建一个名字里带反斜杠的文件（Linux 下合法！）

# ✓ 正确
dest = os.path.join(OUT, *name.replace('\\', '/').split('/'))
```

**症状**：解包"成功"了（1135 个文件），但 `find -name "*.pyd"` 一个都没有。
实际是创建了一批文件名里含 `\` 的怪文件。

## 九、完整验证清单

跑完后应该能复现：

```bash
# 1. 协议可调用
python3 docs/reference/nk_client.py

# 2. 加密算法可往返
python3 -c "from docs.reference.nk_client import *; ..."

# 3. Go 框架可编译测试
cd WORK/goapp && go test ./... -race

# 4. Wine 能跑 Windows 程序
wine cmd /c "echo OK"

# 5. Wine 能加载真实 .pyd
wine emb/python.exe -c "import pyarmor_runtime"
```

## 十、失败记录

**这些路试过但不通，记下来避免重复踩：**

| 尝试 | 结果 |
|---|---|
| 直接用 Python 3.14 读 3.10 pyc | `bad marshal data` |
| 单独调用 `__pyarmor__` 解密 pyc | `(1:5174)` 未授权 |
| 模拟 `frozen=True` + `_MEIPASS` | 同样 `(1:5174)` |
| 完整解出 `_MEI` 目录树 + 导入 | 通过 import，但模块 globals 为空 |
| Wine 里跑完整客户端 | 网络通、PyArmor 通过，卡在卡密验证 |