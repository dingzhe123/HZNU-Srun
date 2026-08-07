#!/usr/bin/env python3
"""
PyInstaller 打包脚本 → dist/HZNU-Srun.exe

用法:
    .venv/Scripts/python.exe build.py

输出:
    dist/HZNU-Srun.exe     windowed（无控制台），onefile，UPX 压缩

要求:
    PyInstaller >= 6.0（已在 requirements.txt / venv 中安装）
    UPX（可选，本脚本自动下载到 venv/Scripts/；缺失时跳过压缩）
    鱼.png → app.ico（本脚本自动转换）
"""

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from urllib.request import urlretrieve

ROOT = Path(__file__).resolve().parent
ICON_PNG = ROOT / "鱼.png"
ICON_ICO = ROOT / "app.ico"

UPX_VERSION = "5.2.0"
UPX_URL = f"https://github.com/upx/upx/releases/download/v{UPX_VERSION}/upx-{UPX_VERSION}-win64.zip"


def ensure_ico() -> Path:
    """确保 app.ico 存在；若没有则从 鱼.png 生成。"""
    if ICON_ICO.exists():
        return ICON_ICO
    if not ICON_PNG.exists():
        sys.exit("X缺少图标文件: 鱼.png")
    from PIL import Image
    im = Image.open(ICON_PNG)
    sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (256, 256)]
    im.save(ICON_ICO, format="ICO", sizes=sizes)
    print(f"[OK]已生成 {ICON_ICO.name}")
    return ICON_ICO


def ensure_upx() -> Path | None:
    """确保 UPX 可用；若没有则自动下载到 venv/Scripts/。返回 upx.exe 路径或 None。"""
    # 先看 PATH 里有没有
    found = shutil.which("upx")
    if found:
        print(f"[OK]UPX 已找到: {found}")
        return Path(found)

    # 再看是否已下载到 venv
    venv_scripts = Path(sys.executable).parent
    upx_exe = venv_scripts / "upx.exe"
    if upx_exe.exists():
        print(f"[OK]UPX (venv): {upx_exe}")
        return upx_exe

    # 自动下载
    print(f"Download UPX {UPX_VERSION}...")
    zip_path = venv_scripts / "upx-temp.zip"
    try:
        urlretrieve(UPX_URL, zip_path)
        with zipfile.ZipFile(zip_path) as zf:
            # 找到 upx.exe 解压到 venv/Scripts/
            for name in zf.namelist():
                if name.endswith("/upx.exe"):
                    with zf.open(name) as src, open(upx_exe, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    break
        zip_path.unlink()
        print(f"[OK]UPX 已安装: {upx_exe}")
        return upx_exe
    except Exception as e:
        print(f"[WARN]UPX 下载失败: {e} — 跳过压缩")
        if zip_path.exists():
            zip_path.unlink()
        return None


def main() -> int:
    ico = ensure_ico()
    upx = ensure_upx()

    # 必须的隐式导入
    hidden_imports = [
        # pystray backends
        "pystray._win32",
        "pystray._base",
        "pystray._util",
        "pystray._util.win32",
        # keyring backends (Windows 凭据管理器)
        "keyring.backends.Windows",
        "keyring.backends.chainer",
        # win32ctypes (keyring 依赖)
        "win32ctypes.core",
        "win32ctypes.core.ctypes",
        "win32ctypes.core.compat",
        # PIL 图像格式
        "PIL.Image",
        "PIL.ImageDraw",
        # tkinter (凭据弹窗)
        "tkinter",
        "tkinter.ttk",
        "tkinter.messagebox",
        # psutil
        "psutil",
        # ping3
        "ping3",
    ]

    # 不需要的模块（减小体积）
    excluded_modules = [
        "unittest", "test", "pydoc", "doctest",
        "distutils", "setuptools", "pip", "wheel",
        "lib2to3", "tkinter.test",
        "curses", "idlelib", "turtle",
        "multiprocessing", "concurrent.futures.process",
        "xmlrpc", "http.server", "wsgiref",
        "ensurepip", "venv", "zipapp",
        "pdb", "profile", "cProfile", "trace",
        "pywin", "win32com",
    ]

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--windowed",
        "--onefile",
        f"--name=HZNU-Srun",
        f"--icon={ico}",
        "--clean",
        "--noconfirm",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(ROOT / "build"),
        "--specpath", str(ROOT),
        # 压缩 (strip LTO 标记 + 去掉 docstring)
        "--strip",
    ]

    if upx:
        cmd.extend(["--upx-dir", str(upx.parent)])

    for hi in hidden_imports:
        cmd.extend(["--hidden-import", hi])
    for em in excluded_modules:
        cmd.extend(["--exclude-module", em])

    cmd.append(str(ROOT / "app.py"))

    print(f"Build: HZNU-Srun.exe ...")
    if upx:
        print(f"   UPX 压缩: 启用")
    print(f"   排除模块: {len(excluded_modules)} 项")
    result = subprocess.run(cmd, cwd=str(ROOT))
    if result.returncode == 0:
        exe = ROOT / "dist" / "HZNU-Srun.exe"
        size_mb = exe.stat().st_size / (1024 * 1024)
        print(f"[OK]打包完成: {exe} ({size_mb:.1f} MB)")
    else:
        print(f"X打包失败 (exit code {result.returncode})")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
