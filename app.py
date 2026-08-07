#!/usr/bin/env python3
"""
HZNU 校园网自动认证 — SrunLogin 桌面版
===========================================

入口：装配各模块 → 单实例锁 → 启后台线程 → 跑系统托盘。

用法:
    python app.py                             # 开发运行
    .venv/Scripts/python.exe app.py           # venv 下运行
    HZNU-Srun.exe                             # PyInstaller 打包后双击
"""

import logging
from logging.handlers import RotatingFileHandler
import queue
import socket
import sys
import tkinter.messagebox as tkmb
from pathlib import Path

import config_manager as cm
from controller import Controller
from monitor import Monitor
from tray import Tray

logger = logging.getLogger(__name__)

SINGLE_INSTANCE_PORT = 58000


# ============================================================
# 单实例锁
# ============================================================

def acquire_single_instance() -> socket.socket | None:
    """
    尝试绑定 127.0.0.1:58000。
    成功 → 返回 socket（持有锁）；失败 → None（已有实例在跑）。
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(0.5)
    try:
        s.bind(("127.0.0.1", SINGLE_INSTANCE_PORT))
        s.listen(1)
        return s
    except OSError:
        s.close()
        return None


# ============================================================
# 日志
# ============================================================

def setup_logging() -> None:
    """日志双写：DEBUG → stderr，INFO+ → 文件。"""
    log_dir = cm.CONFIG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "app.log"

    root = logging.getLogger()
    root.setLevel(logging.DEBUG)

    # 文件 handler（INFO+），自动轮转：单文件 ≤ 1MB，保留 2 个备份
    fh = RotatingFileHandler(str(log_path), encoding="utf-8",
                             maxBytes=1_048_576, backupCount=2)
    fh.setLevel(logging.INFO)
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(fh)

    # 控制台 handler（DEBUG+，仅开发时）
    if not getattr(sys, "frozen", False):
        ch = logging.StreamHandler(sys.stderr)
        ch.setLevel(logging.DEBUG)
        ch.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(ch)

    # 抑制第三方库日志噪音
    logging.getLogger("PIL").setLevel(logging.WARNING)
    logging.getLogger("keyring").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


# ============================================================
# main
# ============================================================

def main() -> None:
    setup_logging()
    logger.info("==== HZNU-Srun 启动 ====")

    # 单实例锁
    lock_sock = acquire_single_instance()
    if lock_sock is None:
        logger.warning("检测到已有实例在运行，退出")
        try:
            tkmb.showinfo("HZNU-Srun", "程序已在运行中\n（查看系统托盘图标）")
        except Exception:
            pass
        return

    controller = None
    monitor = None
    try:
        # 确保配置文件存在（全新安装时创建默认值）
        if not cm.config_file().exists():
            cm.save(cm.load())
            logger.info("默认配置已创建: %s", cm.config_file())

        # 队列
        event_queue: queue.Queue = queue.Queue(maxsize=64)  # monitor → controller
        cmd_queue: queue.Queue = queue.Queue(maxsize=32)     # tray → controller

        # monitor：网络感知
        monitor = Monitor(event_queue)
        monitor.start()
        logger.info("monitor 已启动")

        # controller：状态机
        controller = Controller(event_queue, cmd_queue)
        controller.start()
        logger.info("controller 已启动")

        # 开机自启 — 每次启动同步注册表与 config
        cfg = cm.load()
        if cfg.get("auto_start", True):
            try:
                from tray import _set_auto_start
                _set_auto_start(True)
            except Exception:
                pass

        # tray：系统托盘（主线程阻塞）
        logger.info("进入系统托盘")
        Tray(controller.get_state, cmd_queue).run()

    except KeyboardInterrupt:
        logger.info("收到中断信号")
    except Exception:
        logger.exception("致命异常")
    finally:
        logger.info("正在退出…")
        # 若用户未勾"保存密码"，退出时清除凭据
        cfg = cm.load()
        if not cfg.get("save_password", True):
            cm.clear_password(cfg.get("username", ""))
        try:
            controller.stop()
        except Exception:
            pass
        try:
            monitor.stop()
        except Exception:
            pass
        try:
            lock_sock.close()
        except Exception:
            pass
        logger.info("==== HZNU-Srun 已退出 ====")

    # 确保进程不残留
    sys.exit(0)


if __name__ == "__main__":
    # Win32 DPI 感知（高分屏图标不糊）
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # PROCESS_SYSTEM_DPI_AWARE
        except Exception:
            pass

    main()
