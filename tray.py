#!/usr/bin/env python3
"""
系统托盘 — M5

pystray + Pillow 动态画鱼形图标，颜色映射状态:
    🟢 绿 = ONLINE  |  🟡 黄 = CONNECTING  |  🔴 红 = COOLDOWN
    ⚪ 灰 = IDLE    |  ◻️  灰半透明 = PAUSED

右键菜单:
    当前状态（禁用项）｜ 连接 / 断开 ｜ 套餐 ▶ … ｜
    开机自启（勾选）｜ 保存密码（勾选）｜ 打开日志 ｜ 退出

设计:
    - pystray 跑在主线程（Icon.run() 阻塞）
    - daemon 线程每 1s 拉 controller.get_state() → 更新图标 + 状态变迁通知
    - 托盘与 controller 只走 cmd_queue（发出 Command），状态通过只读 getter 拉取
    - Menu.checked 回调闭包实时读 config，无需手动重建菜单项
"""

import logging
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

from PIL import Image, ImageDraw

import config_manager as cm
from controller import (
    COOLDOWN,
    CONNECTING,
    CMD_CHANGE_PLAN,
    CMD_CONNECT,
    CMD_DISCONNECT,
    CMD_QUIT,
    IDLE,
    ONLINE,
    PAUSED,
    Command,
)

logger = logging.getLogger(__name__)

try:
    import pystray
    from pystray import Menu, MenuItem
except ImportError:  # pragma: no cover
    pystray = None

# ============================================================
# 图标
# ============================================================

ICON_SIZE = 64

STATE_COLORS = {
    ONLINE:     (0, 180, 60),
    CONNECTING: (240, 180, 0),
    COOLDOWN:   (220, 50, 50),
    IDLE:       (140, 140, 140),
    PAUSED:     (140, 140, 140),
}

STATE_LABELS = {
    ONLINE:     "在线",
    CONNECTING: "连接中…",
    COOLDOWN:   "冷却中",
    IDLE:       "离线",
    PAUSED:     "手动暂停",
}


def draw_fish_icon(color: tuple[int, int, int], alpha: int = 255) -> Image.Image:
    """画一条朝右的鱼，尺寸 ICON_SIZE×ICON_SIZE，RGBA 透明背景。"""
    s = ICON_SIZE
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    rgba = (*color, alpha)

    m = s // 10                     # margin
    cx, cy = s // 2 + m, s // 2    # 身体椭圆中心
    rx, ry = s // 4, s // 5        # 椭圆半轴

    # 身体（椭圆）
    d.ellipse([cx - rx, cy - ry, cx + rx, cy + ry], fill=rgba)

    # 尾鳍（左侧三角形）
    tip_x = cx - rx - m * 2
    d.polygon([
        (tip_x, cy),
        (cx - rx + m, cy - ry * 2),
        (cx - rx + m, cy + ry * 2),
    ], fill=rgba)

    # 背鳍（顶部小三角）
    fx = cx - m
    fy = cy - ry - m
    d.polygon([
        (fx - rx // 3, cy - ry + m),
        (fx + m, fy - m),
        (fx + rx // 3, cy - ry + m),
    ], fill=rgba)

    # 眼睛
    er = max(2, s // 20)
    ex, ey = cx + rx // 2, cy - ry // 3
    d.ellipse([ex - er, ey - er, ex + er, ey + er], fill=(255, 255, 255, alpha))
    pr = max(1, er * 2 // 3)
    d.ellipse([ex - pr, ey - pr, ex + pr, ey + pr], fill=(0, 0, 0, alpha))

    return img


# ============================================================
# 通知
# ============================================================

def _notification_text(state: str, username: str) -> str:
    label = STATE_LABELS.get(state, state)
    if username:
        return f"{label} — {username}"
    return label


# ============================================================
# 托盘主逻辑
# ============================================================

class Tray:
    """
    系统托盘。

    线程模型:
        - 主线程: 处理 tkinter 凭据弹窗（必须主线程）→ wait stop
        - daemon 线程 1 (pystray): Icon.run() 事件循环
        - daemon 线程 2 (updater): 每 1s 拉状态 → 更新图标/菜单/通知
    """

    POLL_INTERVAL = 1.0
    _did_prompt_first_run = False

    def __init__(self, state_getter, cmd_queue: queue.Queue):
        self._state_getter = state_getter       # controller.get_state
        self._cmd_queue = cmd_queue
        self._icon: pystray.Icon | None = None
        self._stop = threading.Event()
        self._last_state = None
        self._last_error_shown = ""             # 避免同一错误反复弹窗
        self._pending_dialog = False            # 主线程检查此标志弹出凭据窗口

    # ---------------- 菜单构建 ----------------

    def _build_menu(self) -> Menu:
        state = self._state_getter()
        current = state["state"]
        is_online = (current == ONLINE)

        # checked 回调读取最新 config，菜单弹出时实时生效
        def _is_plan(p):
            return lambda _: cm.load().get("plan") == p

        return Menu(
            MenuItem(f"状态: {STATE_LABELS.get(current, current)}", None, enabled=False),
            Menu.SEPARATOR,
            MenuItem("断开" if is_online else "连接", self._on_connect_toggle),
            MenuItem("输入凭据…", self._on_input_credentials),
            MenuItem("套餐种类", Menu(
                MenuItem("@cmcc (移动)",    lambda: self._on_change_plan("cmcc"),
                         checked=_is_plan("cmcc"), radio=True),
                MenuItem("@cuc (联通)",  lambda: self._on_change_plan("cuc"),
                         checked=_is_plan("cuc"), radio=True),
                MenuItem("@ctc (电信)", lambda: self._on_change_plan("ctc"),
                         checked=_is_plan("ctc"), radio=True),
                MenuItem("无后缀",          lambda: self._on_change_plan("无"),
                         checked=_is_plan("无"), radio=True),
            )),
            Menu.SEPARATOR,
            MenuItem(
                "开机自启",
                self._on_toggle_auto_start,
                checked=lambda _: cm.load().get("auto_start", True),
            ),
            MenuItem(
                "保存密码",
                self._on_toggle_save_password,
                checked=lambda _: cm.load().get("save_password", True),
            ),
            Menu.SEPARATOR,
            MenuItem("打开日志", self._on_open_log),
            MenuItem("退出", self._on_quit),
        )

    # ---------------- 菜单回调 ----------------

    def _on_connect_toggle(self):
        state = self._state_getter()["state"]
        if state == ONLINE:
            self._cmd_queue.put(Command(type=CMD_DISCONNECT))
        else:
            self._cmd_queue.put(Command(type=CMD_CONNECT))

    def _on_change_plan(self, plan: str):
        self._cmd_queue.put(Command(type=CMD_CHANGE_PLAN, payload=plan))

    @staticmethod
    def _on_toggle_auto_start():
        cfg = cm.load()
        cfg["auto_start"] = not cfg.get("auto_start", True)
        cm.save(cfg)
        _set_auto_start(cfg["auto_start"])

    @staticmethod
    def _on_toggle_save_password():
        cfg = cm.load()
        cfg["save_password"] = not cfg.get("save_password", True)
        cm.save(cfg)
        if not cfg["save_password"]:
            # 清空已保存的密码
            cm.clear_password(cfg.get("username", ""))

    @staticmethod
    def _on_open_log():
        log_dir = cm.CONFIG_DIR
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = str(log_dir / "app.log")
        # 确保日志文件存在
        Path(log_path).touch()
        try:
            os.startfile(log_path)
        except Exception:
            # 兜底: 用 notepad
            subprocess.Popen(["notepad", log_path], shell=True)

    def _on_quit(self):
        self._cmd_queue.put(Command(type=CMD_QUIT))
        self._stop.set()
        if self._icon:
            self._icon.stop()

    def _on_input_credentials(self):
        """菜单回调：请求主线程弹出凭据输入对话框。"""
        self._pending_dialog = True

    def _do_input_credentials(self, error_msg: str = ""):
        """（主线程）弹出凭据输入对话框并处理结果。error_msg 显示在红色提示区。"""
        cfg = cm.load()
        result = _prompt_credentials(cfg, error_msg)
        if result is None:
            return
        username, password, plan, save_pw, auto_start = result
        # 密码始终存入 keyring（本次登录 controller 需要读到它）。
        # "保存密码"勾选只决定退出时是否清除（下次启动是否自动登录）。
        try:
            cm.set_password(username, password)
        except Exception as e:
            logger.warning("保存密码失败: %s", e)
        cfg["username"] = username
        cfg["plan"] = plan
        cfg["save_password"] = save_pw
        cfg["auto_start"] = auto_start
        cfg["first_run_done"] = True
        cm.save(cfg)
        # 同步开机自启
        _set_auto_start(auto_start)
        # 立即连接
        self._cmd_queue.put(Command(type=CMD_CONNECT))

    # ---------------- 更新线程 ----------------

    def _updater(self):
        last_state = None
        last_username = ""
        while not self._stop.is_set():
            try:
                state = self._state_getter()
            except Exception:
                logger.exception("拉取状态失败")
                self._stop.wait(self.POLL_INTERVAL)
                continue

            current = state["state"]
            username = state.get("username", "")

            # 图标
            color = STATE_COLORS.get(current, STATE_COLORS[IDLE])
            alpha = 120 if current == PAUSED else 255
            try:
                self._icon.icon = draw_fish_icon(color, alpha)
            except Exception:
                logger.exception("更新图标失败")

            # 标题
            label = STATE_LABELS.get(current, current)
            self._icon.title = f"HZNU-Srun — {label}"

            # 状态变化 → 菜单 + 通知
            if current != last_state or username != last_username:
                try:
                    self._icon.menu = self._build_menu()
                except Exception:
                    logger.exception("更新菜单失败")
                if last_state is not None:
                    # 只对关键迁移发通知
                    if (last_state, current) in _NOTIFY_TRANSITIONS:
                        try:
                            self._icon.notify(_notification_text(current, username),
                                              "HZNU 校园网")
                        except Exception:
                            logger.debug("通知发送失败（可能系统不支持）")

            # 状态离开 IDLE → 错误已被处理，允许下次错误触发
            if current != IDLE and last_state == IDLE:
                self._last_error_shown = ""

            # 无凭据 / 密码错误 → 自动弹窗让用户输入（每次会话只弹一次）
            cfg = cm.load()
            if (not Tray._did_prompt_first_run
                    and not cm.get_credentials(cfg)):
                Tray._did_prompt_first_run = True
                logger.info("无凭据，弹出输入窗口")
                self._pending_dialog = True

            # 凭据错误（密码/账号）：通知 + 标题提示 + 弹窗
            last_err = state.get("last_error", "")
            if current == IDLE and self._last_error_shown != last_err:
                is_cred_err = any(kw in last_err for kw in (
                    "密码错误", "账号不", "账号或密码", "凭据"))
                if is_cred_err:
                    self._last_error_shown = last_err
                    logger.info("凭据错误，通知用户: %s", last_err)
                    try:
                        self._icon.notify(last_err, "HZNU 校园网 — 登录失败")
                    except Exception:
                        pass
                    self._pending_dialog = True

            last_state = current
            last_username = username
            self._stop.wait(self.POLL_INTERVAL)

    # ---------------- 生命周期 ----------------

    def run(self) -> None:
        if pystray is None:
            raise RuntimeError("pystray 未安装")

        # 初始图标
        img = draw_fish_icon(STATE_COLORS[IDLE])

        self._icon = pystray.Icon(
            "HZNU-Srun",
            img,
            "HZNU-Srun",
            menu=self._build_menu(),
        )

        # pystray 事件循环 → 后台线程（Windows 支持非主线程跑 pystray）
        pystray_thread = threading.Thread(target=self._icon.run, name="pystray", daemon=True)
        pystray_thread.start()

        # 图标/菜单更新 → 后台线程
        updater_thread = threading.Thread(target=self._updater, name="tray-updater", daemon=True)
        updater_thread.start()

        # 主线程：处理凭据弹窗（tkinter 必须在主线程）+ 等待退出信号
        while not self._stop.is_set():
            if self._pending_dialog:
                self._pending_dialog = False
                try:
                    err = self._state_getter().get("last_error", "")
                    self._do_input_credentials(error_msg=err)
                except Exception:
                    logger.exception("凭据弹窗异常")
            time.sleep(0.3)

        # 清理
        self._icon.stop()
        logger.info("托盘已退出")


# 需要发通知的状态迁移
_NOTIFY_TRANSITIONS = {
    (CONNECTING, ONLINE),
    (IDLE, ONLINE),
    (COOLDOWN, ONLINE),
    (ONLINE, IDLE),
    (ONLINE, PAUSED),
    (PAUSED, ONLINE),
}


# ============================================================
# 凭据输入对话框（tkinter）
# ============================================================

def _prompt_credentials(cfg: dict, error_msg: str = "") -> tuple | None:
    """
    弹出凭据输入对话框。
    返回 (username, password, plan, save_password, auto_start)，取消返回 None。
    error_msg 在对话框顶部红色显示（上次登录失败原因）。
    tkinter 不可用时回退到命令行。
    """
    plan = cfg.get("plan", "cmcc")
    save_pw = cfg.get("save_password", True)
    auto_start = cfg.get("auto_start", True)
    username = cfg.get("username", "")

    # ---- tkinter 路径 ----
    try:
        import tkinter as tk
        from tkinter import ttk
        TK_AVAILABLE = True
    except Exception:
        TK_AVAILABLE = False

    if TK_AVAILABLE:
        return _tk_credential_dialog(username, plan, save_pw, auto_start, error_msg)

    # ---- 命令行回退（无头环境 / tkinter 缺失） ----
    logger.warning("tkinter 不可用，回退命令行输入")
    print("\n===== HZNU-Srun 凭据配置 =====")
    u = input(f"学号 [{username}]: ").strip() or username
    p = input("密码: ").strip()
    pl = input(f"套餐 (cmcc/cuc/ctc/无) [{plan}]: ").strip() or plan
    sp = input(f"保存密码 (y/n) [{'y' if save_pw else 'n'}]: ").strip().lower()
    save = sp != "n"
    ae = input(f"开机自启 (y/n) [{'y' if auto_start else 'n'}]: ").strip().lower()
    as_on = ae != "n"
    if not u or not p:
        return None
    return (u, p, pl, save, as_on)


def _tk_credential_dialog(username: str, plan: str, save_pw: bool,
                          auto_start: bool, error_msg: str = "") -> tuple | None:
    """tkinter 版凭据对话框。返回同 _prompt_credentials。"""
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.withdraw()

    dlg = tk.Toplevel(root)
    dlg.title("HZNU-Srun — 输入凭据")
    dlg.resizable(False, False)
    dlg.grab_set()

    plan_options = {"@cmcc (移动)": "cmcc", "@cuc (联通)": "cuc",
                    "@ctc (电信)": "ctc", "无后缀": "无"}
    plan_labels = list(plan_options)
    plan_idx = max(0, plan_labels.index(
        next(k for k, v in plan_options.items() if v == plan)))

    result: tuple | None = None

    frm = ttk.Frame(dlg, padding=16)
    frm.grid()

    # 上次错误提示（红色）
    row = 0
    if error_msg:
        err_lbl = tk.Label(frm, text=error_msg, fg="red", font=("", 9, "bold"))
        err_lbl.grid(row=row, column=0, columnspan=3, pady=(0, 8), sticky="w")
        row = 1

    ttk.Label(frm, text="学号:").grid(row=row, column=0, sticky="e", pady=3)
    user_var = tk.StringVar(value=username)
    ttk.Entry(frm, textvariable=user_var, width=24).grid(row=row, column=1, pady=3)
    row += 1

    ttk.Label(frm, text="密码:").grid(row=row, column=0, sticky="e", pady=3)
    pw_var = tk.StringVar()
    pw_entry = ttk.Entry(frm, textvariable=pw_var, show="*", width=20)
    pw_entry.grid(row=row, column=1, pady=3)
    ttk.Button(frm, text="👁", width=3,
               command=lambda: pw_entry.config(
                   show="" if str(pw_entry.cget("show")) == "*" else "*")).grid(
        row=row, column=2, padx=2)
    row += 1

    ttk.Label(frm, text="套餐:").grid(row=row, column=0, sticky="e", pady=3)
    plan_var = tk.StringVar(value=plan_labels[plan_idx])
    ttk.Combobox(frm, textvariable=plan_var, values=plan_labels,
                 state="readonly", width=21).grid(row=row, column=1, pady=3)
    row += 1

    save_var = tk.BooleanVar(value=save_pw)
    ttk.Checkbutton(frm, text="保存密码（下次自动登录）", variable=save_var).grid(
        row=row, column=0, columnspan=3, pady=4, sticky="w")
    row += 1

    auto_start_var = tk.BooleanVar(value=auto_start)
    ttk.Checkbutton(frm, text="开机自启", variable=auto_start_var).grid(
        row=row, column=0, columnspan=3, pady=4, sticky="w")
    row += 1

    btn_frame = ttk.Frame(frm)
    btn_frame.grid(row=row, column=0, columnspan=3, pady=4)

    def _on_ok():
        nonlocal result
        u = user_var.get().strip()
        p = pw_var.get().strip()
        if not u or not p:
            return  # 空输入不关闭
        pl = plan_options[plan_var.get()]
        result = (u, p, pl, save_var.get(), auto_start_var.get())
        dlg.destroy()

    ttk.Button(btn_frame, text="确定", command=_on_ok).pack(side="left", padx=4)
    ttk.Button(btn_frame, text="取消", command=dlg.destroy).pack(side="left", padx=4)

    # 居中 + 焦点
    dlg.update_idletasks()
    w, h = dlg.winfo_width(), dlg.winfo_height()
    sw, sh = dlg.winfo_screenwidth(), dlg.winfo_screenheight()
    dlg.geometry(f"+{(sw-w)//2}+{(sh-h)//2}")
    dlg.lift()
    dlg.focus_force()

    root.wait_window(dlg)
    root.destroy()
    return result


# ============================================================
# 开机自启（注册表）
# ============================================================

def _set_auto_start(enable: bool) -> None:
    """写/删 HKCU Run 注册表项。失败静默（非关键路径）。"""
    try:
        import winreg
    except ImportError:  # pragma: no cover
        return

    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    value_name = "HZNU-Srun"

    try:
        if enable:
            exe = _find_exe()
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path,
                                0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, exe)
            logger.info("开机自启已启用: %s", exe)
        else:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path,
                                0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
                try:
                    winreg.DeleteValue(key, value_name)
                except FileNotFoundError:
                    pass
            logger.info("开机自启已禁用")
    except OSError as e:
        logger.warning("开机自启配置失败: %s", e)


def _find_exe() -> str:
    """返回注册表里该填的启动路径。打包后=exe，开发中=pythonw。"""
    if getattr(sys, "frozen", False):
        # PyInstaller 打包
        return sys.executable
    # 开发中：用 pythonw.exe 无控制台启动
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    app_py = Path(__file__).resolve().parent / "app.py"
    return f'"{pythonw}" "{app_py}"'


# ================================================================
# 模块级快捷入口
# ================================================================

def run_tray(state_getter, cmd_queue: queue.Queue) -> None:
    """快捷入口：创建 Tray 实例并 run()（等同于旧接口）。"""
    Tray(state_getter, cmd_queue).run()
