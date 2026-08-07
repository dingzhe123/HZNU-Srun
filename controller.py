#!/usr/bin/env python3
"""
认证状态机 — M4

消费 monitor 的网络事件 + tray 的指令队列，驱动物理登录/注销，
输出状态快照供托盘显示。

状态:  IDLE  →  CONNECTING  →  ONLINE  →  (keepalive 循环)
                    ↘  COOLDOWN  ↗          ↘  IDLE（掉线）
         ↕                              ↕
       PAUSED  ←──── 手动断开 ────┘

关键行为:
    - 防抖: NET_LINK_UP 2s 内只触发一次 CONNECTING
    - 冷却: 登录失败后指数退避 10s → 30s → 60s → 120s → 240s → 封顶 300s
    - 保活: 登录成功后每 30min 调 check_online，掉线自动重连
    - 已在线验证: login 返回 already_online 时，用 probe_internet()
      验证本机是否真有互联网访问——防止"账号在别处有会话"的假象
    - 套餐切换: 若 ONLINE 先注销旧会话，再用新 domain 重新登录

线程安全:
    - 所有状态变更都在 controller 自己的线程里完成（_run 主循环）
    - get_state() 可被任意线程调用（tray 轮询），内部持锁快照
"""

import logging
import queue
import threading
import time
from dataclasses import dataclass
from typing import Any

import auth
from auth import _safe_user
import config_manager as cm
from monitor import (
    NET_LINK_DOWN,
    NET_LINK_UP,
    PORTAL_REACHABLE,
    PORTAL_UNREACHABLE,
    NetEvent,
)

logger = logging.getLogger(__name__)

# ============================================================
# 状态常量
# ============================================================

IDLE = "IDLE"
CONNECTING = "CONNECTING"
ONLINE = "ONLINE"
COOLDOWN = "COOLDOWN"
PAUSED = "PAUSED"

# ============================================================
# 托盘 → controller 命令
# ============================================================

CMD_CONNECT = "connect"
CMD_DISCONNECT = "disconnect"
CMD_CHANGE_PLAN = "change_plan"
CMD_QUIT = "quit"


@dataclass
class Command:
    type: str
    payload: Any = None         # CMD_CHANGE_PLAN → 新 plan 值


# ============================================================
# 冷却序列（指数退避，单位秒）
# ============================================================

_COOLDOWN_SEQ = [10, 30, 60, 120, 240, 300]   # 最后一档封顶，超出重复

# 防抖窗口（秒）
_DEBOUNCE_WINDOW = 2.0


# ============================================================
# Controller
# ============================================================

class Controller:
    """
    状态机控制器，在独立线程中运行。

    用法:
        ctrl = Controller(event_queue, cmd_queue)
        ctrl.start()          # 启动后台线程
        ...
        state = ctrl.get_state()   # tray 定期拉取
        ...
        ctrl.stop()           # 停止线程
    """

    def __init__(
        self,
        event_queue: queue.Queue,
        cmd_queue: queue.Queue,
    ):
        self._event_queue = event_queue
        self._cmd_queue = cmd_queue
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.RLock()

        # 状态
        self._state = IDLE
        self._username = ""             # 当前完整登录名（含 @cmcc / @cuc / @ctc 等后缀）
        self._last_error = ""
        self._last_state_change = 0.0

        # 防抖
        self._last_link_up_action = 0.0  # 最近一次因 NET_LINK_UP 进入 CONNECTING 的时刻

        # 冷却
        self._cooldown_count = 0         # 连续失败次数（成功后重置）
        self._cooldown_deadline = 0.0    # monotonic — 到时自动转 CONNECTING

        # 保活
        self._keepalive_at = 0.0         # monotonic — 到时调 check_online

        # 手动暂停标记
        self._paused_by_user = False

        # 防死循环：force re-login 仅重试一次
        self._force_relogin = False

    # ================================================================
    # 生命周期
    # ================================================================

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="controller", daemon=True)
        self._thread.start()
        logger.info("controller 启动 — 状态=%s", self._state)

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        t, self._thread = self._thread, None
        if t and t.is_alive():
            t.join(timeout)

    @property
    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ================================================================
    # 只读状态（tray / app 线程安全拉取）
    # ================================================================

    def get_state(self) -> dict:
        with self._lock:
            remaining = 0.0
            if self._state == COOLDOWN:
                remaining = max(0.0, self._cooldown_deadline - time.monotonic())
            return {
                "state": self._state,
                "username": self._username,
                "last_error": self._last_error,
                "cooldown_remaining": round(remaining, 1),
                "last_change": self._last_state_change,
            }

    # ================================================================
    # 主循环
    # ================================================================

    def _run(self) -> None:
        # 启动决策：有凭据且允许自动登录 → 直接进入 CONNECTING
        cfg = cm.load()
        if cfg.get("auto_login") and cm.get_credentials(cfg):
            self._transition(CONNECTING)
            self._begin_login()
        else:
            self._transition(IDLE)

        while not self._stop.is_set():
            now = time.monotonic()

            # 1. 处理 monitor 事件
            self._drain_queue(self._event_queue, self._handle_net_event)

            # 2. 处理 tray 命令
            self._drain_queue(self._cmd_queue, self._handle_cmd)

            # 3. 定时器
            # 冷却到期
            if self._state == COOLDOWN and now >= self._cooldown_deadline:
                logger.info("冷却到期 → CONNECTING")
                self._transition(CONNECTING)
                self._begin_login()
                continue  # 跳过 sleep，立即处理下一轮

            # 保活检查
            if self._state == ONLINE and now >= self._keepalive_at:
                self._keepalive_at = now + self._keepalive_interval()
                self._do_keepalive()
                continue

            # 保活检查（非 ONLINE 不需要，但也推进时钟避免 sleep 过久）
            if self._state != ONLINE:
                self._keepalive_at = now + self._keepalive_interval()

            # 计算下次唤醒时间
            next_wake = now + 60  # 默认 60s 后检查（兜底）
            if self._state == COOLDOWN:
                next_wake = min(next_wake, self._cooldown_deadline)
            if self._state == ONLINE:
                next_wake = min(next_wake, self._keepalive_at)

            sleep_sec = max(0.0, min(1.0, next_wake - time.monotonic()))
            self._stop.wait(sleep_sec)

        logger.info("controller 已停止")

    def _drain_queue(self, q: queue.Queue, handler) -> None:
        """非阻塞排空队列，每条交给 handler。"""
        while True:
            try:
                item = q.get_nowait()
            except queue.Empty:
                break
            try:
                handler(item)
            except Exception:
                logger.exception("controller 处理事件异常")

    # ================================================================
    # 网络事件处理
    # ================================================================

    def _handle_net_event(self, event: NetEvent) -> None:
        logger.debug("收到网络事件: %s (当前状态=%s)", event.type, self._state)

        if event.type == NET_LINK_UP:
            self._on_link_up()
        elif event.type == NET_LINK_DOWN:
            self._on_link_down()
        elif event.type == PORTAL_REACHABLE:
            self._on_portal_reachable()
        elif event.type == PORTAL_UNREACHABLE:
            self._on_portal_unreachable()

    def _on_link_up(self) -> None:
        now = time.monotonic()
        if now - self._last_link_up_action < _DEBOUNCE_WINDOW:
            logger.debug("NET_LINK_UP 防抖跳过 (%.1fs 内已动作)", now - self._last_link_up_action)
            return

        if self._state == ONLINE:
            return  # 已在线，链路恢复无需重连（保活会校验）

        if self._state == PAUSED:
            return

        # IDLE / COOLDOWN → 尝试连接
        self._last_link_up_action = now
        self._transition(CONNECTING)
        self._begin_login()

    def _on_link_down(self) -> None:
        if self._state == ONLINE:
            logger.info("链路断开，回退 IDLE")
            self._transition(IDLE)
        # CONNECTING 态下链路断开 → 登录请求自然会失败，进入 COOLDOWN
        # IDLE / PAUSED / COOLDOWN 不额外处理

    def _on_portal_reachable(self) -> None:
        """认证网关恢复可达 → 若未在线则尝试连接（与 NET_LINK_UP 同效）。"""
        if self._state in (ONLINE, CONNECTING, PAUSED):
            return
        # IDLE / COOLDOWN → 尝试连接
        self._transition(CONNECTING)
        self._begin_login()

    def _on_portal_unreachable(self) -> None:
        """认证网关不可达 → 真正的断网信号（比 link_up 更可靠）。"""
        if self._state == ONLINE:
            logger.info("网关不可达，回退 IDLE")
            self._transition(IDLE)
        # CONNECTING 态下 portal 不可达 → 登录会自然失败进冷却

    # ================================================================
    # 命令处理
    # ================================================================

    def _handle_cmd(self, cmd: Command) -> None:
        logger.debug("收到命令: %s (payload=%s) 当前状态=%s", cmd.type, cmd.payload, self._state)

        if cmd.type == CMD_QUIT:
            self._stop.set()
            return

        if cmd.type == CMD_CONNECT:
            self._on_cmd_connect()

        elif cmd.type == CMD_DISCONNECT:
            self._on_cmd_disconnect()

        elif cmd.type == CMD_CHANGE_PLAN:
            self._on_cmd_change_plan(cmd.payload)

    def _on_cmd_connect(self) -> None:
        if self._state == ONLINE:
            return
        if self._state == CONNECTING:
            return  # 已在连接中
        # PAUSED / IDLE / COOLDOWN → 强制连接
        self._paused_by_user = False
        self._cooldown_count = 0      # 重置冷却计数
        self._transition(CONNECTING)
        self._begin_login()

    def _on_cmd_disconnect(self) -> None:
        if self._state == PAUSED:
            return
        if self._state == ONLINE:
            self._do_logout()
        self._paused_by_user = True
        # 断开期间不自动重连
        self._transition(PAUSED)

    def _on_cmd_change_plan(self, new_plan: str | None) -> None:
        if not new_plan:
            return
        cfg = cm.load()
        if cfg.get("plan") == new_plan:
            return  # 没变，跳过
        cm.save({**cfg, "plan": new_plan})
        logger.info("套餐已切换: %s", new_plan)

        if self._state == ONLINE:
            # 先注销旧会话，再用新 plan 登录
            self._do_logout()
            self._transition(CONNECTING)
            self._begin_login()
        elif self._state == CONNECTING:
            # 连接中切换：当前登录完成后 controller 通过 _begin_login 拉最新 config，
            # 所以登录用的 domain 是旧的；这里不做额外处理，用户可在连接完成后重切。
            # 如果连接失败进入 COOLDOWN，下次 COOLDOWN 到期会用新 plan。
            pass
        elif self._state == COOLDOWN:
            # 立即用新 plan 重试
            self._cooldown_count = 0
            self._transition(CONNECTING)
            self._begin_login()
        # IDLE / PAUSED: config 已更新，下次 _begin_login 自动使用新 plan

    # ================================================================
    # 核心动作
    # ================================================================

    def _begin_login(self) -> None:
        """
        从 config 读取最新凭据和套餐，拼接完整用户名，调 auth.login()。
        成功 → ONLINE（若 already_online 则额外验证），失败 → COOLDOWN。
        """
        cfg = cm.load()
        creds = cm.get_credentials(cfg)
        if not creds:
            self._last_error = "未配置学号或密码"
            logger.warning(self._last_error)
            self._transition(IDLE)
            return

        base_user, password = creds
        full_user = cm.full_username(cfg)
        self._username = full_user

        logger.info("开始登录: %s", _safe_user(full_user))
        try:
            result = auth.login(full_user, password)
        except ValueError as e:
            self._last_error = str(e)
            self._transition(IDLE)
            return

        logger.info("登录结果: success=%s already_online=%s msg=%s",
                    result.success, result.already_online, result.message)

        if result.success:
            self._on_login_success(result)
        else:
            self._on_login_failure(result)

    def _on_login_success(self, result: auth.LoginResult) -> None:
        if result.already_online:
            logger.info("返回 already_online，验证真实连通性...")
            if auth.probe_internet():
                logger.info("probe_internet 通过 — 本机确实在线")
                self._enter_online()
                return
            if self._force_relogin:
                # 已经重试过一次，portal 仍报已在线且本机没网 — 放弃
                logger.warning("force re-login 后仍然 already_online 但本机无网 — 放弃")
                self._on_login_failure(result)
                return
            logger.info("probe_internet 不通 — 会话不在本机，强制重连")
            self._do_logout()
            time.sleep(1.5)
            self._force_relogin = True
            self._begin_login()
            self._force_relogin = False
            return

        # 正常登录成功
        self._enter_online()

    def _on_login_failure(self, result: auth.LoginResult) -> None:
        self._last_error = result.message
        # 凭据错误（密码/账号）→ 不进冷却，回 IDLE 让用户重输
        is_err, kind = _is_credential_error(result.message)
        if is_err:
            logger.warning("凭据错误 (%s): %s", kind, result.message)
            cm.clear_password(cm.load().get("username", ""))
            if kind == "account":
                self._last_error = "账号不存在或输入错误，请检查学号"
            elif kind == "password":
                self._last_error = "密码错误，请重新输入"
            else:
                self._last_error = "账号或密码错误，请检查后重新输入"
            self._transition(IDLE)
            return
        # 正常失败 → 冷却退避
        self._cooldown_count += 1
        idx = min(self._cooldown_count - 1, len(_COOLDOWN_SEQ) - 1)
        delay = _COOLDOWN_SEQ[idx]
        logger.warning("登录失败 (#%d): %s — 冷却 %ds", self._cooldown_count, result.message, delay)
        self._transition(COOLDOWN)
        self._cooldown_deadline = time.monotonic() + delay

    def _enter_online(self) -> None:
        self._cooldown_count = 0
        self._last_error = ""
        self._transition(ONLINE)
        self._keepalive_at = time.monotonic() + self._keepalive_interval()

    def _do_logout(self) -> None:
        if not self._username:
            return
        logger.info("注销: %s", _safe_user(self._username))
        try:
            result = auth.logout(self._username)
            logger.info("注销结果: %s", result.message if result else "N/A")
        except Exception as e:
            logger.warning("注销异常: %s", e)

    def _do_keepalive(self) -> None:
        """
        保活检查：调 auth.check_online() ，掉线则尝试重连。
        check_online 返回 None（接口不可用）时保守处理：再等一个周期。
        """
        if not self._username:
            return
        logger.debug("保活检查: %s", _safe_user(self._username))
        try:
            online = auth.check_online(self._username)
        except Exception as e:
            logger.warning("保活探测异常: %s", e)
            return

        if online is False:
            logger.info("保活发现掉线，重连...")
            self._transition(CONNECTING)
            self._begin_login()
        elif online is None:
            logger.debug("保活探测失败（接口不可用），跳过本次")
        # online is True → 一切正常，继续等下一个周期

    def _keepalive_interval(self) -> float:
        cfg = cm.load()
        return float(cfg.get("keepalive_interval", 1800))

    # ================================================================
    # 内部工具
    # ================================================================

    def _transition(self, new_state: str) -> None:
        old = self._state
        if old == new_state:
            return
        with self._lock:
            self._state = new_state
            self._last_state_change = time.time()
        logger.info("状态迁移: %s → %s", old, new_state)


# ============================================================
# 辅助判断
# ============================================================

def _is_credential_error(msg: str) -> tuple[bool, str]:
    """
    判断认证失败是否为凭据错误（密码/账号），而非网络问题。
    返回 (is_error, kind) — kind 为 'password' / 'account' / 'generic' / ''。
    """
    m = msg.lower()
    # 账号不存在 / 输入错误
    if any(kw in m for kw in (
        "user not found", "not exist", "不存在", "account",
        "e2531", "e2532", "e2533",
    )):
        return (True, "account")
    # 密码错误 / LDAP 绑定失败
    if any(kw in m for kw in (
        "ldap_bind", "密码", "password", "用户名", "username",
        "e2901", "e2902", "e2903",
    )):
        return (True, "password")
    # 凭据格式错（但非特定账号/密码）
    if any(kw in m for kw in ("credential", "凭据", "认证失败")):
        return (True, "generic")
    return (False, "")


if __name__ == "__main__":
    # 手动冒烟：启动 controller，模拟网络事件和命令
    import sys
    logging.basicConfig(level=logging.DEBUG, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("auth").setLevel(logging.WARNING)

    eq, cq = queue.Queue(), queue.Queue()
    ctrl = Controller(eq, cq)
    ctrl.start()

    print("controller 已启动，当前状态:", ctrl.get_state(), file=sys.stderr)

    # 模拟插上网线
    eq.put(NetEvent(type=NET_LINK_UP))
    time.sleep(0.5)
    print("NET_LINK_UP 后:", ctrl.get_state(), file=sys.stderr)

    time.sleep(3)
    print("3s 后:", ctrl.get_state(), file=sys.stderr)

    # 模拟手动断开
    cq.put(Command(type=CMD_DISCONNECT))
    time.sleep(0.5)
    print("断开后:", ctrl.get_state(), file=sys.stderr)

    ctrl.stop()
    print("停止，最终状态:", ctrl.get_state())
