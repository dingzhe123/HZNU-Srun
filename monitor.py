#!/usr/bin/env python3
"""
网络感知轮询 — M3

每 2s:   psutil.net_if_stats() 查活动网卡 → 发 NET_LINK_UP / NET_LINK_DOWN
每 15s:  探测认证网关 → 发 PORTAL_REACHABLE / PORTAL_UNREACHABLE
事件 → queue.Queue，由 controller 消费。

monitor 不碰凭据、不做登录决策，只汇报"物理状态"。
认证状态由 controller 通过 auth.check_online() 判断。

关于两个信号:
    link_up()          粗粒度快速信号 —— 插拔网线 2s 内感知。
                       只判断"有没有活的网卡"，别拿它当"有网"的证据
                       （VMware/WSL 等虚拟网卡也可能被算作 up）。
    portal_reachable() 真正的连通性判据 —— ping3 探测认证网关，
                       ICMP 被防火墙拦 / 无管理员权限时回退 TCP 80。
                       ping 不通但 TCP 能连网关 → 也算可达。

探测原语是模块级纯函数（link_up / portal_reachable），便于离线单测。
依赖缺失（psutil/ping3 未安装）时返回 None = 状态未知，调用方自行兜底。
"""

import logging
import queue
import socket
import threading
import time
from dataclasses import dataclass

from auth import PORTAL_HOST

logger = logging.getLogger(__name__)

try:
    import psutil
except ImportError:  # pragma: no cover - 依赖缺失时降级
    psutil = None

try:
    import ping3
except ImportError:  # pragma: no cover - 依赖缺失时降级
    ping3 = None

# 轮询周期（秒）
LINK_POLL_INTERVAL = 2
PING_POLL_INTERVAL = 15

# 事件类型（controller 消费时按字符串匹配）
NET_LINK_UP = "NET_LINK_UP"
NET_LINK_DOWN = "NET_LINK_DOWN"
PORTAL_REACHABLE = "PORTAL_REACHABLE"
PORTAL_UNREACHABLE = "PORTAL_UNREACHABLE"


@dataclass
class NetEvent:
    """monitor 发给 controller 的网络事件。"""
    type: str
    ts: float = 0.0          # 事件产生时刻（epoch），默认填当前时间
    detail: str = ""

    def __post_init__(self):
        if not self.ts:
            self.ts = time.time()


# ============================================================
# 探测原语（模块级纯函数）
# ============================================================

def link_up() -> bool | None:
    """
    是否有"看起来活着"的网卡。
    排除 loopback；要求 isup 且 speed>0。
    虚拟网卡（VMware/WSL/TAP）可能被算作 up —— 设计如此，见模块注释。
    依赖缺失返回 None。
    """
    if psutil is None:
        return None
    for name, st in psutil.net_if_stats().items():
        if not st.isup:
            continue
        if "loopback" in name.lower():
            continue
        if st.speed <= 0:
            continue
        return True
    return False


def portal_reachable(timeout: float = 2.0) -> bool | None:
    """
    认证网关是否可达（ping3 优先，TCP 80 兜底）。
        ping3 返回延迟      → True
        ping3 超时/报错     → 走 TCP 80（ICMP 常被防火墙拦，TCP 才是实判据）
        TCP 连接成功        → True
        TCP 拒绝/超时       → False
        依赖缺失且探测异常  → None（状态未知）
    """
    if ping3 is not None:
        try:
            r = ping3.ping(PORTAL_HOST, timeout=timeout)
            if r is not None and r is not False:
                return True
        except Exception as e:
            logger.debug("ping 探测异常，回退 TCP: %s", e)
    # ICMP 不通 / 探测失败 → TCP 兜底
    try:
        with socket.create_connection((PORTAL_HOST, 80), timeout=timeout):
            return True
    except OSError:
        return False
    except Exception as e:
        logger.debug("TCP 探测异常: %s", e)
        return None


# ============================================================
# Monitor 轮询线程
# ============================================================

class Monitor:
    """
    轮询线程：周期探测网卡/网关，状态变化时向队列发事件（边沿触发，
    同一状态不重复发，事件率自然很低）。

    接口:
        start() / stop()            生命周期
        get_state() -> dict         只读快照（tray 显示用）
        alive                      线程是否在跑
    """

    def __init__(
        self,
        event_queue: queue.Queue,
        link_interval: float = LINK_POLL_INTERVAL,
        ping_interval: float = PING_POLL_INTERVAL,
    ):
        self._queue = event_queue
        self._link_interval = link_interval
        self._ping_interval = ping_interval
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._link: bool | None = None            # 最近一次链路状态
        self._portal: bool | None = None          # 最近一次网关可达性
        self._last_change = {"link": 0.0, "portal": 0.0}

    # ---- 生命周期 ----
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="monitor", daemon=True)
        self._thread.start()
        logger.info("monitor 启动: 链路 %ss / 网关 %ss", self._link_interval, self._ping_interval)

    def stop(self, timeout: float = 2.0) -> None:
        """
        请求停止并等待线程退出（最多 timeout 秒）。
        返回后线程已结束（或 join 超时——daemon 线程不阻塞进程退出）。
        """
        self._stop.set()
        t, self._thread = self._thread, None
        if t and t.is_alive():
            t.join(timeout)

    @property
    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ---- 只读状态（供 tray / controller 拉取） ----
    def get_state(self) -> dict:
        with self._lock:
            return {
                "link_up": self._link,
                "portal_reachable": self._portal,
                "link_changed_at": self._last_change["link"],
                "portal_changed_at": self._last_change["portal"],
            }

    # ---- 内部 ----
    def _run(self) -> None:
        # 立即做第一次探测，再按各自周期推进
        next_link = time.monotonic()
        next_ping = time.monotonic()
        while not self._stop.is_set():
            now = time.monotonic()
            if now >= next_link:
                self._poll_link()
                next_link = now + self._link_interval
            if now >= next_ping:
                self._poll_portal()
                next_ping = now + self._ping_interval
            self._stop.wait(max(0.0, min(next_link, next_ping) - time.monotonic()))
        logger.info("monitor 已停止")

    def _poll_link(self) -> None:
        up = link_up()
        if up is None:
            return  # 依赖缺失，静默
        with self._lock:
            changed = up != self._link
            if changed:
                self._link = up
                self._last_change["link"] = time.time()
        if changed:
            self._emit(NET_LINK_UP if up else NET_LINK_DOWN)

    def _poll_portal(self) -> None:
        ok = portal_reachable()
        if ok is None:
            return
        with self._lock:
            changed = ok != self._portal
            if changed:
                self._portal = ok
                self._last_change["portal"] = time.time()
        if changed:
            self._emit(PORTAL_REACHABLE if ok else PORTAL_UNREACHABLE)

    def _emit(self, type_: str) -> None:
        logger.debug("monitor 事件: %s", type_)
        try:
            self._queue.put_nowait(NetEvent(type=type_))
        except queue.Full:
            logger.warning("事件队列已满，丢弃 %s", type_)


if __name__ == "__main__":
    # 手动冒烟：跑 40s，打印事件
    import sys
    logging.basicConfig(level=logging.DEBUG, format="%(asctime)s %(levelname)s %(message)s")
    q: queue.Queue = queue.Queue()
    mon = Monitor(q)
    mon.start()
    print("link_up=%r portal_reachable=%r" % (link_up(), portal_reachable()), file=sys.stderr)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            ev = q.get(timeout=1)
            print("事件:", ev.type, "ts=%.1f" % ev.ts, ev.detail)
        except queue.Empty:
            pass
    mon.stop()
    print("结束，最终状态:", mon.get_state())
