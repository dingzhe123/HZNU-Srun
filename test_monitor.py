#!/usr/bin/env python3
"""
monitor 的离线单测（不访问真实网络 / 不依赖真实网卡）。

用假 psutil / 假 ping3 / mock 的 socket.create_connection 驱动探测原语，
再驱动 Monitor 的轮询方法验证边沿触发的发事件逻辑。

运行:
    python test_monitor.py
"""

import queue
import socket
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import monitor
from monitor import (
    NET_LINK_DOWN,
    NET_LINK_UP,
    PORTAL_REACHABLE,
    PORTAL_UNREACHABLE,
    Monitor,
    NetEvent,
    link_up,
    portal_reachable,
)


# ============================================================
# 假依赖
# ============================================================

class FakeStats:
    def __init__(self, isup: bool, speed: int):
        self.isup = isup
        self.speed = speed


class FakePsutil:
    """模拟 psutil 模块：只有 link_up 用到的 net_if_stats。"""
    def __init__(self, nics: dict):
        self._nics = nics

    def net_if_stats(self):
        return {k: FakeStats(**v) for k, v in self._nics.items()}


def make_psutil(nics: dict):
    return FakePsutil(nics)


class TestLinkUp(unittest.TestCase):
    # 各测试在 with 块内独立 patch 模块级 psutil，无需 tearDown

    def test_deps_missing_returns_none(self):
        with mock.patch.object(monitor, "psutil", None):
            self.assertIsNone(link_up())

    def test_single_up_nic(self):
        with mock.patch.object(monitor, "psutil", make_psutil(
                {"WLAN": {"isup": True, "speed": 841}})):
            self.assertTrue(link_up())

    def test_loopback_excluded(self):
        with mock.patch.object(monitor, "psutil", make_psutil(
                {"Loopback Pseudo-Interface 1": {"isup": True, "speed": 1073}})):
            self.assertFalse(link_up())

    def test_down_nic(self):
        with mock.patch.object(monitor, "psutil", make_psutil(
                {"Ethernet": {"isup": False, "speed": 0}})):
            self.assertFalse(link_up())

    def test_speed_zero_up_nic(self):
        # 无线网卡存在但 speed=0（未关联/假状态）→ 不算活
        with mock.patch.object(monitor, "psutil", make_psutil(
                {"WLAN": {"isup": True, "speed": 0}})):
            self.assertFalse(link_up())

    def test_virtual_adapter_counts_as_up(self):
        # 设计如此（粗粒度信号）：VMware/WSL 虚拟网卡可能被算 up
        with mock.patch.object(monitor, "psutil", make_psutil(
                {"VMware Network Adapter VMnet8": {"isup": True, "speed": 100}})):
            self.assertTrue(link_up())

    def test_mixed_returns_true(self):
        with mock.patch.object(monitor, "psutil", make_psutil(
                {"Loopback Pseudo-Interface 1": {"isup": True, "speed": 1073},
                 "WLAN": {"isup": True, "speed": 841},
                 "Bluetooth": {"isup": False, "speed": 3}})):
            self.assertTrue(link_up())


class TestPortalReachable(unittest.TestCase):
    def test_ping_ok_returns_true(self):
        with mock.patch.object(monitor, "ping3",
                               SimpleNamespace(ping=lambda *a, **k: 0.002)):
            self.assertTrue(portal_reachable())

    def test_ping_timeout_tcp_ok(self):
        # ICMP 被防火墙拦（ping 超时 None）→ TCP 兜底成功 → True
        with mock.patch.object(monitor, "ping3",
                               SimpleNamespace(ping=lambda *a, **k: None)), \
             mock.patch.object(monitor.socket, "create_connection",
                               return_value=mock.MagicMock()):
            self.assertTrue(portal_reachable())

    def test_ping_timeout_tcp_fail(self):
        with mock.patch.object(monitor, "ping3",
                               SimpleNamespace(ping=lambda *a, **k: None)), \
             mock.patch.object(monitor.socket, "create_connection",
                               side_effect=OSError("conn refused")):
            self.assertFalse(portal_reachable())

    def test_ping_error_tcp_ok(self):
        # ping 直接抛异常 → 回退 TCP
        def boom(*a, **k):
            raise PermissionError(13, "raw socket forbidden")
        with mock.patch.object(monitor, "ping3",
                               SimpleNamespace(ping=boom)), \
             mock.patch.object(monitor.socket, "create_connection",
                               return_value=mock.MagicMock()):
            self.assertTrue(portal_reachable())

    def test_deps_missing_tcp_fail(self):
        with mock.patch.object(monitor, "ping3", None), \
             mock.patch.object(monitor.socket, "create_connection",
                               side_effect=OSError("timeout")):
            self.assertFalse(portal_reachable())

    def test_deps_missing_tcp_weird_error_returns_none(self):
        with mock.patch.object(monitor, "ping3", None), \
             mock.patch.object(monitor.socket, "create_connection",
                               side_effect=ValueError("bad addr")):
            self.assertIsNone(portal_reachable())

    def test_ping_false_returns_false(self):
        # ping3 对某些错误返回 False（不是 None），视为不可达
        with mock.patch.object(monitor, "ping3",
                               SimpleNamespace(ping=lambda *a, **k: False)), \
             mock.patch.object(monitor.socket, "create_connection",
                               side_effect=OSError("conn refused")):
            self.assertFalse(portal_reachable())


class TestNetEvent(unittest.TestCase):
    def test_ts_filled_when_default(self):
        ev = NetEvent(type=NET_LINK_UP)
        self.assertGreater(ev.ts, 0)

    def test_ts_preserved_when_given(self):
        ev = NetEvent(type=NET_LINK_UP, ts=123.0)
        self.assertEqual(ev.ts, 123.0)


class TestMonitorPoll(unittest.TestCase):
    """直接驱动 _poll_* 方法，验证边沿触发。"""

    def setUp(self):
        self.q = queue.Queue()
        self.m = Monitor(self.q)

    def drain(self):
        out = []
        while not self.q.empty():
            out.append(self.q.get_nowait().type)
        return out

    def test_link_change_emits_up(self):
        with mock.patch.object(monitor, "link_up", return_value=True):
            self.m._poll_link()
        self.assertEqual(self.drain(), [NET_LINK_UP])

    def test_link_steady_no_duplicate(self):
        with mock.patch.object(monitor, "link_up", return_value=True):
            self.m._poll_link()
            self.m._poll_link()
        self.assertEqual(self.drain(), [NET_LINK_UP])  # 只发一次

    def test_link_flap_emits_down(self):
        with mock.patch.object(monitor, "link_up", return_value=True):
            self.m._poll_link()
        self.drain()
        with mock.patch.object(monitor, "link_up", return_value=False):
            self.m._poll_link()
        self.assertEqual(self.drain(), [NET_LINK_DOWN])

    def test_portal_emits_on_change(self):
        with mock.patch.object(monitor, "portal_reachable", return_value=True):
            self.m._poll_portal()
        self.drain()
        with mock.patch.object(monitor, "portal_reachable", return_value=True):
            self.m._poll_portal()
        self.assertEqual(self.drain(), [])  # 未变化不重复发
        with mock.patch.object(monitor, "portal_reachable", return_value=False):
            self.m._poll_portal()
        self.assertEqual(self.drain(), [PORTAL_UNREACHABLE])

    def test_unknown_probe_silent(self):
        with mock.patch.object(monitor, "link_up", return_value=None):
            self.m._poll_link()
        self.assertEqual(self.drain(), [])

    def test_get_state_snapshot(self):
        with mock.patch.object(monitor, "link_up", return_value=True):
            self.m._poll_link()
        with mock.patch.object(monitor, "portal_reachable", return_value=True):
            self.m._poll_portal()
        st = self.m.get_state()
        self.assertIs(st["link_up"], True)
        self.assertIs(st["portal_reachable"], True)
        self.assertGreater(st["link_changed_at"], 0)


class TestMonitorThread(unittest.TestCase):
    """生命周期 + 跑起来后的事件流。用短周期避免等待。"""

    def test_start_emits_initial_events(self):
        q = queue.Queue()
        m = Monitor(q, link_interval=0.05, ping_interval=0.05)
        with mock.patch.object(monitor, "link_up", return_value=True), \
             mock.patch.object(monitor, "portal_reachable", return_value=True):
            m.start()
            try:
                types = {q.get(timeout=1.0).type, q.get(timeout=1.0).type}
            finally:
                m.stop()
        self.assertEqual(types, {NET_LINK_UP, PORTAL_REACHABLE})

    def test_steady_state_no_spam(self):
        q = queue.Queue()
        m = Monitor(q, link_interval=0.05, ping_interval=0.05)
        with mock.patch.object(monitor, "link_up", return_value=True), \
             mock.patch.object(monitor, "portal_reachable", return_value=True):
            m.start()
            try:
                q.get(timeout=1.0)
                q.get(timeout=1.0)
                time.sleep(0.2)  # 稳定状态跑一会儿
                self.assertTrue(q.empty())
            finally:
                m.stop()

    def test_start_twice_single_thread(self):
        q = queue.Queue()
        m = Monitor(q, link_interval=0.05, ping_interval=0.05)
        with mock.patch.object(monitor, "link_up", return_value=True):
            m.start()
            m.start()  # 幂等
            self.assertTrue(m.alive)
            m.stop()
        self.assertFalse(m.alive)


if __name__ == "__main__":
    unittest.main(verbosity=2)
