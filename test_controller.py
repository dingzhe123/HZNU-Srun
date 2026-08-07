#!/usr/bin/env python3
"""
controller 的离线单测 — 用 mock 驱动状态机，验证所有状态迁移。

运行:
    python test_controller.py
"""

import queue
import time
import unittest
from unittest import mock

import auth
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
    Controller,
    _COOLDOWN_SEQ,
    _is_credential_error,
)
from monitor import (
    NET_LINK_DOWN,
    NET_LINK_UP,
    PORTAL_REACHABLE,
    PORTAL_UNREACHABLE,
    NetEvent,
)


# ============================================================
# 辅助函数
# ============================================================

def mock_creds(user="u", pwd="pw"):
    """返回 (user, pwd) 的凭据。"""
    return (user, pwd)


def mock_cfg(**kwargs):
    """返回一个 dict 作为 config，默认开启 auto_login。"""
    defaults = {"auto_login": True, "plan": "cmcc", "save_password": True,
                "keepalive_interval": 1800, "username": "u"}
    defaults.update(kwargs)
    return defaults


def login_ok(**kw):
    """返回成功的 LoginResult。"""
    return auth.LoginResult(success=True, already_online=kw.pop("already_online", False),
                            message=kw.pop("message", "ok"), ip="10.0.0.1", **kw)


def login_fail(msg="E9999: unknown error"):    # 默认不触发 _is_wrong_password
    return auth.LoginResult(success=False, message=msg)


def logout_ok():
    return auth.LogoutResult(success=True, message="ok")


# ============================================================
# 基底类：mock 所有外部依赖
# ============================================================

class ControllerTestBase(unittest.TestCase):
    def setUp(self):
        # 队列
        self.eq = queue.Queue()
        self.cq = queue.Queue()

        # 固定 config（测试间可能替换）
        self._cfg_patcher = mock.patch.object(cm, "load", return_value=mock_cfg())
        self.mock_load = self._cfg_patcher.start()

        self._creds_patcher = mock.patch.object(cm, "get_credentials", return_value=mock_creds())
        self.mock_get_creds = self._creds_patcher.start()

        self._save_patcher = mock.patch.object(cm, "save")
        self.mock_save = self._save_patcher.start()

        self._clear_pw_patcher = mock.patch.object(cm, "clear_password")
        self.mock_clear_pw = self._clear_pw_patcher.start()

        # auth 函数
        self._login_patcher = mock.patch.object(auth, "login", return_value=login_ok())
        self.mock_login = self._login_patcher.start()

        self._logout_patcher = mock.patch.object(auth, "logout", return_value=logout_ok())
        self.mock_logout = self._logout_patcher.start()

        self._check_patcher = mock.patch.object(auth, "check_online", return_value=True)
        self.mock_check_online = self._check_patcher.start()

        self._probe_patcher = mock.patch.object(auth, "probe_internet", return_value=True)
        self.mock_probe = self._probe_patcher.start()

        self.ctrl = Controller(self.eq, self.cq)

    def tearDown(self):
        self._cfg_patcher.stop()
        self._creds_patcher.stop()
        self._save_patcher.stop()
        self._clear_pw_patcher.stop()
        self._login_patcher.stop()
        self._logout_patcher.stop()
        self._check_patcher.stop()
        self._probe_patcher.stop()

    # shortcuts
    def send_net(self, ev_type):
        self.ctrl._handle_net_event(NetEvent(type=ev_type))

    def send_cmd(self, cmd_type, payload=None):
        self.ctrl._handle_cmd(Command(type=cmd_type, payload=payload))

    def assert_state(self, state):
        self.assertEqual(self.ctrl.get_state()["state"], state)


# ============================================================
# 启动行为
# ============================================================

class TestStartup(ControllerTestBase):
    def test_startup_auto_login(self):
        self.ctrl.start()
        time.sleep(0.1)
        self.assert_state(ONLINE)
        self.assertEqual(self.mock_login.call_count, 1)
        self.ctrl.stop()

    def test_startup_no_creds_stays_idle(self):
        self.mock_get_creds.return_value = None
        self.ctrl.start()
        time.sleep(0.1)
        self.assert_state(IDLE)
        self.mock_login.assert_not_called()
        self.ctrl.stop()

    def test_startup_auto_login_disabled(self):
        self.mock_load.return_value = mock_cfg(auto_login=False)
        self.ctrl.start()
        time.sleep(0.1)
        self.assert_state(IDLE)
        self.mock_login.assert_not_called()
        self.ctrl.stop()


# ============================================================
# NET_LINK_UP 触发的状态迁移
# ============================================================

class TestLinkUp(ControllerTestBase):
    def test_link_up_from_idle(self):
        self.ctrl._transition(IDLE)
        self.send_net(NET_LINK_UP)
        self.assert_state(ONLINE)

    def test_link_up_debounce(self):
        """2s 内第二次 NET_LINK_UP 被忽略。"""
        self.ctrl._transition(IDLE)
        self.send_net(NET_LINK_UP)
        self.mock_login.assert_called_once()
        self.send_net(NET_LINK_UP)
        self.mock_login.assert_called_once()  # 仍是 1 次

    def test_link_up_after_debounce_window(self):
        """超过 2s 后允许再次触发。"""
        self.ctrl._transition(IDLE)
        self.send_net(NET_LINK_UP)
        self.assertEqual(self.mock_login.call_count, 1)
        # 模拟登录失败 → 回到 IDLE，并把防抖时钟拨回 3s 前
        self.mock_login.return_value = login_fail()
        self.ctrl._transition(IDLE)
        self.ctrl._last_link_up_action = time.monotonic() - 3  # 绕过防抖
        self.send_net(NET_LINK_UP)
        self.assertEqual(self.mock_login.call_count, 2)

    def test_link_up_during_online_ignored(self):
        self.ctrl._transition(ONLINE)
        self.send_net(NET_LINK_UP)
        self.assert_state(ONLINE)

    def test_link_up_during_paused_ignored(self):
        self.ctrl._transition(PAUSED)
        self.send_net(NET_LINK_UP)
        self.assert_state(PAUSED)

    def test_link_up_from_cooldown(self):
        self.ctrl._transition(COOLDOWN)
        self.send_net(NET_LINK_UP)
        self.assert_state(ONLINE)  # 直接冲，不等待冷却倒计时


# ============================================================
# NET_LINK_DOWN
# ============================================================

class TestLinkDown(ControllerTestBase):
    def test_link_down_during_online(self):
        self.ctrl._transition(ONLINE)
        self.send_net(NET_LINK_DOWN)
        self.assert_state(IDLE)

    def test_link_down_during_idle_noop(self):
        self.ctrl._transition(IDLE)
        self.send_net(NET_LINK_DOWN)
        self.assert_state(IDLE)

    def test_link_down_during_paused_noop(self):
        self.ctrl._transition(PAUSED)
        self.send_net(NET_LINK_DOWN)
        self.assert_state(PAUSED)

    def test_link_down_during_connecting_no_direct_change(self):
        """CONNECTING 期间链路断开 — 登录自然会失败进入 COOLDOWN。"""
        self.mock_login.return_value = login_fail("network error")
        self.ctrl._transition(CONNECTING)
        self.send_net(NET_LINK_DOWN)  # 不影响 CONNECTING 状态
        # 但登录会失败 → COOLDOWN
        self.ctrl._begin_login()
        self.assert_state(COOLDOWN)


# ============================================================
# PORTAL_REACHABLE / UNREACHABLE
# ============================================================

class TestPortalEvents(ControllerTestBase):
    def test_unreachable_during_online(self):
        """网关不可达时 ONLINE → IDLE（真正的断网信号）。"""
        self.ctrl._transition(ONLINE)
        self.send_net(PORTAL_UNREACHABLE)
        self.assert_state(IDLE)

    def test_unreachable_during_idle_noop(self):
        self.ctrl._transition(IDLE)
        self.send_net(PORTAL_UNREACHABLE)
        self.assert_state(IDLE)

    def test_unreachable_during_paused_noop(self):
        self.ctrl._transition(PAUSED)
        self.send_net(PORTAL_UNREACHABLE)
        self.assert_state(PAUSED)

    def test_reachable_from_idle_triggers_connect(self):
        """网关恢复可达 → 自动尝试连接。"""
        self.ctrl._transition(IDLE)
        self.send_net(PORTAL_REACHABLE)
        self.assert_state(ONLINE)  # login mock → success

    def test_reachable_during_online_ignored(self):
        self.ctrl._transition(ONLINE)
        self.send_net(PORTAL_REACHABLE)
        self.assert_state(ONLINE)

    def test_reachable_during_connecting_ignored(self):
        self.ctrl._transition(CONNECTING)
        self.send_net(PORTAL_REACHABLE)
        self.assert_state(CONNECTING)

    def test_reachable_during_paused_ignored(self):
        self.ctrl._transition(PAUSED)
        self.send_net(PORTAL_REACHABLE)
        self.assert_state(PAUSED)


# ============================================================
# CMD_CONNECT / CMD_DISCONNECT
# ============================================================

class TestCommands(ControllerTestBase):
    def test_connect_from_idle(self):
        self.ctrl._transition(IDLE)
        self.send_cmd(CMD_CONNECT)
        self.assert_state(ONLINE)

    def test_connect_from_paused(self):
        self.ctrl._transition(PAUSED)
        self.send_cmd(CMD_CONNECT)
        self.assert_state(ONLINE)

    def test_connect_during_online_noop(self):
        self.ctrl._transition(ONLINE)
        self.mock_login.reset_mock()
        self.send_cmd(CMD_CONNECT)
        self.assert_state(ONLINE)
        self.mock_login.assert_not_called()

    def test_connect_during_connecting_noop(self):
        self.ctrl._transition(CONNECTING)
        self.mock_login.reset_mock()
        self.send_cmd(CMD_CONNECT)
        self.assert_state(CONNECTING)
        self.mock_login.assert_not_called()

    def test_disconnect_from_online(self):
        self.ctrl._transition(ONLINE)
        self.ctrl._username = "u@cmcc"          # _do_logout 需要用户名
        self.mock_login.reset_mock()
        self.send_cmd(CMD_DISCONNECT)
        self.assert_state(PAUSED)
        self.mock_logout.assert_called_once()

    def test_disconnect_from_idle(self):
        self.ctrl._transition(IDLE)
        self.send_cmd(CMD_DISCONNECT)
        self.assert_state(PAUSED)

    def test_disconnect_twice_noop(self):
        self.ctrl._transition(PAUSED)
        self.send_cmd(CMD_DISCONNECT)
        self.assert_state(PAUSED)

    def test_link_up_ignored_while_paused(self):
        self.ctrl._transition(PAUSED)
        self.send_net(NET_LINK_UP)
        self.assert_state(PAUSED)
        self.mock_login.assert_not_called()

    def test_quit_sets_stop(self):
        self.send_cmd(CMD_QUIT)
        self.assertTrue(self.ctrl._stop.is_set())


# ============================================================
# 登录失败 → 冷却
# ============================================================

class TestCooldown(ControllerTestBase):
    def setUp(self):
        super().setUp()
        self.mock_login.return_value = login_fail()

    def test_first_failure_cooldown_10s(self):
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(COOLDOWN)
        s = self.ctrl.get_state()
        self.assertAlmostEqual(s["cooldown_remaining"], 10, delta=1)

    def test_cooldown_sequence(self):
        expected = _COOLDOWN_SEQ
        for i, exp in enumerate(expected):
            self.ctrl._cooldown_count = i
            self.ctrl._transition(CONNECTING)
            self.ctrl._begin_login()
            self.assert_state(COOLDOWN)
            remaining = self.ctrl.get_state()["cooldown_remaining"]
            self.assertAlmostEqual(remaining, exp, delta=1,
                                   msg=f"count={i}: expected ~{exp}s, got {remaining}s")

    def test_cooldown_capped(self):
        """超出序列长度后封顶。"""
        self.ctrl._cooldown_count = len(_COOLDOWN_SEQ)
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(COOLDOWN)
        # 封顶值即最后一项
        self.assertAlmostEqual(self.ctrl.get_state()["cooldown_remaining"],
                               _COOLDOWN_SEQ[-1], delta=1)

    def test_success_resets_cooldown_count(self):
        self.ctrl._cooldown_count = 5
        self.mock_login.return_value = login_ok()
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(ONLINE)
        # 下次失败应该是第一档 10s
        self.mock_login.return_value = login_fail()
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assertAlmostEqual(self.ctrl.get_state()["cooldown_remaining"], 10, delta=1)

    def test_connect_resets_cooldown(self):
        self.mock_login.return_value = login_ok()  # 覆盖父类 fail → success
        self.ctrl._cooldown_count = 5
        self.ctrl._transition(COOLDOWN)
        self.send_cmd(CMD_CONNECT)
        self.assertEqual(self.ctrl._cooldown_count, 0)


# ============================================================
# 凭据错误检测 / _is_credential_error
# ============================================================

class TestCredentialError(ControllerTestBase):
    def test_password_error_goes_idle(self):
        """密码错误 → IDLE，不进冷却，清除凭据。"""
        self.mock_login.return_value = login_fail("E2901: ldap_bind error")
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(IDLE)
        self.assertEqual(self.ctrl._cooldown_count, 0)
        self.mock_clear_pw.assert_called()
        self.assertIn("密码错误", self.ctrl.get_state()["last_error"])

    def test_account_error_goes_idle(self):
        """账号不存在 → IDLE。"""
        self.mock_login.return_value = login_fail("E2531: User not found.")
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(IDLE)
        self.mock_clear_pw.assert_called()
        self.assertIn("账号不", self.ctrl.get_state()["last_error"])

    def test_chinese_wrong_password_goes_idle(self):
        self.mock_login.return_value = login_fail("用户名或密码错误")
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(IDLE)
        self.mock_clear_pw.assert_called()

    def test_network_error_still_cooldown(self):
        """网络错误不应被误判为凭据错误 → 正常冷却。"""
        self.mock_login.return_value = login_fail("网络请求失败: timeout")
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(COOLDOWN)
        self.assertEqual(self.ctrl._cooldown_count, 1)

    def test_already_online_then_credential_error_force_relogin(self):
        """force re-login 得到凭据错误 → IDLE。"""
        self.mock_login.side_effect = [
            login_ok(already_online=True),
            login_fail("E2901: ldap_bind error"),
        ]
        self.mock_probe.return_value = False
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(IDLE)


class TestIsCredentialError(unittest.TestCase):
    def test_password_ldap(self):
        self.assertEqual(_is_credential_error("E2901: ldap_bind error"), (True, "password"))

    def test_account_not_found(self):
        self.assertEqual(_is_credential_error("E2531: User not found."), (True, "account"))

    def test_network_error(self):
        self.assertEqual(_is_credential_error("timeout"), (False, ""))

    def test_generic_auth_fail(self):
        self.assertEqual(_is_credential_error("认证失败"), (True, "generic"))


# ============================================================
# already_online 行为
# ============================================================

class TestAlreadyOnline(ControllerTestBase):
    def test_already_online_with_internet(self):
        """probe_internet 通过 → 直接 ONLINE。"""
        self.mock_login.return_value = login_ok(already_online=True)
        self.mock_probe.return_value = True
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(ONLINE)
        # 不应该再调一次 login
        self.assertEqual(self.mock_login.call_count, 1)

    def test_already_online_no_internet_force_relogin(self):
        """probe_internet 不通 → 注销 + 重登一次。"""
        self.mock_login.return_value = login_ok(already_online=True)
        self.mock_probe.return_value = False
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.mock_logout.assert_called_once()
        # 重试了一次 login
        self.assertEqual(self.mock_login.call_count, 2)

    def test_already_online_no_internet_then_ok(self):
        """force re-login 成功。"""
        self.mock_login.side_effect = [
            login_ok(already_online=True),   # 第一次：已在线（假）
            login_ok(already_online=False),  # 重试：成功
        ]
        self.mock_probe.return_value = False
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(ONLINE)
        self.assertEqual(self.mock_login.call_count, 2)

    def test_already_online_no_internet_then_fail(self):
        """force re-login 也失败 → COOLDOWN。"""
        self.mock_login.side_effect = [
            login_ok(already_online=True),
            login_fail("still fails"),
        ]
        self.mock_probe.return_value = False
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(COOLDOWN)


# ============================================================
# 套餐切换
# ============================================================

class TestChangePlan(ControllerTestBase):
    def test_change_plan_updates_config(self):
        self.ctrl._transition(ONLINE)
        self.send_cmd(CMD_CHANGE_PLAN, "cuc")
        self.mock_save.assert_called_once()
        saved = self.mock_save.call_args[0][0]
        self.assertEqual(saved["plan"], "cuc")

    def test_change_plan_same_noop(self):
        self.mock_load.return_value = mock_cfg(plan="cmcc")
        self.ctrl._transition(ONLINE)
        self.mock_save.reset_mock()
        self.send_cmd(CMD_CHANGE_PLAN, "cmcc")
        self.mock_save.assert_not_called()

    def test_change_plan_during_online_logout_then_login(self):
        self.ctrl._transition(ONLINE)
        self.ctrl._username = "u@cmcc"          # _do_logout 需要用户名
        self.mock_login.reset_mock()
        self.send_cmd(CMD_CHANGE_PLAN, "cuc")
        self.mock_logout.assert_called_once()
        self.assertEqual(self.mock_login.call_count, 1)  # 用新 plan 重登

    def test_change_plan_during_cooldown_retry_immediately(self):
        self.ctrl._transition(COOLDOWN)
        self.ctrl._cooldown_count = 3
        self.send_cmd(CMD_CHANGE_PLAN, "cuc")
        self.assert_state(ONLINE)  # 直接冲
        self.assertEqual(self.ctrl._cooldown_count, 0)

    def test_change_plan_during_idle_just_updates(self):
        self.ctrl._transition(IDLE)
        self.send_cmd(CMD_CHANGE_PLAN, "cuc")
        self.assert_state(IDLE)  # 不自动登录
        self.mock_save.assert_called_once()


# ============================================================
# 保活
# ============================================================

class TestKeepalive(ControllerTestBase):
    def test_keepalive_online_stays(self):
        self.mock_check_online.return_value = True
        self.ctrl._transition(ONLINE)
        self.ctrl._username = "u@cmcc"
        self.ctrl._do_keepalive()
        self.assert_state(ONLINE)

    def test_keepalive_offline_reconnects(self):
        self.mock_check_online.return_value = False
        self.ctrl._transition(ONLINE)
        self.ctrl._username = "u@cmcc"
        self.ctrl._do_keepalive()
        self.assert_state(ONLINE)  # _do_keepalive → CONNECTING → _begin_login → success → ONLINE
        self.assertEqual(self.mock_login.call_count, 1)

    def test_keepalive_none_skips(self):
        self.mock_check_online.return_value = None
        self.ctrl._transition(ONLINE)
        self.ctrl._username = "u@cmcc"
        self.ctrl._do_keepalive()
        self.assert_state(ONLINE)

    def test_keepalive_no_username_skip(self):
        self.mock_check_online.reset_mock()
        self.ctrl._transition(ONLINE)
        self.ctrl._username = ""
        self.ctrl._do_keepalive()
        self.mock_check_online.assert_not_called()


# ============================================================
# 凭据缺失
# ============================================================

class TestMissingCredentials(ControllerTestBase):
    def test_begin_login_without_creds_stays_idle(self):
        self.mock_get_creds.return_value = None
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.assert_state(IDLE)

    def test_verify_no_login_call(self):
        self.mock_get_creds.return_value = None
        self.mock_login.reset_mock()
        self.ctrl._transition(CONNECTING)
        self.ctrl._begin_login()
        self.mock_login.assert_not_called()


# ============================================================
# 线程生命周期
# ============================================================

class TestLifecycle(ControllerTestBase):
    def test_start_idempotent(self):
        self.ctrl.start()
        self.assertTrue(self.ctrl.alive)
        self.ctrl.start()  # 已运行，幂等
        self.ctrl.stop()

    def test_stop_idempotent(self):
        self.ctrl.start()
        time.sleep(0.1)
        self.ctrl.stop()
        self.assertFalse(self.ctrl.alive)
        self.ctrl.stop()  # 再次调用不崩溃

    def test_quit_from_thread(self):
        """CMD_QUIT 触发退出。"""
        self.ctrl.start()
        time.sleep(0.2)
        self.cq.put(Command(type=CMD_QUIT))
        time.sleep(2.0)  # 等线程退出（main loop sleep 最长 1s + stop join）
        self.assertFalse(self.ctrl.alive)


if __name__ == "__main__":
    unittest.main(verbosity=2)
