#!/usr/bin/env python3
"""
config_manager 的离线测试（临时目录，不碰真实配置 / 不写真实 Windows 凭据管理器）。

运行:
    python test_config_manager.py
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import config_manager as cm


class TestPlanAndUsername(unittest.TestCase):
    def test_plan_domains(self):
        self.assertEqual(cm.domain_for_plan("cmcc"), "@cmcc")
        self.assertEqual(cm.domain_for_plan("cuc"), "@cuc")
        self.assertEqual(cm.domain_for_plan("ctc"), "@ctc")
        self.assertEqual(cm.domain_for_plan("无"), "")
        self.assertEqual(cm.domain_for_plan("unknown-plan"), "@cmcc")  # 未知回退

    def test_full_username(self):
        cfg = {"username": "2023210222057", "plan": "cmcc"}
        self.assertEqual(cm.full_username(cfg), "2023210222057@cmcc")
        cfg["plan"] = "无"
        self.assertEqual(cm.full_username(cfg), "2023210222057")


class TestLoadSave(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "cfg.json"

    def tearDown(self):
        self._tmp.cleanup()

    def test_load_returns_defaults_when_missing(self):
        cfg = cm.load(self.path)
        self.assertTrue(cfg["auto_login"])
        self.assertFalse(cfg["first_run_done"])
        self.assertEqual(cfg["plan"], "cmcc")

    def test_save_then_load_roundtrip(self):
        cfg = cm.load(self.path)
        cfg["username"] = "2023210222057"
        cfg["plan"] = "cuc"
        cfg["auto_start"] = False
        cm.save(cfg, self.path)
        loaded = cm.load(self.path)
        self.assertEqual(loaded["username"], "2023210222057")
        self.assertEqual(loaded["plan"], "cuc")
        self.assertFalse(loaded["auto_start"])

    def test_load_ignores_unknown_keys(self):
        self.path.write_text('{"username": "u", "totally_unknown": 1}', encoding="utf-8")
        cfg = cm.load(self.path)
        self.assertEqual(cfg["username"], "u")
        self.assertNotIn("totally_unknown", cfg)

    def test_load_degrades_on_corrupt_json(self):
        self.path.write_text("not json {{{", encoding="utf-8")
        cfg = cm.load(self.path)
        self.assertEqual(cfg["username"], "")  # 损坏 → 退回默认

    def test_save_creates_parent_dir(self):
        nested = self.path.parent / "sub" / "deep" / "cfg.json"
        cm.save(cm.load(nested), nested)
        self.assertTrue(nested.exists())


class TestCredentials(unittest.TestCase):
    # 不写真实 keyring；用 mock 覆盖 get_password 验证组合逻辑
    def test_get_credentials_none_without_password(self):
        with mock.patch.object(cm, "get_password", return_value=None):
            self.assertIsNone(cm.get_credentials({"username": "u"}))

    def test_get_credentials_none_without_username(self):
        with mock.patch.object(cm, "get_password", return_value="pw"):
            self.assertIsNone(cm.get_credentials({"username": ""}))

    def test_get_credentials_full(self):
        with mock.patch.object(cm, "get_password", return_value="pw"):
            self.assertEqual(cm.get_credentials({"username": "u"}), ("u", "pw"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
