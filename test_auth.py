#!/usr/bin/env python3
"""
auth 模块的离线回归测试（不访问网络）。

覆盖:
    - 加密函数性质（HMAC-MD5、SHA1、自定义 Base64 字母表、XXTEA、info 加密前缀）
    - 用户名 / 域名拼接与解析
    - rad_user_info 在线状态解析
    - 本机 IP 探测（有默认路由时应返回非空 IPv4）

运行:
    python test_auth.py
    python -m pytest test_auth.py -v
"""

import hashlib
import hmac
import ipaddress
import base64 as std_b64
import unittest

from auth import (
    CUSTOM_ALPHABET,
    STANDARD_ALPHABET,
    srun_md5,
    srun_sha1,
    srun_base64_encode,
    xxtea_encrypt,
    encode_user_info,
    build_username,
    _parse_username,
    _parse_online,
    _parse_auth_response,
    _truthy,
    detect_ip,
)


class TestCrypto(unittest.TestCase):
    def test_md5_is_hmac_md5(self):
        expected = hmac.new(b"token", b"123456", hashlib.md5).hexdigest()
        self.assertEqual(srun_md5("123456", "token"), expected)

    def test_sha1_is_standard(self):
        self.assertEqual(srun_sha1("abc"), hashlib.sha1(b"abc").hexdigest())

    def test_base64_uses_custom_alphabet(self):
        data = b"hello world"
        encoded = srun_base64_encode(data)
        allowed = set(CUSTOM_ALPHABET) | {"="}
        self.assertTrue(all(c in allowed for c in encoded))
        # 字符集换了，结果必然不同于标准 base64
        self.assertNotEqual(encoded, std_b64.b64encode(data).decode("ascii"))

    def test_alphabet_is_permutation(self):
        self.assertEqual(len(CUSTOM_ALPHABET), len(STANDARD_ALPHABET))
        self.assertEqual(len(set(CUSTOM_ALPHABET)), len(CUSTOM_ALPHABET))

    def test_base64_keeps_padding(self):
        # 3 字节 → 4 字符无 padding；4 字节 → 结尾一个 '='
        self.assertFalse(srun_base64_encode(b"abc").endswith("="))
        self.assertTrue(srun_base64_encode(b"abcd").endswith("="))

    def test_xxtea_empty(self):
        self.assertEqual(xxtea_encrypt("", "anykey"), "")

    def test_xxtea_produces_text(self):
        enc = xxtea_encrypt('{"username":"abc","password":"pw"}', "token-token")
        self.assertIsInstance(enc, str)
        self.assertTrue(enc)
        # 输出应全是 latin-1 可编码字符（后续要 .encode("latin-1")）
        enc.encode("latin-1")

    def test_encode_user_info_prefix(self):
        out = encode_user_info({"username": "u", "password": "p"}, "t")
        self.assertTrue(out.startswith("{SRBX1}"))
        # 前缀之后应是自定义 base64 字符集
        self.assertTrue(all(c in set(CUSTOM_ALPHABET) | {"="} for c in out[len("{SRBX1}"):]))


class TestAuthResponse(unittest.TestCase):
    def test_already_online_via_suc_msg(self):
        # 真实 portal 对"账号已在线"的响应（实测抓到的格式）
        resp = {"error": "ok", "ecode": 0, "suc_msg": "ip_already_online_error", "client_ip": "10.0.0.2"}
        r = _parse_auth_response(resp)
        self.assertTrue(r.success)
        self.assertTrue(r.already_online)

    def test_already_online_chinese(self):
        resp = {"error": "login_error", "error_msg": "您已在线，无需重复登录"}
        r = _parse_auth_response(resp)
        self.assertFalse(r.success)
        self.assertTrue(r.already_online)

    def test_not_online_error_not_confused_with_already(self):
        # "You are not online." 不能误判为"已在线"
        resp = {"error": "login_error", "error_msg": "You are not online.", "ecode": ""}
        r = _parse_auth_response(resp)
        self.assertFalse(r.success)
        self.assertFalse(r.already_online)

    def test_wrong_password(self):
        resp = {"error": "login_error", "error_msg": "用户名或密码错误", "ecode": "1"}
        r = _parse_auth_response(resp)
        self.assertFalse(r.success)
        self.assertFalse(r.already_online)
        self.assertIn("密码", r.message)

    def test_clean_success(self):
        resp = {"error": "ok", "ecode": 0, "suc_msg": "success"}
        r = _parse_auth_response(resp)
        self.assertTrue(r.success)
        self.assertFalse(r.already_online)


class TestUsername(unittest.TestCase):
    def test_build_username_variants(self):
        self.assertEqual(build_username("abc", "@cmcc"), "abc@cmcc")
        self.assertEqual(build_username("abc", "cmcc"), "abc@cmcc")
        self.assertEqual(build_username("abc", ""), "abc")
        self.assertEqual(build_username(" abc ", "cmcc"), "abc@cmcc")

    def test_parse_username(self):
        self.assertEqual(_parse_username("abc@cmcc"), ("abc", "@cmcc"))
        self.assertEqual(_parse_username("abc"), ("abc", ""))


class TestOnlineParse(unittest.TestCase):
    def test_key_value_true(self):
        self.assertTrue(_parse_online("online=1;username=abc;user_ip=1.2.3.4"))

    def test_key_value_false(self):
        self.assertFalse(_parse_online("online=0"))

    def test_json_true(self):
        self.assertTrue(_parse_online('{"online": 1, "username": "abc"}'))

    def test_json_false(self):
        self.assertFalse(_parse_online('{"online": 0}'))

    def test_garbage_none(self):
        self.assertIsNone(_parse_online(""))
        self.assertIsNone(_parse_online("not online at all"))

    def test_truthy(self):
        self.assertTrue(_truthy(1))
        self.assertTrue(_truthy("1"))
        self.assertTrue(_truthy("true"))
        self.assertFalse(_truthy(0))
        self.assertFalse(_truthy("0"))


class TestDetectIp(unittest.TestCase):
    def test_detect_returns_valid_ipv4_or_none(self):
        ip = detect_ip()
        if ip is not None:
            # 本机可达网关时，探测结果应是合法 IPv4
            ipaddress.ip_address(ip)
            self.assertEqual(ipaddress.ip_address(ip).version, 4)
        else:
            self.skipTest("当前机器无默认路由，跳过校验")


if __name__ == "__main__":
    unittest.main(verbosity=2)
