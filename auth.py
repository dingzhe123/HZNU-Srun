#!/usr/bin/env python3
"""
深澜 (Srun) 校园网认证 — 协议库（由 srun_login.py 重构而来）
协议版本: SRunCGIAuthIntfSvr V1.18

作为库使用（桌面应用路径）:
    from auth import login, logout, check_online
    result = login("学号", "密码")
    result.success / result.already_online / result.message / result.ip / result.raw

作为脚本使用（回归 / 手动，兼容原 srun_login.py 用法）:
    python auth.py [用户名] [密码] [@域]
    python auth.py --logout [用户名[@域]]

与 srun_login.py 的差异:
    - 无 print()/sys.exit()，全部走 logging + 结构化返回（LoginResult/LogoutResult）
    - IP 动态解析: 调用方指定 > challenge.client_ip > 本机探测 > FALLBACK_IP
    - 新增 check_online() / build_username() / detect_ip()
    - 加密函数逐字保留，未经修改
"""

import base64
import getpass
import hashlib
import hmac
import json
import logging
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

logger = logging.getLogger(__name__)


def _safe_user(username: str) -> str:
    """脱敏：只保留前 4 位 + 域后缀。例 '2023210222057@cmcc' → '2023****@cmcc'"""
    if "@" in username:
        base, domain = username.rsplit("@", 1)
        return f"{base[:4]}****@{domain}"
    return f"{username[:4]}****" if len(username) > 4 else "****"


# ============================================================
# 配置 — 硬编码（面向 HZNU 有线网；通用化时再抽成配置文件）
# ============================================================

PORTAL_HOST = "172.31.1.30"
AC_ID = "17"                     # URL 参数 ac_id
DOMAIN = ""                      # 默认运营商后缀，如 @cmcc, @cuc, @ctc
FALLBACK_IP = "172.28.1.28"      # 最后兜底 IP（challenge 拿不到 client_ip 且探测失败时用）
N = "200"                        # 协议常量，固定
TYPE = "1"                       # 协议常量，固定
ENC_VER = "srun_bx1"             # 加密版本标识
OS = "Windows NT"                # 设备信息
NAME = "Windows"                 # 设备信息
DOUBLE_STACK = "0"               # 未开启双栈认证

# 自定义 Base64 字符表 (SRBX1 协议专用)
CUSTOM_ALPHABET = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
STANDARD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# Base64 翻译表
_B64_TRANS = str.maketrans(STANDARD_ALPHABET, CUSTOM_ALPHABET)


# ============================================================
# 加密函数 — 逐字保留自 srun_login.py，已验证正确，勿改动
# ============================================================

def srun_md5(password: str, token: str) -> str:
    """
    JS 中 md5(password, token) 的实际行为:
    HMAC-MD5(key=token, message=password)，返回十六进制小写。

    对应 all.min.js 中的 A(n,t,r) → C(t,n) → g(l(v(t),v(n)))
    """
    return hmac.new(
        key=token.encode("utf-8"),
        msg=password.encode("utf-8"),
        digestmod=hashlib.md5,
    ).hexdigest()


def srun_sha1(data: str) -> str:
    """标准 SHA1，返回十六进制小写"""
    return hashlib.sha1(data.encode("utf-8")).hexdigest()


def srun_base64_encode(data: bytes) -> str:
    """
    用 SRBX1 专用字符表做 Base64 编码。
    JS 中 $.base64.setAlpha(...) 只替换字符集，padding 保持不变。
    """
    std_b64 = base64.b64encode(data).decode("ascii")
    return std_b64.translate(_B64_TRANS)


def _str_to_words(s: str, append_length: bool) -> list[int]:
    """
    对应 JS 中的 s(a, b):
    将字符串转为 32-bit 小端序整数数组。
    append_length=True 时在末尾追加原始字符串长度。
    """
    c = len(s)
    v = []
    for i in range(0, c, 4):
        word = 0
        for j in range(4):
            if i + j < c:
                word |= ord(s[i + j]) << (j * 8)
        v.append(word & 0xFFFFFFFF)
    if append_length:
        v.append(c)
    return v


def _words_to_str(v: list[int], has_length: bool) -> str | None:
    """
    对应 JS 中的 l(a, b):
    将 32-bit 整数数组转回字符串（小端序字节）。
    """
    d = len(v)
    c = (d - 1) << 2  # 最大字节数

    if has_length:
        m = v[d - 1]
        if m < c - 3 or m > c:
            return None
        c = m

    chars = []
    for w in v:
        chars.append(chr(w & 0xFF))
        chars.append(chr((w >> 8) & 0xFF))
        chars.append(chr((w >> 16) & 0xFF))
        chars.append(chr((w >> 24) & 0xFF))
    result = "".join(chars)
    return result[:c] if has_length else result


def xxtea_encrypt(plaintext: str, key: str) -> str:
    """
    XXTEA 加密，完全匹配 Portal.js 中 encode() 的 JS 语义。

    关键: JS 中 += 先将整个右侧求值，再与左侧相加。
    这与裸 a + b >>> c (加法优先) 不同！

    具体:
      Line 1: m = z >>> 5 ^ y << 2
              → m = (z >>> 5) ^ (y << 2)     (位移 > 异或)
      Line 2: m += y >>> 3 ^ z << 4 ^ (d ^ y)
              → m = m + (((y>>>3) ^ (z<<4)) ^ (d^y))
      Line 3: m += k[p & 3 ^ e] ^ z
              → m = m + (k[(p&3)^e] ^ z)
      Line 4: z = v[p] = v[p] + m & 0xFFFFFFFF
              → z = v[p] = (v[p] + m) & 0xFFFFFFFF  (加法 > 按位与)
    """
    if plaintext == "":
        return ""

    v = _str_to_words(plaintext, True)   # 明文 → 32-bit words (带长度)
    k = _str_to_words(key, False)        # 密钥 → 32-bit words (不带长度)

    # 密钥不足 4 个 word 时补齐
    while len(k) < 4:
        k.append(0)

    n = len(v) - 1
    if n < 1:
        return _words_to_str(v, False) or ""

    z = v[n]
    y = v[0]
    delta = 0x9E3779B9
    q = 6 + 52 // (n + 1)
    d = 0

    MASK32 = 0xFFFFFFFF

    while q > 0:
        q -= 1
        d = (d + delta) & MASK32
        e = (d >> 2) & 3

        for p in range(n):
            y = v[p + 1]

            # Line 1: m = z >>> 5 ^ y << 2
            m = ((z >> 5) ^ ((y << 2) & MASK32)) & MASK32

            # Line 2: m += y >>> 3 ^ z << 4 ^ (d ^ y)
            #   += 把右边当整体: (y>>>3) ^ (z<<4) ^ (d^y)
            m = m + (((y >> 3) ^ ((z << 4) & MASK32)) ^ (d ^ y))

            # Line 3: m += k[p & 3 ^ e] ^ z
            #   += 把右边当整体: k[(p&3)^e] ^ z
            m = m + (k[(p & 3) ^ e] ^ z)

            # Line 4: z = v[p] = v[p] + m & 0xFFFFFFFF
            z = v[p] = (v[p] + m) & MASK32

        # 最后一轮 (p = n 处)
        y = v[0]

        # Line 1
        m = ((z >> 5) ^ ((y << 2) & MASK32)) & MASK32

        # Line 2
        m = m + (((y >> 3) ^ ((z << 4) & MASK32)) ^ (d ^ y))

        # Line 3: 此处 p = n (循环结束后的值)
        m = m + (k[(n & 3) ^ e] ^ z)

        # Line 4
        z = v[n] = (v[n] + m) & MASK32

    return _words_to_str(v, False) or ""


def encode_user_info(info: dict, token: str) -> str:
    """
    对应 JS 中的 _encodeUserInfo(info, token):
    1. 将 info 序列化为 JSON
    2. 用 token 作密钥进行 XXTEA 加密
    3. 用自定义 Base64 编码
    4. 加上 {SRBX1} 前缀
    """
    json_str = json.dumps(info, separators=(",", ":"), ensure_ascii=False)
    encrypted = xxtea_encrypt(json_str, token)
    b64 = srun_base64_encode(encrypted.encode("latin-1"))
    return "{SRBX1}" + b64


# ============================================================
# 网络层
# ============================================================

def _raw_get(url: str, timeout: float = 10) -> str:
    """
    GET 并返回解码后的文本。编码按 utf-8 → gbk → latin-1 回退。
    网络失败抛 RuntimeError，由上层决定如何处理。
    """
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "Mozilla/5.0")
    req.add_header("Accept", "*/*")

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
    except Exception as e:
        raise RuntimeError("网络请求失败") from e

    for encoding in ("utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def http_get(url: str, jsonp_callback: str = "cb", timeout: float = 10) -> dict:
    """
    HTTP GET，自动附加 JSONP callback 参数，返回解析后的 JSON。
    深澜服务端要求 callback 参数才返回完整 challenge 数据。
    """
    sep = "&" if "?" in url else "?"
    full_url = f"{url}{sep}callback={jsonp_callback}"
    body = _raw_get(full_url, timeout=timeout).strip()

    # 解析 JSONP: callback({...}) 或 callback(...);
    prefix = f"{jsonp_callback}("
    if body.startswith(prefix):
        body = body[len(prefix):]
        if body.endswith(");"):
            body = body[:-2]
        elif body.endswith(")"):
            body = body[:-1]

    if not body:
        raise RuntimeError("响应为空")

    return json.loads(body)


def get_challenge(username: str, ip: str = "", timeout: float = 10) -> dict:
    """
    Step 1: 获取 challenge (token)。
    GET /cgi-bin/get_challenge?username=...&ip=...
    响应里的 client_ip 是服务端视角的出口 IP，登录时优先使用。
    """
    params = urllib.parse.urlencode({"username": username, "ip": ip})
    url = f"http://{PORTAL_HOST}/cgi-bin/get_challenge?{params}"
    logger.info("获取 challenge: %s", _safe_user(username))
    resp = http_get(url, timeout=timeout)
    logger.debug("challenge 已获取 expire=%s", resp.get("expire", "?"))
    return resp


def send_auth(username: str, password: str, token: str, ip: str, timeout: float = 10) -> dict:
    """
    Step 2 & 3: 构造认证参数并发送。
    GET /cgi-bin/srun_portal?action=login&...
    """
    # 2a. 密码 HMAC-MD5
    hmd5 = srun_md5(password, token)
    password_field = "{MD5}" + hmd5

    # 2b. 用户信息 XXTEA + Base64 加密
    info_raw = {
        "username": username,
        "password": password,
        "ip": ip,
        "acid": AC_ID,
        "enc_ver": ENC_VER,
    }
    info_encrypted = encode_user_info(info_raw, token)

    # 2c. 构建 SHA1 校验串
    chkstr = (
        f"{token}{username}"
        f"{token}{hmd5}"
        f"{token}{AC_ID}"
        f"{token}{ip}"
        f"{token}{N}"
        f"{token}{TYPE}"
        f"{token}{info_encrypted}"
    )
    chksum = srun_sha1(chkstr)

    # 2d. 发送认证请求
    params = urllib.parse.urlencode({
        "action": "login",
        "username": username,
        "password": password_field,
        "os": OS,
        "name": NAME,
        "double_stack": DOUBLE_STACK,
        "chksum": chksum,
        "info": info_encrypted,
        "ac_id": AC_ID,
        "ip": ip,
        "n": N,
        "type": TYPE,
    })
    url = f"http://{PORTAL_HOST}/cgi-bin/srun_portal?{params}"
    logger.info("发送认证请求: %s", _safe_user(username))
    return http_get(url, timeout=timeout)


def send_logout(username: str, ip: str, timeout: float = 10) -> dict:
    """
    注销 / 下线。
    GET /cgi-bin/srun_portal?action=logout&username=...&ip=...&ac_id=...
    不需要 challenge、加密、chksum，三个明文参数搞定。
    """
    params = urllib.parse.urlencode({
        "action": "logout",
        "username": username,
        "ip": ip,
        "ac_id": AC_ID,
    })
    url = f"http://{PORTAL_HOST}/cgi-bin/srun_portal?{params}"
    logger.info("发送注销请求: %s", _safe_user(username))
    return http_get(url, timeout=timeout)


# ============================================================
# 本机 IP 探测
# ============================================================

def detect_ip(host: str = PORTAL_HOST) -> str | None:
    """
    探测本机到达网关所在网段的 IPv4 地址（纯标准库，无第三方依赖）。

    用 UDP connect 让内核做一次路由查找，不发任何数据包，
    因此即使网关不响应也能立刻拿到本机出口 IP；无路由时返回 None。
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        try:
            s.connect((host, 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return None


# ============================================================
# 互联网连通性探测（用于 M4 controller 验证"已在线"是不是本机）
# ============================================================

def probe_internet(host: str = "www.qq.com", port: int = 443, timeout: float = 3.0) -> bool:
    """
    探测本机是否拥有真实的互联网访问。

    用 TCP 连接外部知名 HTTPS 主机：captive portal 能劫持 HTTP（302 重定向），
    但没有中间人证书就无法劫持 HTTPS——所以 443 端口 TCP 握手成功，
    即证明我们已经通过了认证、拥有真实互联网访问。

    反之，未认证状态下，出口网关通常直接阻断/丢弃外部 443 流量，
    TCP 连接会超时或 reset。

    返回 True/False；网络异常（DNS 解析失败等）返回 False。
    """
    try:
        addr_infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        for family, socktype, proto, _, sockaddr in addr_infos:
            try:
                s = socket.socket(family, socktype, proto)
                s.settimeout(timeout)
                s.connect(sockaddr)
                s.close()
                return True
            except OSError:
                continue  # 换下一个地址（v4/v6 都可能失败）
    except OSError:
        pass
    return False


# ============================================================
# 返回结果
# ============================================================

@dataclass
class LoginResult:
    success: bool
    already_online: bool = False
    message: str = ""
    ip: str | None = None          # 实际使用的本机 IP
    raw: dict | None = None        # 服务端原始响应


@dataclass
class LogoutResult:
    success: bool
    message: str = ""
    raw: dict | None = None


# ============================================================
# 高层 API
# ============================================================

def login(username: str, password: str, ip: str | None = None, timeout: float = 10) -> LoginResult:
    """
    完整登录流程。
    - username / password 为空抛 ValueError（调用方先做 UI 校验）
    - ip 可省略: 优先取 challenge.client_ip，其次 detect_ip()，最后 FALLBACK_IP
    - 网络失败不抛异常，返回 success=False 的结果
    """
    if not username or not password:
        raise ValueError("用户名和密码不能为空")

    detected = detect_ip(PORTAL_HOST)
    req_ip = ip or detected or ""

    # Step 1: 获取 challenge（同时拿到服务端视角的 client_ip）
    try:
        chal_resp = get_challenge(username, req_ip, timeout=timeout)
    except Exception as e:
        logger.debug("get_challenge 异常: %s", e)
        return LoginResult(success=False, message="获取 challenge 失败")

    token = chal_resp.get("challenge")
    if not token:
        return LoginResult(success=False, message="服务端未返回 challenge", raw=chal_resp)

    # IP 解析优先级: 调用方指定 > challenge.client_ip > 本机探测 > 旧硬编码兜底
    resolved_ip = ip or chal_resp.get("client_ip") or detected or FALLBACK_IP

    # Step 2-3: 构造并发送认证请求
    try:
        auth_resp = send_auth(username, password, token, resolved_ip, timeout=timeout)
    except Exception as e:
        logger.debug("send_auth 异常: %s", e)
        return LoginResult(success=False, message="认证请求失败", ip=resolved_ip)

    result = _parse_auth_response(auth_resp)
    result.ip = resolved_ip
    return result


def logout(username: str, ip: str | None = None, timeout: float = 10) -> LogoutResult:
    """注销下线。失败不抛异常，返回 success=False 的结果。"""
    if not username:
        raise ValueError("用户名不能为空")

    resolved_ip = ip or detect_ip(PORTAL_HOST) or FALLBACK_IP
    try:
        resp = send_logout(username, resolved_ip, timeout=timeout)
    except Exception as e:
        logger.debug("send_logout 异常: %s", e)
        return LogoutResult(success=False, message="注销失败")

    if resp.get("error") == "ok" or resp.get("ecode") == 0:
        return LogoutResult(success=True, message="注销成功", raw=resp)
    return LogoutResult(success=False, message=str(resp), raw=resp)


def check_online(username: str, ip: str | None = None, timeout: float = 5) -> bool | None:
    """
    探测当前是否在线。

    返回:
        True / False —— 明确判定
        None         —— 探测失败（接口不存在 / 网络异常 / 格式无法解析），
                        调用方自行兜底（如保活时视为"状态未知，维持现状"）

    深澜常见实现: GET /cgi-bin/rad_user_info 返回 key=value 串（online=1;...），
    部分版本返回 JSON，这里两种格式都尝试解析。
    """
    resolved_ip = ip or detect_ip(PORTAL_HOST) or FALLBACK_IP
    qs = urllib.parse.urlencode({"username": username, "ip": resolved_ip})
    url = f"http://{PORTAL_HOST}/cgi-bin/rad_user_info?{qs}"
    logger.debug("check_online: %s", _safe_user(username))
    try:
        body = _raw_get(url, timeout=timeout).strip()
    except Exception as e:
        logger.debug("check_online 探测失败: %s", e)
        return None
    return _parse_online(body)


def _parse_auth_response(resp: dict) -> LoginResult:
    """把 srun_portal 的 login 响应翻译成 LoginResult。"""
    text = json.dumps(resp, ensure_ascii=False).lower()
    error = resp.get("error", resp.get("error_msg", ""))
    code = resp.get("code", resp.get("ecode", None))

    # "已在线" 判定。真实 portal 在账号已在线时返回:
    #   error=ok, ecode=0, suc_msg=ip_already_online_error
    # （全文检索即可，无需单独读 suc_msg）
    already = ("already" in text) or ("已在线" in text)

    if (error == "ok" or code == 0) and "success" in text:
        return LoginResult(success=True, already_online=already, message="认证成功", raw=resp)
    if error == "ok" or code == 0:
        if already:
            return LoginResult(success=True, already_online=True, message="已在线，无需重复登录", raw=resp)
        return LoginResult(success=True, message="响应正常", raw=resp)
    if already:
        return LoginResult(success=False, already_online=True, message="已在线，无需重复登录", raw=resp)
    reason = resp.get("error_msg", resp.get("error", str(resp)))
    return LoginResult(success=False, message=str(reason), raw=resp)


def _parse_online(body: str) -> bool | None:
    """解析 rad_user_info 响应中的 online 字段。格式未知返回 None。"""
    body = body.strip()
    if not body:
        return None

    if body.startswith("{"):
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return None
        if "online" in data:
            return _truthy(data["online"])
        return None

    # key=value;key=value 格式
    fields = {}
    for part in body.split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            fields[k.strip().lower()] = v.strip()
    return _truthy(fields["online"]) if "online" in fields else None


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "online")


# ============================================================
# 用户名 / 域名工具
# ============================================================

def build_username(base: str, domain: str = DOMAIN) -> str:
    """拼接完整登录名。domain 兼容 '@cmcc' / 'cmcc' / '' 三种写法。"""
    base = base.strip()
    if not base:
        return base
    domain = domain.strip()
    if domain and not domain.startswith("@"):
        domain = "@" + domain
    return base + domain


def _parse_username(raw: str) -> tuple[str, str]:
    """解析用户输入: 'abc@cmcc' → ('abc', '@cmcc')；'abc' → ('abc', DOMAIN)。"""
    raw = raw.strip()
    if "@" in raw:
        base, domain = raw.split("@", 1)
        return base.strip(), "@" + domain
    return raw, DOMAIN


# ============================================================
# CLI（回归 / 手动使用，兼容原 srun_login.py 用法）
# ============================================================

def main(argv: list[str] | None = None) -> int:
    """
    用法:
        python auth.py [用户名] [密码] [@域]
        python auth.py --logout [用户名[@域]]
    """
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = list(sys.argv[1:] if argv is None else argv)

    # ---- 注销模式 ----
    if args and args[0] == "--logout":
        if len(args) >= 2:
            raw = args[1]
        else:
            raw = input("用户名: ").strip()
        base, domain = _parse_username(raw)
        full_username = build_username(base, domain)
        print(f"用户名: {full_username}")
        print("注销中...")
        result = logout(full_username)
        if result.success:
            print("✅ 注销成功！")
            return 0
        print(f"❌ 注销失败: {result.message}")
        return 1

    # ---- 登录模式 ----
    if args:
        username_raw = args[0]
    else:
        username_raw = input("用户名: ").strip()

    if len(args) >= 2:
        password = args[1]
    else:
        password = getpass.getpass("密码: ").strip()

    base, parsed_domain = _parse_username(username_raw)
    if len(args) >= 3:  # 命令行显式指定域
        parsed_domain = args[2]
    full_username = build_username(base, parsed_domain)

    if not username_raw or not password:
        print("❌ 用户名和密码不能为空")
        return 1

    print(f"用户名: {full_username}")
    print(f"目标:   {PORTAL_HOST}")
    print(f"AC_ID:  {AC_ID}")
    print()

    result = login(full_username, password)
    if result.ip:
        print(f"IP:     {result.ip}")
    if result.success:
        print("✅ 已在线！" if result.already_online else "✅ 认证成功！")
        return 0
    print(f"❌ 认证失败: {result.message}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
