#!/usr/bin/env python3
"""
深澜 (Srun) 校园网认证脚本 — 宿舍有线版
协议版本: SRunCGIAuthIntfSvr V1.18

用法:
    python srun_login.py [用户名] [密码]

默认使用 HTML 页面中提取的配置，也可通过命令行参数覆盖。
"""

import hashlib
import hmac
import json
import struct
import sys
import base64
import urllib.request
import urllib.parse

# ============================================================
# 配置 — 从 HTML 页面 CONFIG 和实际抓包提取
# ============================================================

PORTAL_HOST = "172.31.1.30"
AC_ID = "17"                     # URL 参数 ac_id
IP = "172.28.1.28"               # 你的内网 IP，如变化请更新
DOMAIN = ""                       # 运营商后缀，如 @cmcc, @cuc, @ctc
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
# 工具函数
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
# 网络请求
# ============================================================

def http_get(url: str, jsonp_callback: str = "cb") -> dict:
    """
    HTTP GET，自动附加 JSONP callback 参数，返回解析后的 JSON。
    深澜服务端要求 callback 参数才返回完整 challenge 数据。
    """
    # 追加 callback 参数
    sep = "&" if "?" in url else "?"
    full_url = f"{url}{sep}callback={jsonp_callback}"

    req = urllib.request.Request(full_url)
    req.add_header("User-Agent", "Mozilla/5.0")
    req.add_header("Accept", "*/*")

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            # 尝试常见编码
            for encoding in ["utf-8", "gbk", "latin-1"]:
                try:
                    body = raw.decode(encoding)
                    break
                except UnicodeDecodeError:
                    continue
    except urllib.error.HTTPError as e:
        raw = e.read()
        body = raw.decode("utf-8", errors="replace")
    except Exception as e:
        raise Exception(f"网络请求失败: {e}")

    print(f"    [http] {len(raw)} bytes: {body[:200]}")

    # 解析 JSONP: callback({...}) 或 callback(...);
    body = body.strip()
    prefix = f"{jsonp_callback}("
    if body.startswith(prefix):
        # 去掉 callback( 开头和末尾的 ); 或 )
        body = body[len(prefix):]
        if body.endswith(");"):
            body = body[:-2]
        elif body.endswith(")"):
            body = body[:-1]

    if not body:
        raise Exception(f"响应为空，原始内容: {raw[:300]!r}")

    return json.loads(body)


def get_challenge(username: str, ip: str) -> dict:
    """
    Step 1: 获取 challenge (token)
    GET /cgi-bin/get_challenge?username=...&ip=...
    """
    params = urllib.parse.urlencode({
        "username": username,
        "ip": ip,
    })
    url = f"http://{PORTAL_HOST}/cgi-bin/get_challenge?{params}"
    print(f"[*] 获取 challenge...")
    print(f"    GET {url}")
    resp = http_get(url)
    print(f"    <- challenge: {resp.get('challenge', '???')[:32]}...")
    print(f"    <- expire: {resp.get('expire', '?')}, client_ip: {resp.get('client_ip', '?')}")
    return resp


def send_auth(username: str, password: str, token: str, ip: str) -> dict:
    """
    Step 2 & 3: 构造认证参数并发送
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
    # chksum = sha1(
    #   token + username +
    #   token + hmd5 +
    #   token + ac_id +
    #   token + ip +
    #   token + n +
    #   token + type +
    #   token + info_encrypted
    # )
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

    print(f"\n[*] 发送认证请求...")
    print(f"    hmd5: {hmd5[:32]}...")
    print(f"    info: {info_encrypted[:60]}...")
    print(f"    chksum: {chksum}")

    resp = http_get(url)
    return resp


def send_logout(username: str, ip: str) -> dict:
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
    print(f"[*] 发送注销请求...")
    print(f"    GET {url}")
    resp = http_get(url)
    return resp


# ============================================================
# 主流程
# ============================================================

def main():
    # 用法:
    #   登录: python srun_login.py [用户名[@域]] [密码] [@域]
    #   注销: python srun_login.py --logout [用户名[@域]]
    if len(sys.argv) >= 2 and sys.argv[1] == "--logout":
        # 注销模式
        if len(sys.argv) >= 3:
            raw = sys.argv[2]
        else:
            raw = input("用户名: ").strip()
        if "@" in raw:
            username, domain = raw.split("@", 1)
            domain = "@" + domain
        else:
            username = raw
            domain = DOMAIN
        full_username = username + domain
        print(f"用户名: {full_username}")
        print(f"注销中...")
        try:
            resp = send_logout(full_username, IP)
        except Exception as e:
            print(f"❌ 注销失败: {e}")
            sys.exit(1)
        print(f"    {json.dumps(resp, ensure_ascii=False, indent=2)}")
        if resp.get("error") == "ok" or resp.get("ecode") == 0:
            print("✅ 注销成功！")
        else:
            print(f"⚠️  响应: {resp}")
        return

    # 登录模式
    if len(sys.argv) >= 2:
        username = sys.argv[1]
    else:
        username = input("用户名: ").strip()

    if len(sys.argv) >= 3:
        password = sys.argv[2]
    else:
        import getpass
        password = getpass.getpass("密码: ").strip()

    if len(sys.argv) >= 4:
        domain = sys.argv[3]
    else:
        domain = ""

    # 如果用户名已经包含 @，从中拆分出 domain（优先级最高）
    if "@" in username and not domain:
        username, domain = username.split("@", 1)
        domain = "@" + domain

    # 统一 domain 格式
    if domain and not domain.startswith("@"):
        domain = "@" + domain
    if not domain:
        domain = DOMAIN

    if not username or not password:
        print("❌ 用户名和密码不能为空")
        sys.exit(1)

    # 拼接完整用户名（含运营商后缀）
    full_username = username + domain

    print(f"用户名: {full_username}")
    print(f"IP:     {IP}")
    print(f"目标:   {PORTAL_HOST}")
    print(f"AC_ID:  {AC_ID}")
    print()

    # Step 1: 获取 challenge
    try:
        chal_resp = get_challenge(full_username, IP)
    except Exception as e:
        print(f"❌ 获取 challenge 失败: {e}")
        sys.exit(1)

    token = chal_resp.get("challenge")
    if not token:
        print(f"❌ 服务端未返回 challenge: {chal_resp}")
        sys.exit(1)

    # Step 2-3: 构造并发送认证请求
    try:
        auth_resp = send_auth(full_username, password, token, IP)
    except Exception as e:
        print(f"❌ 认证请求失败: {e}")
        sys.exit(1)

    print(f"\n[*] 认证响应:")
    print(f"    {json.dumps(auth_resp, ensure_ascii=False, indent=2)}")

    # 解析结果
    error = auth_resp.get("error", auth_resp.get("error_msg", ""))
    code = auth_resp.get("code", auth_resp.get("ecode", None))
    if (error == "ok" or code == 0) and "success" in str(auth_resp).lower():
        print("\n✅ 认证成功！")
    elif error == "ok" or code == 0:
        print(f"\n⚠️  响应正常，请检查是否已在线: {auth_resp}")
    else:
        reason = auth_resp.get("error_msg", auth_resp.get("error", str(auth_resp)))
        print(f"\n❌ 认证失败: {reason}")


if __name__ == "__main__":
    main()
