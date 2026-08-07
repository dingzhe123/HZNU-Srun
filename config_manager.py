#!/usr/bin/env python3
"""
配置管理 — 凭据（keyring / Windows 凭据管理器）+ 非机密 JSON 配置。

凭据（密钥）:
    keyring service = "HZNU-Srun"，以学号为键存密码 → Windows 凭据管理器。
    应用代码不接触明文密码。

非机密配置（JSON，%LOCALAPPDATA%\\HZNU-Srun\\config.json）:
    username / plan / auto_login / auto_start / save_password /
    cooldown_base / cooldown_max / keepalive_interval / first_run_done

load()/save() 可传 path 覆盖，便于测试使用临时目录。
"""

import json
import logging
import os
import threading
from pathlib import Path

from auth import build_username

logger = logging.getLogger(__name__)

# 模块级锁：多线程读改写 config.json 时互斥
_cfg_lock = threading.RLock()

try:
    import keyring
    import keyring.errors
    KEYRING_AVAILABLE = True
except ImportError:  # pragma: no cover - 仅当 keyring 未安装时
    keyring = None
    KEYRING_AVAILABLE = False

SERVICE_NAME = "HZNU-Srun"

# 配置目录/文件（可用环境变量覆盖，测试用）
CONFIG_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "HZNU-Srun"
CONFIG_FILE = CONFIG_DIR / "config.json"

# 套餐（plan）→ 域名后缀。无线网（统一认证）用「无」。
PLAN_DOMAINS = {
    "cmcc": "@cmcc",
    "cuc": "@cuc",
    "ctc": "@ctc",
    "无": "",
}
DEFAULT_PLAN = "cmcc"  # 部署目标 = 宿舍宽带

DEFAULTS = {
    "username": "",              # 学号（不含运营商后缀）
    "plan": DEFAULT_PLAN,
    "auto_login": True,          # 启动后自动登录
    "auto_start": True,          # 开机自启（托盘可关）
    "save_password": True,       # 是否把密码存进凭据管理器
    "cooldown_base": 10,         # 登录失败后首次退避（秒）
    "cooldown_max": 300,         # 退避封顶（秒）
    "keepalive_interval": 1800,  # 保活检查间隔（秒，30min）
    "first_run_done": False,     # 是否已完成首次配置引导
}


# ============================================================
# JSON 配置
# ============================================================

def config_file() -> Path:
    return CONFIG_FILE


def load(path: Path | None = None) -> dict:
    """读配置，缺失字段用默认值补齐。文件损坏/不存在时退回默认。"""
    with _cfg_lock:
        cfg = dict(DEFAULTS)
        p = path or CONFIG_FILE
        if p.exists():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    cfg.update({k: v for k, v in data.items() if k in DEFAULTS})
                else:
                    logger.warning("配置格式错误（非 JSON 对象），使用默认: %s", p)
            except (OSError, json.JSONDecodeError) as e:
                logger.warning("配置读取失败，使用默认: %s", e)
        return cfg


def save(cfg: dict, path: Path | None = None) -> None:
    """写配置，自动建目录；先写临时文件再原子替换，避免半截文件。"""
    with _cfg_lock:
        p = path or CONFIG_FILE
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(p)


# ============================================================
# 套餐 / 完整用户名
# ============================================================

def domain_for_plan(plan: str) -> str:
    """套餐 → 域名后缀。未知套餐回退默认（cmcc）。"""
    return PLAN_DOMAINS.get(plan, PLAN_DOMAINS[DEFAULT_PLAN])


def full_username(cfg: dict | None = None) -> str:
    """学号 + 套餐后缀 → 完整登录名（如 2023210222057@cmcc）。"""
    cfg = cfg if cfg is not None else load()
    return build_username(cfg.get("username", ""), domain_for_plan(cfg.get("plan", DEFAULT_PLAN)))


# ============================================================
# 凭据（keyring / Windows 凭据管理器）
# ============================================================

def _require_keyring() -> None:
    if not KEYRING_AVAILABLE:
        raise RuntimeError("keyring 不可用，无法安全存储密码（pip install keyring）")


def set_password(username: str, password: str) -> None:
    """把密码存入凭据管理器（以学号为键）。"""
    _require_keyring()
    if not username or not password:
        raise ValueError("学号和密码不能为空")
    keyring.set_password(SERVICE_NAME, username, password)


def get_password(username: str) -> str | None:
    """从凭据管理器读密码；未存或不可用返回 None。"""
    if not KEYRING_AVAILABLE or not username:
        return None
    try:
        return keyring.get_password(SERVICE_NAME, username)
    except Exception as e:
        logger.warning("读取凭据失败: %s", e)
        return None


def clear_password(username: str) -> None:
    """删除凭据；不存在则静默忽略。"""
    if not KEYRING_AVAILABLE or not username:
        return
    try:
        keyring.delete_password(SERVICE_NAME, username)
    except keyring.errors.PasswordDeleteError:
        pass
    except Exception as e:
        logger.warning("删除凭据失败: %s", e)


def get_credentials(cfg: dict | None = None) -> tuple[str, str] | None:
    """返回 (学号, 密码)；未配置学号或未存密码返回 None。"""
    cfg = cfg if cfg is not None else load()
    username = cfg.get("username", "")
    password = get_password(username)
    if not username or not password:
        return None
    return username, password
