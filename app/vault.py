"""任务级多角色加密凭据保险库（Authenticated Vault + TOTP + 登录熔断状态）。

安全不变量：
1. 数据库仅存储经认证加密的密文（encrypted_secret），绝不落盘明文密码/Token/Cookie/TOTP 种子；
2. 面向 Planner / Worker 提示词与前端公开 API 仅暴露 credential_id、role_name、auth_kind、
   login_url、target_scope 与健康熔断状态，密码与会话秘密永不进入模型上下文；
3. 同一凭据连续 2 次触发 401/403 认证拒绝时自动熔断 30 分钟，防止锁死客户/SRC 测试账号。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.db.models import to_cst_iso
from app.db.session import DB_PATH

BREAKER_FAILURE_THRESHOLD = 2
BREAKER_COOLDOWN_SECONDS = 30 * 60
VALID_AUTH_KINDS = ("cookie", "bearer", "basic", "form", "json")


def _vault_key_bytes() -> bytes:
    env_key = os.environ.get("RIDDLE_VAULT_KEY", "").strip()
    if env_key:
        return hashlib.sha256(env_key.encode("utf-8")).digest()

    key_file = Path(DB_PATH).resolve().parent / ".vault_key"
    if key_file.is_file():
        raw = key_file.read_text(encoding="utf-8").strip()
        if raw:
            return hashlib.sha256(raw.encode("utf-8")).digest()

    key_file.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_urlsafe(32)
    key_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return hashlib.sha256(generated.encode("utf-8")).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


_VAULT_V2_AAD = b"riddle-vault-v2"


def _derive_v2_aes_key(master: bytes) -> bytes:
    return hmac.new(master, b"riddle-vault-aes256gcm-v2", hashlib.sha256).digest()


def _encrypt_v1_legacy(payload: dict[str, Any]) -> str:
    """旧版 v1 加密（仅用于兼容回测；新写入统一使用 v2 AES-256-GCM）。"""
    master = _vault_key_bytes()
    enc_key = hmac.new(master, b"riddle-vault-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"riddle-vault-mac-v1", hashlib.sha256).digest()

    plaintext = json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    nonce = secrets.token_bytes(16)
    stream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, b"v1|" + nonce + ciphertext, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(nonce + tag + ciphertext).decode("ascii")
    return f"v1:{token}"


def encrypt_secret_payload(payload: dict[str, Any]) -> str:
    """对凭据敏感字典执行标准 AES-256-GCM 认证加密（v2 格式）。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _derive_v2_aes_key(_vault_key_bytes())
    plaintext = json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    nonce = secrets.token_bytes(12)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext, _VAULT_V2_AAD)
    token = base64.urlsafe_b64encode(nonce + ct_and_tag).decode("ascii")
    return f"v2:{token}"


def decrypt_secret_payload(ciphertext_token: str) -> dict[str, Any]:
    """解密并校验凭据密文（支持 v2 AES-256-GCM 与旧版 v1 向下兼容）；篡改或密钥不匹配时抛 ValueError。"""
    raw = (ciphertext_token or "").strip()
    if not raw:
        return {}
    if raw.startswith("v2:"):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        blob = base64.urlsafe_b64decode(raw[3:].encode("ascii"))
        if len(blob) < 28:
            raise ValueError("凭据密文长度损坏")
        nonce, ct_and_tag = blob[:12], blob[12:]
        key = _derive_v2_aes_key(_vault_key_bytes())
        try:
            plaintext = AESGCM(key).decrypt(nonce, ct_and_tag, _VAULT_V2_AAD)
        except InvalidTag as exc:
            raise ValueError("凭据密文完整性校验失败（密钥变更或数据损坏）") from exc
        parsed = json.loads(plaintext.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    if not raw.startswith("v1:"):
        raise ValueError("不支持的凭据密文版本")
    blob = base64.urlsafe_b64decode(raw[3:].encode("ascii"))
    if len(blob) < 48:
        raise ValueError("凭据密文长度损坏")
    nonce, tag, ciphertext = blob[:16], blob[16:48], blob[48:]

    master = _vault_key_bytes()
    enc_key = hmac.new(master, b"riddle-vault-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"riddle-vault-mac-v1", hashlib.sha256).digest()
    expected_tag = hmac.new(mac_key, b"v1|" + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("凭据密文完整性校验失败（密钥变更或数据损坏）")

    stream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    parsed = json.loads(plaintext.decode("utf-8"))
    return parsed if isinstance(parsed, dict) else {}


def generate_totp(secret: str, *, timestamp: float | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 纯标准库 TOTP 动态口令生成（支持空格/连字符清洗与自动补齐 padding）。"""
    cleaned = "".join(ch for ch in (secret or "").strip().upper() if ch.isalnum())
    if not cleaned:
        raise ValueError("TOTP 密钥为空")
    pad_len = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad_len), casefold=True)
    ts = int(time.time() if timestamp is None else timestamp)
    counter = struct.pack(">Q", ts // max(1, int(step)))
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def is_breaker_open(cred: Any, now: datetime | None = None) -> bool:
    until = getattr(cred, "breaker_until", None)
    if until is None:
        return False
    cur = now or datetime.now(timezone.utc)
    if until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return until > cur


def trip_or_record_auth_result(cred: Any, *, ok: bool, status_code: int = 0, error: str = "") -> None:
    """根据登录响应更新凭据健康状态与 401/403 连续失败熔断器。"""
    now = datetime.now(timezone.utc)
    if ok:
        cred.breaker_failures = 0
        cred.breaker_until = None
        cred.last_status = "active"
        cred.last_error = ""
        return

    cred.last_error = (error or f"HTTP {status_code}")[:300]
    if status_code in (401, 403) or "密码错误" in error or "unauthorized" in error.lower():
        cred.breaker_failures = int(cred.breaker_failures or 0) + 1
        if cred.breaker_failures >= BREAKER_FAILURE_THRESHOLD:
            cred.breaker_until = now + timedelta(seconds=BREAKER_COOLDOWN_SECONDS)
            cred.last_status = "circuit_open"
        else:
            cred.last_status = "auth_failed"
    else:
        cred.last_status = "error"


def scope_matches_url(target_scope: str, url_or_host: str) -> bool:
    """校验预置凭据是否允许用于指定目标，防止模型将预置凭据发往非授权第三方站点。"""
    scope = (target_scope or "*").strip().lower()
    if not scope or scope == "*":
        return True
    from app.fusion.scope_guard import normalize_host

    host = normalize_host(url_or_host)
    if not host:
        return False
    for raw_item in scope.replace(",", " ").split():
        pat = raw_item.strip().lstrip("*.")
        if not pat:
            continue
        pat_host = normalize_host(pat) or pat
        if host == pat_host or host.endswith("." + pat_host):
            return True
    return False


def public_credential_dto(cred: Any) -> dict[str, Any]:
    breaker_open = is_breaker_open(cred)
    has_totp = False
    try:
        dec = decrypt_secret_payload(cred.encrypted_secret)
        has_totp = bool(str(dec.get("totp_secret") or "").strip())
    except Exception:
        has_totp = False
    return {
        "id": cred.id,
        "task_id": cred.task_id,
        "role_name": cred.role_name,
        "auth_kind": cred.auth_kind,
        "login_url": cred.login_url or "",
        "target_scope": cred.target_scope or "*",
        "username": cred.username or "",
        "secret_set": bool(cred.encrypted_secret),
        "totp_configured": has_totp,
        "breaker_open": breaker_open,
        "breaker_failures": int(cred.breaker_failures or 0),
        "breaker_until": to_cst_iso(cred.breaker_until),
        "last_status": "circuit_open" if breaker_open else (cred.last_status or "ready"),
        "last_error": cred.last_error or "",
        "note": cred.note or "",
        "created_at": to_cst_iso(cred.created_at),
        "updated_at": to_cst_iso(cred.updated_at),
    }


def render_credentials_prompt_block(creds: list[Any]) -> str:
    """向 Planner / Worker 渲染脱敏凭据池索引（零秘密明文）。"""
    if not creds:
        return ""
    lines = [
        "【任务级多角色凭据保险库（零明文模式）】",
        "已预置以下测试身份（密码/Token/Cookie 已由平台加密托管，不在提示词中暴露）：",
    ]
    for c in creds:
        state = "⛔熔断冷却中" if is_breaker_open(c) else f"✅可用({c.last_status or 'ready'})"
        lines.append(
            f"- credential_id=`{c.id}` | role=`{c.role_name}` | 认证方式={c.auth_kind} "
            f"| 适用范围={c.target_scope or '*'} | 登录入口={c.login_url or '(直接会话态)'} | 状态={state}"
        )
    lines.append(
        "使用方式：先调用 `session_login(credential_id=..., session_role=角色名)` 建立命名会话，"
        "随后可通过 `http_request(..., session_role=角色名)` 发起带身份请求，"
        "或直接调用 `diff_http_responses(url=..., role_a='user_a', role_b='user_b')` 做双账号越权差分实证。"
    )
    return "\n".join(lines)


class _SyncCredRecord:
    """轻量同步凭据对象，供工作线程在不跨事件循环的情况下复用熔断与校验函数。"""

    def __init__(self, row: dict[str, Any]):
        self.id: str = str(row.get("id") or "")
        self.task_id: str = str(row.get("task_id") or "")
        self.role_name: str = str(row.get("role_name") or "default")
        self.auth_kind: str = str(row.get("auth_kind") or "cookie")
        self.login_url: str = str(row.get("login_url") or "")
        self.target_scope: str = str(row.get("target_scope") or "*")
        self.username: str = str(row.get("username") or "")
        self.encrypted_secret: str = str(row.get("encrypted_secret") or "")
        self.breaker_failures: int = int(row.get("breaker_failures") or 0)
        raw_until = row.get("breaker_until")
        if isinstance(raw_until, datetime):
            self.breaker_until: datetime | None = raw_until
        elif isinstance(raw_until, str) and raw_until.strip():
            try:
                self.breaker_until = datetime.fromisoformat(raw_until.replace("Z", "+00:00"))
            except ValueError:
                self.breaker_until = None
        else:
            self.breaker_until = None
        self.last_status: str = str(row.get("last_status") or "ready")
        self.last_error: str = str(row.get("last_error") or "")


def load_credential_sync(credential_id: str, task_id: str = "", db_path: str | Path | None = None) -> _SyncCredRecord | None:
    """工作线程安全读取单条加密凭据记录（校验 task_id 防止跨任务越权借用）。"""
    import sqlite3

    cid = (credential_id or "").strip()
    if not cid:
        return None
    target_db = str(db_path or DB_PATH)
    try:
        conn = _gateway_connect(target_db, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            if task_id:
                row = conn.execute(
                    "SELECT * FROM task_credentials WHERE id = ? AND task_id = ?",
                    (cid, task_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM task_credentials WHERE id = ?",
                    (cid,),
                ).fetchone()
            return _SyncCredRecord(dict(row)) if row else None
        finally:
            conn.close()
    except Exception:
        return None


def record_credential_auth_sync(
    cred: _SyncCredRecord,
    *,
    ok: bool,
    status_code: int = 0,
    error: str = "",
    db_path: str | Path | None = None,
) -> None:
    """工作线程将登录结果与熔断状态原子写回 SQLite。"""
    import sqlite3

    trip_or_record_auth_result(cred, ok=ok, status_code=status_code, error=error)
    target_db = str(db_path or DB_PATH)
    until_str = cred.breaker_until.isoformat() if cred.breaker_until else None
    now_str = datetime.now(timezone.utc).isoformat()
    try:
        conn = _gateway_connect(target_db, timeout=5.0)
        try:
            conn.execute(
                """
                UPDATE task_credentials
                   SET breaker_failures = ?,
                       breaker_until = ?,
                       last_status = ?,
                       last_error = ?,
                       updated_at = ?
                 WHERE id = ?
                """,
                (
                    int(cred.breaker_failures or 0),
                    until_str,
                    cred.last_status,
                    cred.last_error,
                    now_str,
                    cred.id,
                ),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def verify_totp(secret: str, code: str, *, timestamp: float | None = None, step: int = 30, digits: int = 6, window: int = 1) -> bool:
    """校验 6 位 TOTP 验证码（允许前后 window 个时间步容差）。"""
    import re as _re

    clean = _re.sub(r"\D", "", str(code or ""))
    if len(clean) != digits:
        return False
    now = float(timestamp if timestamp is not None else time.time())
    for off in range(-int(window), int(window) + 1):
        try:
            cand = generate_totp(secret, timestamp=now + off * step, step=step, digits=digits)
            if hmac.compare_digest(cand, clean):
                return True
        except Exception:
            continue
    return False
