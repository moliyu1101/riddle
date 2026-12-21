"""原生 C2 加密信道：植入体密钥、HMAC 注册审批、AES-256-GCM 信封、Payload 静态自检。

边界：
- 每个植入体拥有独立 32 字节对称密钥，保险库认证加密落库（不回显）；
- 植入体注册帧必须携带正确 HMAC（implant_id|nonce），注册后进入 pending_approval，
  经人工审批（approve_implant）后才允许打开后续加密信封；
- 信封使用 AES-256-GCM（12 字节随机 nonce + AAD），篡改即解密失败；
- Payload 静态自检拦截明显的破坏性载荷模板。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

_AAD_DEFAULT = "riddle-c2-v1"
_DANGEROUS_PAYLOAD_PATTERNS = (
    (re.compile(r"rm\s+-rf\s+/\s*(?:$|[;&|])", re.I), "包含 rm -rf / 破坏性删除"),
    (re.compile(r"\bmkfs\b", re.I), "包含 mkfs 格式化命令"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\}", re.I), "包含 fork 炸弹"),
    (re.compile(r"\bformat\s+[a-z]:", re.I), "包含磁盘格式化命令"),
    (re.compile(r"\bshutdown\b", re.I), "包含关机命令"),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(str(text or "").encode("ascii"))


def _db_path(db_path: str | None = None) -> str:
    if db_path:
        return str(db_path)
    try:
        from app.db import session as _session

        return str(getattr(_session, "DB_PATH", "") or "")
    except Exception:
        return ""


_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS c2_implants (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    listener_id TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'created',
    nonce_last TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    registered_at TEXT NOT NULL DEFAULT '',
    approved_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
)
"""


def _conn(db_path: str | None = None):
    path = _db_path(db_path)
    if not path:
        return None
    try:
        conn = _gateway_connect(path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute(_CREATE_SQL)
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(c2_implants)").fetchall()}
        if "last_seen_at" not in cols:
            try:
                conn.execute("ALTER TABLE c2_implants ADD COLUMN last_seen_at TEXT NOT NULL DEFAULT ''")
            except Exception:
                pass
        if "online" not in cols:
            try:
                conn.execute("ALTER TABLE c2_implants ADD COLUMN online INTEGER NOT NULL DEFAULT 0")
            except Exception:
                pass
        conn.execute(_BEACON_SQL)
        return conn
    except Exception:
        return None


def _row_dto(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"], "task_id": row["task_id"] or "", "listener_id": row["listener_id"] or "",
        "note": row["note"] or "", "status": row["status"] or "created",
        "secret_set": bool(row["secret_enc"]),
        "nonce_last": row["nonce_last"] or "",
        "created_at": row["created_at"] or "", "registered_at": row["registered_at"] or "",
        "approved_at": row["approved_at"] or "", "updated_at": row["updated_at"] or "",
    }


def _load_row(implant_id: str, db_path: str | None = None):
    conn = _conn(db_path)
    if conn is None:
        return None
    try:
        return conn.execute("SELECT * FROM c2_implants WHERE id = ?", (implant_id,)).fetchone()
    finally:
        conn.close()


def _row_secret(row: Any) -> str:
    try:
        from app.vault import decrypt_secret_payload

        return str(decrypt_secret_payload(str(row["secret_enc"] or "")).get("secret") or "")
    except Exception:
        return ""


def sign_registration(secret_b64: str, implant_id: str, nonce: str) -> str:
    key = _b64d(secret_b64)
    msg = f"{implant_id}|{nonce}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def seal_envelope(secret_b64: str, payload: dict[str, Any], *, aad: str = _AAD_DEFAULT) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _b64d(secret_b64)
    nonce = os.urandom(12)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, raw, aad.encode("utf-8"))
    return {"v": 1, "aad": aad, "nonce": _b64e(nonce), "ciphertext": _b64e(ct)}


def open_envelope(secret_b64: str, envelope: dict[str, Any]) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = _b64d(secret_b64)
    aad = str(envelope.get("aad") or _AAD_DEFAULT).encode("utf-8")
    raw = AESGCM(key).decrypt(_b64d(str(envelope["nonce"])), _b64d(str(envelope["ciphertext"])), aad)
    return json.loads(raw.decode("utf-8"))


def create_implant(
    *, task_id: str = "", listener_id: str = "", note: str = "", db_path: str | None = None
) -> dict[str, Any]:
    """创建植入体记录并返回一次性密钥（仅本次返回明文，落库为密文）。"""
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    implant_id = uuid.uuid4().hex[:12]
    secret_b64 = _b64e(secrets.token_bytes(32))
    try:
        from app.vault import encrypt_secret_payload

        secret_enc = encrypt_secret_payload({"secret": secret_b64})
    except Exception as exc:  # noqa: BLE001
        conn.close()
        return {"ok": False, "error": f"密钥加密失败: {exc}"}
    now = _now_iso()
    try:
        conn.execute(
            "INSERT INTO c2_implants (id, task_id, listener_id, note, secret_enc, status, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, 'created', ?, ?)",
            (implant_id, str(task_id or ""), str(listener_id or ""), str(note or "")[:300], secret_enc, now, now),
        )
        conn.commit()
        return {
            "ok": True, "implant_id": implant_id, "secret": secret_b64,
            "registration_hint": (
                f"植入体发送 register 帧 {{'type':'register','implant_id':'{implant_id}','nonce':'<随机>'}}，"
                "附加 sig=HMAC-SHA256(secret, implant_id|nonce)；经 /api/p4/c2/implants/{id}/verify 与 /approve 后生效。"
            ),
        }
    finally:
        conn.close()


def list_implants(*, task_id: str = "", limit: int = 50, db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _conn(db_path)
    if conn is None:
        return []
    try:
        if task_id:
            rows = conn.execute(
                "SELECT * FROM c2_implants WHERE task_id = ? ORDER BY created_at DESC LIMIT ?",
                (task_id, max(1, min(int(limit or 50), 200))),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM c2_implants ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit or 50), 200)),),
            ).fetchall()
        return [_row_dto(r) for r in rows]
    finally:
        conn.close()


def verify_registration(implant_id: str, nonce: str, sig: str, *, db_path: str | None = None) -> dict[str, Any]:
    """校验植入体注册 HMAC；通过后状态置为 pending_approval（等待人工审批）。"""
    row = _load_row(implant_id, db_path)
    if row is None:
        return {"ok": False, "error": "植入体不存在"}
    secret = _row_secret(row)
    if not secret:
        return {"ok": False, "error": "植入体密钥不可用"}
    expected = sign_registration(secret, implant_id, str(nonce or ""))
    if not hmac.compare_digest(expected, str(sig or "").strip().lower()):
        return {"ok": False, "error": "HMAC 注册校验失败"}
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    now = _now_iso()
    try:
        conn.execute(
            "UPDATE c2_implants SET status = 'pending_approval', nonce_last = ?, registered_at = ?, updated_at = ?"
            " WHERE id = ?",
            (str(nonce or "")[:128], now, now, implant_id),
        )
        conn.commit()
        return {"ok": True, "implant_id": implant_id, "status": "pending_approval"}
    finally:
        conn.close()


def approve_implant(implant_id: str, approved: bool = True, *, db_path: str | None = None) -> dict[str, Any]:
    row = _load_row(implant_id, db_path)
    if row is None:
        return {"ok": False, "error": "植入体不存在"}
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    try:
        status = "approved" if approved else "rejected"
        conn.execute(
            "UPDATE c2_implants SET status = ?, approved_at = ?, updated_at = ? WHERE id = ?",
            (status, _now_iso() if approved else "", _now_iso(), implant_id),
        )
        conn.commit()
        return {"ok": True, "implant_id": implant_id, "status": status}
    finally:
        conn.close()


def seal_frame(implant_id: str, payload: dict[str, Any], *, db_path: str | None = None) -> dict[str, Any]:
    row = _load_row(implant_id, db_path)
    if row is None:
        return {"ok": False, "error": "植入体不存在"}
    secret = _row_secret(row)
    if not secret:
        return {"ok": False, "error": "植入体密钥不可用"}
    return {"ok": True, "envelope": seal_envelope(secret, payload)}


def open_frame(implant_id: str, envelope: dict[str, Any], *, db_path: str | None = None) -> dict[str, Any]:
    """打开植入体加密信封：必须已审批，且 AES-GCM 校验通过。"""
    row = _load_row(implant_id, db_path)
    if row is None:
        return {"ok": False, "error": "植入体不存在"}
    if str(row["status"]) != "approved":
        return {"ok": False, "error": f"植入体未审批（当前状态：{row['status']}）", "approval_required": True}
    secret = _row_secret(row)
    if not secret:
        return {"ok": False, "error": "植入体密钥不可用"}
    try:
        payload = open_envelope(secret, envelope)
        return {"ok": True, "implant_id": implant_id, "payload": payload}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"信封解密/校验失败: {type(exc).__name__}"}


def validate_payload_static(kind: str, payload: str, host: str = "", port: int | str = 0) -> dict[str, Any]:
    """Payload 静态自检：模板要素与危险模式检查。"""
    text = str(payload or "")
    checks: list[str] = []
    warnings: list[str] = []
    ok = True
    if len(text.strip()) < 12:
        ok = False
        warnings.append("载荷过短，可能不完整")
    else:
        checks.append("长度合法")
    if host and str(host) not in text:
        ok = False
        warnings.append(f"载荷中未包含目标 host {host}")
    elif host:
        checks.append("包含回调 host")
    if port and str(port) not in text:
        ok = False
        warnings.append(f"载荷中未包含端口 {port}")
    elif port:
        checks.append("包含回调端口")
    if "\n" in text or "\r" in text:
        warnings.append("载荷包含换行符，嵌入脚本/命令时需注意转义")
    for pat, msg in _DANGEROUS_PAYLOAD_PATTERNS:
        if pat.search(text):
            ok = False
            warnings.append(msg)
    if ok and not any("破坏性" in w for w in warnings):
        checks.append("未命中破坏性载荷特征")
    return {"ok": ok, "kind": str(kind or ""), "checks": checks, "warnings": warnings}


_BEACON_SQL = """
CREATE TABLE IF NOT EXISTS c2_beacon_tasks (
    id TEXT PRIMARY KEY,
    implant_id TEXT NOT NULL DEFAULT '',
    command TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    output TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    delivered_at TEXT NOT NULL DEFAULT '',
    completed_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
)
"""


def sign_action(secret_b64: str, implant_id: str, nonce: str, action: str) -> str:
    """beacon 动作 HMAC 签名：action|implant_id|nonce。"""
    key = _b64d(secret_b64)
    msg = f"{str(action)}|{implant_id}|{str(nonce or '')}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _verify_action(row: Any, nonce: str, sig: str, action: str) -> tuple[bool, str]:
    secret = _row_secret(row)
    if not secret:
        return False, "植入体密钥不可用"
    expected = sign_action(secret, str(row["id"]), nonce, action)
    if not hmac.compare_digest(expected, str(sig or "").strip().lower()):
        return False, "HMAC 校验失败"
    return True, secret


def enqueue_beacon_task(implant_id: str, command: str, *, db_path: str | None = None) -> dict[str, Any]:
    cmd = str(command or "").strip()
    if not cmd:
        return {"ok": False, "error": "command 不能为空"}
    if _load_row(implant_id, db_path) is None:
        return {"ok": False, "error": "植入体不存在"}
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    tid = uuid.uuid4().hex[:16]
    now = _now_iso()
    try:
        conn.execute(
            "INSERT INTO c2_beacon_tasks (id, implant_id, command, status, created_at, updated_at)"
            " VALUES (?, ?, ?, 'pending', ?, ?)",
            (tid, implant_id, cmd[:2000], now, now),
        )
        conn.commit()
        return {"ok": True, "task_id": tid, "implant_id": implant_id, "status": "pending"}
    finally:
        conn.close()


def list_beacon_tasks(implant_id: str = "", *, limit: int = 50, db_path: str | None = None) -> list[dict[str, Any]]:
    conn = _conn(db_path)
    if conn is None:
        return []
    try:
        if implant_id:
            rows = conn.execute(
                "SELECT * FROM c2_beacon_tasks WHERE implant_id = ? ORDER BY created_at DESC LIMIT ?",
                (implant_id, max(1, min(int(limit or 50), 200))),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM c2_beacon_tasks ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit or 50), 200)),),
            ).fetchall()
        return [
            {"id": r["id"], "implant_id": r["implant_id"], "command": r["command"], "status": r["status"],
             "output": r["output"] or "", "created_at": r["created_at"] or "",
             "delivered_at": r["delivered_at"] or "", "completed_at": r["completed_at"] or "",
             "updated_at": r["updated_at"] or ""}
            for r in rows
        ]
    finally:
        conn.close()


def beacon_poll(implant_id: str, nonce: str, sig: str, *, db_path: str | None = None) -> dict[str, Any]:
    """植入体轮询：未审批返回空任务表；审批后拉取下发的加密任务信封并刷新心跳。"""
    row = _load_row(implant_id, db_path)
    if row is None:
        return {"ok": False, "error": "植入体不存在"}
    ok, secret_or_err = _verify_action(row, nonce, sig, "poll")
    if not ok:
        return {"ok": False, "error": secret_or_err}
    secret = secret_or_err
    if str(row["status"]) != "approved":
        return {"ok": True, "status": str(row["status"]), "tasks": [], "count": 0, "approval_required": True}
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    now = _now_iso()
    try:
        conn.execute(
            "UPDATE c2_implants SET last_seen_at = ?, online = 1, updated_at = ? WHERE id = ?",
            (now, now, implant_id),
        )
        rows = conn.execute(
            "SELECT id, command FROM c2_beacon_tasks WHERE implant_id = ? AND status = 'pending'"
            " ORDER BY created_at ASC LIMIT 10",
            (implant_id,),
        ).fetchall()
        envelopes: list[dict[str, Any]] = []
        for r in rows:
            try:
                env = seal_envelope(secret, {"task_id": r["id"], "command": r["command"]})
            except Exception:
                continue
            envelopes.append(env)
            conn.execute(
                "UPDATE c2_beacon_tasks SET status = 'sent', delivered_at = ?, updated_at = ? WHERE id = ?",
                (now, now, r["id"]),
            )
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "status": "approved", "tasks": envelopes, "count": len(envelopes), "heartbeat": now}


def beacon_report(
    implant_id: str, nonce: str, sig: str, task_id: str, envelope: dict[str, Any], *,
    db_path: str | None = None,
) -> dict[str, Any]:
    """植入体回传任务结果：校验 HMAC 与 AES-GCM 信封后落库任务输出。"""
    row = _load_row(implant_id, db_path)
    if row is None:
        return {"ok": False, "error": "植入体不存在"}
    ok, secret_or_err = _verify_action(row, nonce, sig, "report")
    if not ok:
        return {"ok": False, "error": secret_or_err}
    secret = secret_or_err
    if str(row["status"]) != "approved":
        return {"ok": False, "error": "植入体未审批", "approval_required": True}
    try:
        payload = open_envelope(secret, envelope)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"结果信封解密失败: {type(exc).__name__}"}
    output = str((payload or {}).get("output") or "")[:4000]
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    now = _now_iso()
    try:
        cur = conn.execute(
            "UPDATE c2_beacon_tasks SET status = 'done', output = ?, completed_at = ?, updated_at = ?"
            " WHERE id = ? AND implant_id = ?",
            (output, now, now, str(task_id or ""), implant_id),
        )
        conn.execute(
            "UPDATE c2_implants SET last_seen_at = ?, online = 1, updated_at = ? WHERE id = ?",
            (now, now, implant_id),
        )
        conn.commit()
        if cur.rowcount <= 0:
            return {"ok": False, "error": "任务不存在或不属于该植入体"}
        return {"ok": True, "task_id": task_id, "status": "done", "output_bytes": len(output)}
    finally:
        conn.close()


def beacon_sweep(
    implant_id: str = "", *, implant_timeout_sec: float = 120.0, task_timeout_sec: float = 120.0,
    now: datetime | None = None, db_path: str | None = None,
) -> dict[str, Any]:
    """心跳过期置离线；超时未回执的 sent 任务置 failed。"""
    conn = _conn(db_path)
    if conn is None:
        return {"ok": False, "error": "数据库不可用"}
    now_dt = now or datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    imp_cutoff = (now_dt - timedelta(seconds=max(1.0, float(implant_timeout_sec)))).isoformat()
    task_cutoff = (now_dt - timedelta(seconds=max(1.0, float(task_timeout_sec)))).isoformat()
    try:
        params: list[Any] = [imp_cutoff]
        imp_where = "online = 1 AND last_seen_at != '' AND last_seen_at < ?"
        if implant_id:
            imp_where += " AND id = ?"
            params.append(implant_id)
        cur1 = conn.execute(f"UPDATE c2_implants SET online = 0, updated_at = ? WHERE {imp_where}", [now_iso, *params])
        tparams: list[Any] = [task_cutoff]
        task_where = "status = 'sent' AND delivered_at != '' AND delivered_at < ?"
        if implant_id:
            task_where += " AND implant_id = ?"
            tparams.append(implant_id)
        cur2 = conn.execute(f"UPDATE c2_beacon_tasks SET status = 'failed', updated_at = ? WHERE {task_where}", [now_iso, *tparams])
        conn.commit()
        return {
            "ok": True, "implants_offline": int(cur1.rowcount or 0),
            "tasks_failed": int(cur2.rowcount or 0), "at": now_iso,
        }
    finally:
        conn.close()
