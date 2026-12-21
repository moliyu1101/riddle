"""实时告警通知引擎：支持飞书 / 钉钉 / 企业微信 / Telegram / 通用 Webhook。

配置持久化在 ``SystemSettings.defaults["notify"]``（复用单行配置表，免迁移），
通过 ``settings_service.effective_settings()`` 热读取；所有出网 Webhook URL 强制经过
``assert_safe_outbound_url`` SSRF 校验，防止误配或诱导探测内网。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import base64
import json
import hashlib
import hmac
import logging
import os
import sqlite3
import threading
import time
import uuid
import urllib.parse
from datetime import datetime, timezone
from typing import Any

import httpx

from app.tools.netguard import SsrfBlocked, assert_safe_outbound_url

logger = logging.getLogger("riddle.notify")

CHANNELS = ("feishu", "dingtalk", "wecom", "telegram", "email", "webhook")
SEV_RANK = {"低危": 1, "low": 1, "中危": 2, "medium": 2, "高危": 3, "high": 3, "严重": 4, "critical": 4}
_HISTORY_MAX = 50
_LOCK = threading.Lock()
_HISTORY: list[dict[str, Any]] = []


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _mask_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    if len(raw) <= 28:
        return raw[:8] + "••••"
    return f"{raw[:24]}••••{raw[-6:]}"


def _mask_secret(val: str) -> str:
    raw = (val or "").strip()
    if not raw:
        return ""
    if len(raw) <= 8:
        return "••••••••"
    return f"{raw[:4]}••••{raw[-4:]}"


def _default_config() -> dict[str, Any]:
    return {
        "enabled": False,
        "channel": "feishu",
        "webhook_url": "",
        "signing_secret": "",
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "email_host": "",
        "email_port": 465,
        "email_user": "",
        "email_password": "",
        "email_from": "",
        "email_to": "",
        "email_use_ssl": True,
        "console_base_url": "",
        "min_severity": "高危",
        "on_finding_accepted": True,
        "on_intercept_pending": True,
        "on_task_done": True,
    }


def raw_notify_config() -> dict[str, Any]:
    """读取生效的完整通知配置（含真实密钥，仅服务端发送时使用）。"""
    base = _default_config()
    try:
        from app.settings_service import effective_settings

        saved = (effective_settings().get("defaults") or {}).get("notify") or {}
        if isinstance(saved, dict):
            base.update({k: saved[k] for k in base if k in saved})
    except Exception:
        pass
    return base


def public_notify_config() -> dict[str, Any]:
    """返回脱敏后的通知配置供前端展示。"""
    cfg = raw_notify_config()
    return {
        "enabled": bool(cfg.get("enabled")),
        "channel": str(cfg.get("channel") or "feishu"),
        "webhook_url": _mask_url(str(cfg.get("webhook_url") or "")),
        "webhook_url_set": bool(str(cfg.get("webhook_url") or "").strip()),
        "signing_secret": _mask_secret(str(cfg.get("signing_secret") or "")),
        "signing_secret_set": bool(str(cfg.get("signing_secret") or "").strip()),
        "telegram_bot_token": _mask_secret(str(cfg.get("telegram_bot_token") or "")),
        "telegram_bot_token_set": bool(str(cfg.get("telegram_bot_token") or "").strip()),
        "telegram_chat_id": str(cfg.get("telegram_chat_id") or ""),
        "email_host": str(cfg.get("email_host") or ""),
        "email_port": int(cfg.get("email_port") or 465),
        "email_user": str(cfg.get("email_user") or ""),
        "email_password": _mask_secret(str(cfg.get("email_password") or "")),
        "email_password_set": bool(str(cfg.get("email_password") or "").strip()),
        "email_from": str(cfg.get("email_from") or ""),
        "email_to": str(cfg.get("email_to") or ""),
        "email_use_ssl": bool(cfg.get("email_use_ssl", True)),
        "console_base_url": str(cfg.get("console_base_url") or ""),
        "min_severity": str(cfg.get("min_severity") or "高危"),
        "on_finding_accepted": bool(cfg.get("on_finding_accepted", True)),
        "on_intercept_pending": bool(cfg.get("on_intercept_pending", True)),
        "on_task_done": bool(cfg.get("on_task_done", True)),
    }


def merge_notify_patch(incoming: dict[str, Any]) -> dict[str, Any]:
    """合并前端提交的通知配置，空串或脱敏占位保留原密钥。"""
    cur = raw_notify_config()
    out = dict(cur)
    if "enabled" in incoming:
        out["enabled"] = bool(incoming["enabled"])
    if "channel" in incoming and str(incoming["channel"]).strip() in CHANNELS:
        out["channel"] = str(incoming["channel"]).strip()
    if "webhook_url" in incoming:
        val = str(incoming["webhook_url"] or "").strip()
        if val and "••••" not in val:
            out["webhook_url"] = val
        elif incoming.get("clear_webhook_url"):
            out["webhook_url"] = ""
    if "signing_secret" in incoming:
        val = str(incoming["signing_secret"] or "").strip()
        if val and "••••" not in val:
            out["signing_secret"] = val
        elif incoming.get("clear_signing_secret"):
            out["signing_secret"] = ""
    if "telegram_bot_token" in incoming:
        val = str(incoming["telegram_bot_token"] or "").strip()
        if val and "••••" not in val:
            out["telegram_bot_token"] = val
        elif incoming.get("clear_telegram_bot_token"):
            out["telegram_bot_token"] = ""
    if "telegram_chat_id" in incoming:
        out["telegram_chat_id"] = str(incoming["telegram_chat_id"] or "").strip()
    if "console_base_url" in incoming:
        out["console_base_url"] = str(incoming["console_base_url"] or "").strip().rstrip("/")
    for fld in ("email_host", "email_user", "email_from", "email_to"):
        if fld in incoming:
            out[fld] = str(incoming[fld] or "").strip()
    if "email_port" in incoming:
        try:
            out["email_port"] = max(1, min(65535, int(incoming["email_port"] or 465)))
        except (TypeError, ValueError):
            pass
    if "email_use_ssl" in incoming:
        out["email_use_ssl"] = bool(incoming["email_use_ssl"])
    if "email_password" in incoming:
        val = str(incoming["email_password"] or "").strip()
        if val and "••••" not in val:
            out["email_password"] = val
        elif incoming.get("clear_email_password"):
            out["email_password"] = ""
    if "min_severity" in incoming and str(incoming["min_severity"]).strip() in SEV_RANK:
        out["min_severity"] = str(incoming["min_severity"]).strip()
    for flag in ("on_finding_accepted", "on_intercept_pending", "on_task_done"):
        if flag in incoming:
            out[flag] = bool(incoming[flag])
    return out


def severity_meets_threshold(severity: str, min_severity: str) -> bool:
    cur = SEV_RANK.get((severity or "").strip().lower(), SEV_RANK.get((severity or "").strip(), 2))
    floor = SEV_RANK.get((min_severity or "高危").strip().lower(), SEV_RANK.get((min_severity or "高危").strip(), 3))
    return cur >= floor


def build_channel_request(
    channel: str,
    title: str,
    lines: list[str],
    *,
    webhook_url: str = "",
    signing_secret: str = "",
    telegram_bot_token: str = "",
    telegram_chat_id: str = "",
    event_type: str = "alert",
    link_url: str = "",
) -> tuple[str, dict[str, Any]]:
    """按目标渠道构造 (url, json_body)，支持飞书与钉钉机器人 HMAC-SHA256 安全加签。"""
    body_lines = [line for line in lines if line]
    if link_url:
        body_lines.append(f"控制台直达：{link_url}")
    text = f"【知蠹 Riddle】{title}\n" + "\n".join(body_lines)
    sec = (signing_secret or "").strip()

    ch = (channel or "feishu").strip().lower()
    if ch == "feishu":
        payload: dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "header": {"title": {"tag": "plain_text", "content": f"知蠹 Riddle · {title}"}, "template": "blue"},
                "elements": [{"tag": "markdown", "content": "\n".join(body_lines)}],
            },
        }
        if sec:
            ts_sec = str(int(time.time()))
            str_to_sign = f"{ts_sec}\n{sec}".encode("utf-8")
            sign = base64.b64encode(hmac.new(str_to_sign, digestmod=hashlib.sha256).digest()).decode("ascii")
            payload["timestamp"] = ts_sec
            payload["sign"] = sign
        return webhook_url, payload
    if ch == "dingtalk":
        target_url = webhook_url
        if sec and target_url:
            ts_ms = str(int(time.time() * 1000))
            str_to_sign = f"{ts_ms}\n{sec}".encode("utf-8")
            hmac_code = hmac.new(sec.encode("utf-8"), str_to_sign, digestmod=hashlib.sha256).digest()
            sign = urllib.parse.quote_plus(base64.b64encode(hmac_code).decode("ascii"))
            sep = "&" if "?" in target_url else "?"
            target_url = f"{target_url}{sep}timestamp={ts_ms}&sign={sign}"
        return target_url, {
            "msg_type": "markdown",
            "msgtype": "markdown",
            "markdown": {"title": f"知蠹 Riddle · {title}", "text": f"### 知蠹 Riddle · {title}\n\n" + "\n\n".join(body_lines)},
        }
    if ch == "wecom":
        return webhook_url, {
            "msgtype": "markdown",
            "markdown": {"content": f"### 知蠹 Riddle · {title}\n" + "\n".join(body_lines)},
        }
    if ch == "telegram":
        url = f"https://api.telegram.org/bot{telegram_bot_token}/sendMessage"
        return url, {"chat_id": telegram_chat_id, "text": text, "disable_web_page_preview": True}
    return webhook_url, {
        "source": "riddle",
        "event": event_type,
        "title": title,
        "lines": body_lines,
        "link_url": link_url,
        "ts": _now_iso(),
    }


def _record_delivery(entry: dict[str, Any]) -> None:
    with _LOCK:
        _HISTORY.insert(0, entry)
        del _HISTORY[_HISTORY_MAX:]


def list_delivery_history(limit: int = 30) -> list[dict[str, Any]]:
    with _LOCK:
        return list(_HISTORY[: max(1, min(limit, _HISTORY_MAX))])




def _send_email_sync(cfg: dict[str, Any], title: str, lines: list[str], *, event_type: str, link_url: str) -> dict[str, Any]:
    """通过 SMTP 投递邮件通知（支持 SMTP_SSL 与 STARTTLS）。"""
    import smtplib
    from email.message import EmailMessage

    host = str(cfg.get("email_host") or "").strip()
    try:
        port = int(cfg.get("email_port") or 465)
    except (TypeError, ValueError):
        port = 465
    user = str(cfg.get("email_user") or "").strip()
    password = str(cfg.get("email_password") or "")
    sender = str(cfg.get("email_from") or user or "").strip()
    to_raw = str(cfg.get("email_to") or "").strip()
    recipients = [x.strip() for x in to_raw.replace(";", ",").split(",") if x.strip()]
    if not host or not sender or not recipients:
        entry = {"ts": _now_iso(), "channel": "email", "event": event_type, "title": title, "ok": False,
                 "error": "邮件渠道需要配置 email_host / email_from / email_to"}
        _record_delivery(entry)
        return entry
    msg = EmailMessage()
    msg["Subject"] = title[:200]
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    body = "\n".join(str(x) for x in (lines or []))
    if link_url:
        body += f"\n\n{link_url}"
    msg.set_content(body[:20000])
    started = time.perf_counter()
    try:
        use_ssl = bool(cfg.get("email_use_ssl", True))
        if use_ssl:
            srv = smtplib.SMTP_SSL(host, port, timeout=10)
        else:
            srv = smtplib.SMTP(host, port, timeout=10)
        try:
            if not use_ssl:
                try:
                    srv.starttls()
                except Exception:
                    pass
            if user and password:
                srv.login(user, password)
            srv.send_message(msg)
        finally:
            try:
                srv.quit()
            except Exception:
                pass
        entry = {"ts": _now_iso(), "channel": "email", "event": event_type, "title": title, "ok": True,
                 "status_code": 250, "latency_ms": int((time.perf_counter() - started) * 1000), "error": ""}
    except Exception as exc:  # noqa: BLE001
        entry = {"ts": _now_iso(), "channel": "email", "event": event_type, "title": title, "ok": False,
                 "status_code": 0, "latency_ms": int((time.perf_counter() - started) * 1000),
                 "error": f"SMTP 发送失败: {exc}"[:240]}
    _record_delivery(entry)
    return entry


def send_notification_sync(
    title: str,
    lines: list[str],
    *,
    event_type: str = "alert",
    link_path: str = "",
    cfg_override: dict[str, Any] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """同步发送一条告警通知并记录投递历史（含 SSRF 校验，绝不抛出未捕获异常）。"""
    cfg = dict(cfg_override) if cfg_override is not None else raw_notify_config()
    if not force and not cfg.get("enabled"):
        return {"ok": False, "skipped": True, "reason": "通知开关未启用"}

    channel = str(cfg.get("channel") or "feishu")
    webhook_url = str(cfg.get("webhook_url") or "").strip()
    tg_token = str(cfg.get("telegram_bot_token") or "").strip()
    tg_chat = str(cfg.get("telegram_chat_id") or "").strip()

    base_url = str(cfg.get("console_base_url") or "").strip().rstrip("/")
    link_url = f"{base_url}{link_path}" if (base_url and link_path) else ""
    if channel == "email":
        return _send_email_sync(cfg, title, lines, event_type=event_type, link_url=link_url)

    if channel == "telegram":
        if not tg_token or not tg_chat:
            return {"ok": False, "error": "Telegram 渠道需要配置 Bot Token 与 Chat ID"}
    elif not webhook_url:
        return {"ok": False, "error": "未配置 Webhook URL"}
    url, payload = build_channel_request(
        channel,
        title,
        lines,
        webhook_url=webhook_url,
        signing_secret=str(cfg.get("signing_secret") or ""),
        telegram_bot_token=tg_token,
        telegram_chat_id=tg_chat,
        event_type=event_type,
        link_url=link_url,
    )

    allow_private = os.environ.get("RIDDLE_NOTIFY_ALLOW_PRIVATE", "").strip() in ("1", "true", "True")
    try:
        assert_safe_outbound_url(url, allow_private=allow_private)
    except SsrfBlocked as exc:
        err = f"Webhook URL 被出网安全策略拦截：{exc}"
        entry = {"ts": _now_iso(), "channel": channel, "event": event_type, "title": title, "ok": False, "error": err}
        _record_delivery(entry)
        return entry

    started = time.perf_counter()
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(url, json=payload)
        latency_ms = int((time.perf_counter() - started) * 1000)
        ok = 200 <= resp.status_code < 300
        err = "" if ok else f"HTTP {resp.status_code}: {resp.text[:200]}"
        entry = {
            "ts": _now_iso(),
            "channel": channel,
            "event": event_type,
            "title": title,
            "ok": ok,
            "status_code": resp.status_code,
            "latency_ms": latency_ms,
            "error": err,
        }
    except Exception as exc:  # noqa: BLE001
        entry = {
            "ts": _now_iso(),
            "channel": channel,
            "event": event_type,
            "title": title,
            "ok": False,
            "status_code": 0,
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "error": str(exc)[:240],
        }
    _record_delivery(entry)
    return entry




# ---------------------------------------------------------------------------
# 持久化通知队列（SQLite outbox）：失败重试 + 指数退避，进程重启不丢
# ---------------------------------------------------------------------------
NOTIFY_QUEUE_MAX_ATTEMPTS = 5
NOTIFY_RETRY_BASE_SECONDS = 15.0

_CREATE_QUEUE_SQL = """
CREATE TABLE IF NOT EXISTS notify_queue (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    lines TEXT NOT NULL DEFAULT '[]',
    event_type TEXT NOT NULL DEFAULT 'alert',
    link_path TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    next_retry_at REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
)
"""


def _queue_conn():
    try:
        from app.db import session as _session

        path = str(getattr(_session, "DB_PATH", "") or "")
        if not path:
            return None
        conn = _gateway_connect(path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute(_CREATE_QUEUE_SQL)
        return conn
    except Exception:
        return None


def enqueue_notification(
    title: str,
    lines: list[str],
    *,
    event_type: str = "alert",
    link_path: str = "",
) -> str | None:
    """把通知写入持久化 outbox，返回队列 id；DB 不可用返回 None。"""
    conn = _queue_conn()
    if conn is None:
        return None
    qid = uuid.uuid4().hex
    now_iso = _now_iso()
    try:
        conn.execute(
            "INSERT INTO notify_queue (id, title, lines, event_type, link_path, status, attempts,"
            " last_error, next_retry_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'pending', 0, '', 0, ?, ?)",
            (qid, title[:300], json.dumps(lines or [], ensure_ascii=False), event_type, link_path, now_iso, now_iso),
        )
        conn.commit()
        return qid
    except Exception:
        return None
    finally:
        conn.close()


def list_notify_queue(limit: int = 50) -> list[dict[str, Any]]:
    conn = _queue_conn()
    if conn is None:
        return []
    try:
        rows = conn.execute(
            "SELECT * FROM notify_queue ORDER BY created_at DESC LIMIT ?", (max(1, min(int(limit or 50), 200)),)
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                lines = json.loads(r["lines"] or "[]")
            except Exception:
                lines = []
            out.append({
                "id": r["id"], "title": r["title"], "lines": lines, "event_type": r["event_type"],
                "link_path": r["link_path"], "status": r["status"], "attempts": int(r["attempts"] or 0),
                "last_error": r["last_error"] or "", "next_retry_at": float(r["next_retry_at"] or 0),
                "created_at": r["created_at"] or "", "updated_at": r["updated_at"] or "",
            })
        return out
    except Exception:
        return []
    finally:
        conn.close()


def _update_queue_row(qid: str, *, status: str, attempts: int, last_error: str, next_retry_at: float) -> None:
    conn = _queue_conn()
    if conn is None:
        return
    try:
        conn.execute(
            "UPDATE notify_queue SET status = ?, attempts = ?, last_error = ?, next_retry_at = ?, updated_at = ?"
            " WHERE id = ?",
            (status, attempts, (last_error or "")[:300], next_retry_at, _now_iso(), qid),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def process_pending_notifications(*, limit: int = 10, now: float | None = None) -> dict[str, int]:
    """处理到期的待发通知：成功标记 sent，失败按指数退避重排，达到上限标记 failed。"""
    conn = _queue_conn()
    if conn is None:
        return {"processed": 0, "sent": 0, "failed": 0, "skipped": 0}
    now_ts = time.time() if now is None else float(now)
    try:
        rows = conn.execute(
            "SELECT * FROM notify_queue WHERE status = 'pending' AND next_retry_at <= ?"
            " ORDER BY next_retry_at ASC, created_at ASC LIMIT ?",
            (now_ts, max(1, min(int(limit or 10), 50))),
        ).fetchall()
        items = [dict(r) for r in rows]
    except Exception:
        items = []
    finally:
        conn.close()

    counts = {"processed": 0, "sent": 0, "failed": 0, "skipped": 0}
    cfg = raw_notify_config()
    for row in items:
        counts["processed"] += 1
        qid = row["id"]
        attempts = int(row["attempts"] or 0)
        try:
            lines = json.loads(row["lines"] or "[]")
        except Exception:
            lines = []
        res = send_notification_sync(
            row["title"], lines, event_type=row["event_type"], link_path=row["link_path"], cfg_override=cfg,
        )
        if res.get("ok"):
            _update_queue_row(qid, status="sent", attempts=attempts + 1, last_error="", next_retry_at=0)
            counts["sent"] += 1
        elif res.get("skipped"):
            _update_queue_row(qid, status="skipped", attempts=attempts, last_error=str(res.get("reason") or ""),
                              next_retry_at=0)
            counts["skipped"] += 1
        else:
            attempts += 1
            err = str(res.get("error") or "send failed")
            if attempts >= NOTIFY_QUEUE_MAX_ATTEMPTS:
                _update_queue_row(qid, status="failed", attempts=attempts, last_error=err, next_retry_at=0)
                counts["failed"] += 1
            else:
                delay = min(300.0, NOTIFY_RETRY_BASE_SECONDS * (2 ** (attempts - 1)))
                _update_queue_row(qid, status="pending", attempts=attempts, last_error=err,
                                  next_retry_at=now_ts + delay)
    return counts


async def run_notify_queue_worker(interval: float = 20.0) -> None:
    """后台重试循环：周期性处理 outbox 中到期的待发通知。"""
    import asyncio as _asyncio

    while True:
        try:
            await _asyncio.to_thread(process_pending_notifications, limit=20)
        except Exception:
            logger.debug("notify queue worker tick failed", exc_info=True)
        await _asyncio.sleep(max(2.0, float(interval)))


def fire_notification_async(
    title: str,
    lines: list[str],
    *,
    event_type: str = "alert",
    link_path: str = "",
) -> None:
    """后台线程异步投递，确保不阻塞编排器或执行器主流程。"""
    cfg = raw_notify_config()
    if not cfg.get("enabled"):
        return
    if event_type == "finding_accepted" and not cfg.get("on_finding_accepted", True):
        return
    if event_type == "intercept_pending" and not cfg.get("on_intercept_pending", True):
        return
    if event_type == "task_done" and not cfg.get("on_task_done", True):
        return

    enqueue_id = enqueue_notification(title, lines, event_type=event_type, link_path=link_path)

    def _run() -> None:
        try:
            if enqueue_id is not None:
                process_pending_notifications(limit=5)
            else:
                send_notification_sync(title, lines, event_type=event_type, link_path=link_path, cfg_override=cfg)
        except Exception:  # noqa: BLE001
            logger.debug("async notify failed", exc_info=True)

    threading.Thread(target=_run, daemon=True, name="riddle-notify").start()
