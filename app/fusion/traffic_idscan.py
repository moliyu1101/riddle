"""离线流量身份/敏感信息扫描（idscan）：对留痕/流量正文做脱敏聚合统计。"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import re
import sqlite3
from pathlib import Path
from typing import Any

_ID_RE = re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
_BANK_RE = re.compile(r"(?<!\d)(\d{16,19})(?!\d)")
_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _mask_id(v: str) -> str:
    return v[:4] + "*" * 10 + v[-4:]


def _mask_phone(v: str) -> str:
    return v[:3] + "****" + v[-4:]


def _mask_bank(v: str) -> str:
    return v[:4] + "*" * (len(v) - 8) + v[-4:]


def _mask_email(v: str) -> str:
    name, _, dom = v.partition("@")
    return (name[:1] + "***@" + dom) if dom else "***"


def scan_identity_text(text: str, *, max_hits: int = 50) -> dict[str, Any]:
    """扫描一段文本中的证件/手机/银行卡/邮箱，返回脱敏命中列表与计数。"""
    s = str(text or "")
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for kind, rx, masker in (
        ("id_card", _ID_RE, _mask_id),
        ("phone", _PHONE_RE, _mask_phone),
        ("bank_card", _BANK_RE, _mask_bank),
        ("email", _EMAIL_RE, _mask_email),
    ):
        for m in rx.finditer(s[:200000]):
            raw = m.group(1)
            if kind == "bank_card":
                # 排除 18 位身份证号被当银行卡
                if _ID_RE.fullmatch(raw):
                    continue
            if raw in seen:
                continue
            seen.add(raw)
            hits.append({"kind": kind, "masked": masker(raw)})
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break
    counts: dict[str, int] = {}
    for h in hits:
        counts[h["kind"]] = counts.get(h["kind"], 0) + 1
    return {"ok": True, "count": len(hits), "counts": counts, "hits": hits}


def scan_traffic_identities(db_path: str | Path | None = None, *, limit: int = 500) -> dict[str, Any]:
    """扫描 fusion_traffic 表已入库正文的离线身份信息（脱敏聚合）。"""
    target = str(db_path or "")
    if not target:
        try:
            from app.db import session as _session

            target = str(getattr(_session, "DB_PATH", "") or "")
        except Exception:
            target = ""
    if not target or not Path(target).exists():
        return {"ok": False, "error": "数据库不可用", "count": 0}
    try:
        conn = _gateway_connect(target, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT id, task_id, url, body FROM fusion_traffic WHERE body != '' ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit or 500), 5000)),),
            ).fetchall()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:160], "count": 0}
    agg: dict[str, dict[str, Any]] = {}
    total_hits = 0
    for r in rows:
        res = scan_identity_text(r["body"] or "", max_hits=20)
        total_hits += res["count"]
        for h in res["hits"]:
            key = f"{h['kind']}:{h['masked']}"
            entry = agg.setdefault(key, {"kind": h["kind"], "masked": h["masked"], "hits": 0, "urls": []})
            entry["hits"] += 1
            if len(entry["urls"]) < 3 and r["url"]:
                entry["urls"].append(str(r["url"])[:200])
    items = sorted(agg.values(), key=lambda x: -x["hits"])[:50]
    return {"ok": True, "rows_scanned": len(rows), "count": len(items), "total_hits": total_hits, "items": items}
