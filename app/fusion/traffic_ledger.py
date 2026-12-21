"""请求级流量留痕 + finding 四类证据绑定 + sha256 版本化。

边界说明：这是**留痕层**，不是 MITM 代理层。Riddle 的 http_request 已经把
请求/响应落进 evidence_trail，本模块在它的同一个钩子上再写一份结构化 JSONL，
并把记录关联到具体 finding（baseline / proof / verification / supporting），
让报告能引用「哪一次真实请求证明了这个结论」。

之所以不引入真正的 MITM 代理：那需要 CA 签发、独立监听端口、改所有出网路径，
会直接冲击 netguard / pinned IP / 会话保持这几条现有红线。留痕层零侵入、
默认关闭（FUSION_TRAFFIC=1 或融合页开关），启用后只追加一个本地文件，不改发包行为。
"""
from __future__ import annotations
from app.db.gateway import get_sync_connection as _gateway_connect

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.session import DB_PATH
from app.tools.passive_scanner import scan_passive_sensitive

ROLES = ("baseline", "proof", "verification", "supporting")
JSONL_NAME = "fusion_traffic.jsonl"
_MAX_HEAD_CHARS = 4000
_MAX_IMPORT_ROWS = 2000


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _head(value: Any) -> str:
    return _text(value)[:_MAX_HEAD_CHARS]


def exchange_hash(row: dict) -> str:
    """请求+响应的内容指纹；同一请求重复执行也能区分不同响应。"""
    raw = "|".join(_text(row.get(k, "")) for k in ("method", "url", "request_head", "status_code", "response_head", "body"))
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()


def encode_exchange(result: dict, url: str, method: str, target: str = "") -> dict:
    """把 http_request 的返回值收敛成一条留痕记录（含被动敏感信息扫描摘要）。"""
    raw_body = _text(result.get("body") or "")
    body_str = raw_body[:_MAX_HEAD_CHARS]
    resp_hdrs = result.get("response_headers") if isinstance(result.get("response_headers"), dict) else {}
    alerts = scan_passive_sensitive(body_str, resp_hdrs, url=url)
    alert_note = ""
    if alerts:
        alert_note = "被动敏感命中: " + "；".join(
            f"{a['label']}({a['count']}项: {','.join(a.get('masked_samples') or [])})"
            for a in alerts
        )
    base_note = _head(result.get("error") or "")
    combined_notes = " | ".join(x for x in (alert_note, base_note) if x)[:_MAX_HEAD_CHARS]

    row = {
        "method": _text(result.get("final_method") or method or "GET").upper()[:10],
        "url": _text(result.get("url") or url)[:1000],
        "status_code": int(result.get("status_code") or 0),
        "request_head": _head(result.get("raw_request") or result.get("request") or ""),
        "response_head": _head(result.get("raw_response") or result.get("response_headers") or ""),
        "body": body_str,
        "body_len": len(raw_body),
        "target": _text(target)[:255],
        "notes": combined_notes,
        "passive_alerts": alerts,
        "ok": bool(result.get("ok")),
    }
    row["body_sha256"] = exchange_hash(row)
    return row


def append_jsonl(work_dir: str | Path, row: dict) -> bool:
    """同步追加一条留痕；任何 IO 异常都由调用方吞掉，绝不影响主请求。"""
    try:
        path = Path(work_dir) / JSONL_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        return True
    except OSError:
        return False


def persist_traffic_row_sync(task_id: str, row: dict, *, db_path: str | Path | None = None) -> bool:
    """将编码后的流量记录实时幂等落入 SQLite fusion_traffic 表。"""
    if not task_id or not row.get("url"):
        return False
    target_db = str(db_path or DB_PATH)
    sha = str(row.get("body_sha256") or "") or exchange_hash(row)
    role = classify_role(row)
    now_str = datetime.now(timezone.utc).isoformat()
    try:
        conn = _gateway_connect(target_db, timeout=5.0)
        try:
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(fusion_traffic)").fetchall()}
            has_body = "body" in cols
            exists = conn.execute(
                ("SELECT id, body FROM fusion_traffic" if has_body else "SELECT id, '' FROM fusion_traffic")
                + " WHERE task_id = ? AND body_sha256 = ? AND url = ?",
                (task_id, sha, str(row.get("url") or "")[:1000]),
            ).fetchone()
            if exists is not None:
                # 老记录没有正文：用本次新鲜编码内容回填一次
                if has_body and not (exists[1] or "") and (row.get("body") or ""):
                    conn.execute(
                        "UPDATE fusion_traffic SET body = ?, body_len = ? WHERE id = ?",
                        (_head(row.get("body") or ""), int(row.get("body_len") or len(row.get("body") or "")), exists[0]),
                    )
                    conn.commit()
                return False
            insert_cols = [
                "id", "task_id", "finding_id", "role", "method", "url", "status_code",
                "request_head", "response_head", "body_sha256", "notes", "created_at",
            ]
            values: list[Any] = [
                uuid.uuid4().hex,
                task_id,
                "",
                role,
                _text(row.get("method") or "GET")[:10],
                _text(row.get("url") or "")[:1000],
                int(row.get("status_code") or 0),
                _head(row.get("request_head") or ""),
                _head(row.get("response_head") or ""),
                sha[:64],
                _head(row.get("notes") or ""),
                now_str,
            ]
            if has_body:
                insert_cols.append("body")
                values.append(_head(row.get("body") or ""))
            if "body_len" in cols:
                insert_cols.append("body_len")
                values.append(int(row.get("body_len") or len(_text(row.get("body") or ""))))
            if "evidence_version" in cols:
                insert_cols.append("evidence_version")
                values.append(0)
            if "body_blob_sha" in cols:
                insert_cols.append("body_blob_sha")
                values.append(str(row.get("body_blob_sha") or "")[:64])
            placeholders = ",".join("?" for _ in insert_cols)
            conn.execute(
                f"INSERT INTO fusion_traffic ({','.join(insert_cols)}) VALUES ({placeholders})",
                values,
            )
            conn.commit()
            return True
        finally:
            conn.close()
    except Exception:
        return False


def capture_sync(
    work_dir: str | Path,
    result: dict,
    url: str,
    method: str,
    target: str = "",
    *,
    task_id: str = "",
    persist_db: bool = True,
    db_path: str | Path | None = None,
) -> dict:
    """executor 钩子入口：编码 + 被动敏感扫描 + JSONL 落盘 + 可选实时写 DB，永不抛异常。

    返回落盘的留痕记录；JSONL 与 DB 均写入失败时返回空 dict（调用方无需区分失败原因）。
    """
    try:
        encoded = encode_exchange(result, url, method, target)
        try:
            raw_body = _text((result or {}).get("body") or "")
            if raw_body:
                from app.fusion.evidence_store import store_blob

                blob_res = store_blob(raw_body.encode("utf-8", "replace"))
                encoded["body_blob_sha"] = str(blob_res.get("sha256") or "")
        except Exception:
            pass
        appended = append_jsonl(work_dir, encoded)
        persisted = False
        if persist_db and task_id:
            persisted = persist_traffic_row_sync(task_id, encoded, db_path=db_path)
        if not appended and not persisted:
            return {}
        return encoded
    except Exception:
        return {}


def read_jsonl(work_dir: str | Path, limit: int = _MAX_IMPORT_ROWS) -> list[dict]:
    """读取留痕文件；损坏行跳过，按时间顺序返回。"""
    path = Path(work_dir) / JSONL_NAME
    if not path.exists():
        return []
    rows: list[dict] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if len(rows) >= limit:
                    break
                try:
                    item = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if isinstance(item, dict):
                    rows.append(item)
    except OSError:
        return []
    return rows


def classify_role(row: dict, *, has_finding: bool = False) -> str:
    """按记录特征推断证据用途；只做默认归类，最终以人工绑定为准。"""
    if not row.get("ok"):
        return "supporting"
    status = int(row.get("status_code") or 0)
    if has_finding and 200 <= status < 300:
        return "verification"
    if status in (401, 403):
        return "baseline"
    if 200 <= status < 300:
        return "proof"
    return "supporting"


def build_db_rows(rows: list[dict], task_id: str) -> list[dict]:
    """转成可直接写入 FusionTraffic 表的行（去重键为 body_sha256 + url）。"""
    out: list[dict] = []
    seen: set[str] = set()
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        sha = str(row.get("body_sha256") or "") or exchange_hash(row)
        key = f"{sha}:{_text(row.get('url', ''))[:200]}"
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "task_id": task_id,
            "role": classify_role(row),
            "method": _text(row.get("method") or "GET")[:10],
            "url": _text(row.get("url") or "")[:1000],
            "status_code": int(row.get("status_code") or 0),
            "request_head": _head(row.get("request_head") or ""),
            "response_head": _head(row.get("response_head") or ""),
            "body": _head(row.get("body") or ""),
            "body_len": int(row.get("body_len") or len(_text(row.get("body") or ""))),
            "body_sha256": sha,
            "body_blob_sha": str(row.get("body_blob_sha") or "")[:64],
            "notes": _head(row.get("notes") or _text(row.get("target") or "")),
        })
    return out[:_MAX_IMPORT_ROWS]


def bindings_for_finding(bindings: list[dict], finding_id: str) -> dict[str, list[dict]]:
    """按四类证据角色分组，供报告引用。"""
    out: dict[str, list[dict]] = {r: [] for r in ROLES}
    for b in bindings or []:
        if str(b.get("finding_id") or "") != finding_id:
            continue
        role = str(b.get("role") or "supporting")
        out.setdefault(role, []).append(b)
    return out
