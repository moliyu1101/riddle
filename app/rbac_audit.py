"""Multi-principal RBAC & Immutable Audit Trail (v3.0).

Supports named principals with roles: ``admin`` | ``operator`` | ``reviewer`` | ``auditor``.
Tokens are stored strictly as SHA-256 digests in ``rbac_principals`` (plaintext
token is returned ONLY once at creation time). Every sensitive action is logged
to the append-only ``audit_events`` table.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection

VALID_RBAC_ROLES = ("admin", "operator", "reviewer", "auditor")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_principal(
    name: str,
    role: str = "auditor",
    *,
    token: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    ensure_schema_once(db_path)
    clean_role = role.strip().lower()
    if clean_role not in VALID_RBAC_ROLES:
        raise ValueError(f"Invalid role {role!r}; allowed: {VALID_RBAC_ROLES}")
    clean_name = name.strip()
    if not clean_name:
        raise ValueError("Principal name is required")
    raw_token = token.strip() or f"rdl_{secrets.token_urlsafe(28)}"
    digest = _hash_token(raw_token)
    pid = f"prn_{uuid.uuid4().hex[:12]}"
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            INSERT INTO rbac_principals (id, name, role, token_sha256, enabled, created_at, last_used_at)
            VALUES (?, ?, ?, ?, 1, ?, '')
            """,
            (pid, clean_name, clean_role, digest, now),
        )
    return {"id": pid, "name": clean_name, "role": clean_role, "token": raw_token, "enabled": True, "created_at": now}


def list_principals(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    ensure_schema_once(db_path)
    with sync_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT id, name, role, enabled, created_at, last_used_at FROM rbac_principals ORDER BY created_at DESC"
        ).fetchall()
    return [
        {
            "id": str(r["id"]),
            "name": str(r["name"]),
            "role": str(r["role"]),
            "enabled": bool(r["enabled"]),
            "created_at": str(r["created_at"] or ""),
            "last_used_at": str(r["last_used_at"] or ""),
        }
        for r in rows
    ]


def revoke_principal(principal_id: str, *, db_path: str | Path | None = None) -> bool:
    ensure_schema_once(db_path)
    with sync_connection(db_path, commit=True) as conn:
        cur = conn.execute("UPDATE rbac_principals SET enabled = 0 WHERE id = ?", (principal_id,))
    return int(cur.rowcount or 0) > 0


def resolve_principal_token(token: str, *, db_path: str | Path | None = None) -> dict[str, Any] | None:
    if not token:
        return None
    ensure_schema_once(db_path)
    digest = _hash_token(token)
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        row = conn.execute(
            "SELECT id, name, role FROM rbac_principals WHERE token_sha256 = ? AND enabled = 1",
            (digest,),
        ).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE rbac_principals SET last_used_at = ? WHERE id = ?", (now, row["id"]))
        return {"id": str(row["id"]), "name": str(row["name"]), "role": str(row["role"])}


def record_audit_event(
    action: str,
    *,
    actor: str = "system",
    role: str = "",
    resource_type: str = "",
    resource_id: str = "",
    outcome: str = "ok",
    detail: dict[str, Any] | None = None,
    ip: str = "",
    db_path: str | Path | None = None,
) -> int:
    ensure_schema_once(db_path)
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        cur = conn.execute(
            """
            INSERT INTO audit_events (actor, role, action, resource_type, resource_id, outcome, detail_json, ip, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(actor or "system")[:128],
                str(role or "")[:32],
                str(action or "")[:128],
                str(resource_type or "")[:64],
                str(resource_id or "")[:128],
                str(outcome or "ok")[:32],
                json.dumps(detail or {}, ensure_ascii=False)[:4000],
                str(ip or "")[:64],
                now,
            ),
        )
        return int(cur.lastrowid or 0)


def list_audit_events(
    *,
    action: str = "",
    actor: str = "",
    limit: int = 100,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    ensure_schema_once(db_path)
    clauses: list[str] = []
    params: list[Any] = []
    if action:
        clauses.append("action = ?")
        params.append(action)
    if actor:
        clauses.append("actor = ?")
        params.append(actor)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(int(limit or 100), 500)))
    with sync_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM audit_events {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        try:
            detail = json.loads(r["detail_json"] or "{}")
        except Exception:
            detail = {}
        out.append({
            "id": int(r["id"]),
            "actor": str(r["actor"] or ""),
            "role": str(r["role"] or ""),
            "action": str(r["action"] or ""),
            "resource_type": str(r["resource_type"] or ""),
            "resource_id": str(r["resource_id"] or ""),
            "outcome": str(r["outcome"] or ""),
            "detail": detail,
            "ip": str(r["ip"] or ""),
            "created_at": str(r["created_at"] or ""),
        })
    return out
