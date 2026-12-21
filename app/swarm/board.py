"""SwarmBoard — shared stigmergic pheromone & event broadcast layer."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection
from app.swarm.models import SwarmSignal


def _now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _loads_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(str(raw or "{}"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _row_to_signal(row: Any) -> SwarmSignal:
    return SwarmSignal(
        id=str(row["id"]),
        task_id=str(row["task_id"]),
        kind=str(row["kind"]),
        host=str(row["host"] or ""),
        source_bee_id=str(row["source_bee_id"] or ""),
        payload=_loads_dict(row["payload_json"]),
        ttl_seconds=int(row["ttl_seconds"] or 300),
        expires_at=str(row["expires_at"] or ""),
        created_at=str(row["created_at"] or ""),
    )


class SwarmBoard:
    """Persistent + SSE-broadcast pheromone board shared by all Swarm Bees."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)

    def publish_signal(
        self,
        task_id: str,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        host: str = "",
        source_bee_id: str = "",
        ttl_seconds: int = 300,
    ) -> SwarmSignal:
        now = _now_dt()
        ttl = max(5, min(int(ttl_seconds or 300), 86400))
        exp = (now + timedelta(seconds=ttl)).isoformat()
        sid = f"sig_{uuid.uuid4().hex[:12]}"
        body = dict(payload or {})
        norm_host = str(host or body.get("host") or "").strip().lower()[:255]
        with sync_connection(self.db_path, commit=True) as conn:
            conn.execute(
                """
                INSERT INTO swarm_signals
                (id, task_id, kind, host, source_bee_id, payload_json, ttl_seconds, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    str(task_id),
                    str(kind),
                    norm_host,
                    str(source_bee_id or ""),
                    json.dumps(body, ensure_ascii=False),
                    ttl,
                    exp,
                    now.isoformat(),
                ),
            )
        sig = SwarmSignal(
            id=sid,
            task_id=str(task_id),
            kind=str(kind),
            host=norm_host,
            source_bee_id=str(source_bee_id or ""),
            payload=body,
            ttl_seconds=ttl,
            expires_at=exp,
            created_at=now.isoformat(),
        )
        # Best-effort live SSE publish
        try:
            import asyncio
            from app.events import bus

            loop = asyncio.get_running_loop()
            loop.create_task(
                bus.publish(
                    str(task_id),
                    {
                        "agent": "swarm",
                        "kind": f"signal:{kind}",
                        "signal": sig.to_dict(),
                        "ts": now.isoformat(),
                    },
                )
            )
        except RuntimeError:
            pass
        return sig

    def list_signals(
        self,
        task_id: str,
        *,
        kind: str = "",
        host: str = "",
        active_only: bool = True,
        limit: int = 100,
    ) -> list[SwarmSignal]:
        clauses = ["task_id = ?"]
        params: list[Any] = [str(task_id)]
        if kind:
            clauses.append("kind = ?")
            params.append(str(kind))
        if host:
            clauses.append("host = ?")
            params.append(str(host).strip().lower())
        if active_only:
            clauses.append("expires_at > ?")
            params.append(_now_dt().isoformat())
        params.append(max(1, min(int(limit or 100), 500)))
        sql = f"SELECT * FROM swarm_signals WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT ?"
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [_row_to_signal(r) for r in rows]

    def active_waf_throttle(self, task_id: str, host: str) -> SwarmSignal | None:
        """Return unexpired WafThrottleAlert pheromone for ``host`` if active."""
        nh = str(host or "").strip().lower()
        if not nh:
            return None
        matches = self.list_signals(
            task_id,
            kind="WafThrottleAlert",
            host=nh,
            active_only=True,
            limit=1,
        )
        return matches[0] if matches else None

    def active_capabilities(self, task_id: str, *, limit: int = 30) -> list[SwarmSignal]:
        return self.list_signals(task_id, kind="CapabilityPheromone", active_only=True, limit=limit)
