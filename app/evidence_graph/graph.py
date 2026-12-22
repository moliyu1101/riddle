"""Gatyusha-inspired Revision-Aware Evidence Graph.

Facts are versioned (`version`, `supersedes_id`, `validity`). When a new
observation revises or falsifies an older fact, every downstream fact whose
`depends_on` graph references the revised node is recursively marked
`invalidated`, a `FalsificationRevision` pheromone is emitted on `SwarmBoard`,
and recheck tickets are enqueued in `SwarmFrontier`.
"""
from __future__ import annotations

import json
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads_json(raw: Any, default: Any) -> Any:
    if isinstance(raw, type(default)):
        return raw
    try:
        parsed = json.loads(str(raw or ""))
        return parsed if isinstance(parsed, type(default)) else default
    except Exception:
        return default


def _row_to_fact(row: Any) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "task_id": str(row["task_id"]),
        "fact_key": str(row["fact_key"] or ""),
        "subject": str(row["subject"] or ""),
        "predicate": str(row["predicate"] or ""),
        "value": _loads_json(row["value_json"], {}),
        "version": int(row["version"] or 1),
        "validity": str(row["validity"] or "valid"),
        "supersedes_id": str(row["supersedes_id"] or ""),
        "depends_on": _loads_json(row["depends_on_json"], []),
        "source_bee_id": str(row["source_bee_id"] or ""),
        "evidence_ref": str(row["evidence_ref"] or ""),
        "revision_reason": str(row["revision_reason"] or ""),
        "created_at": str(row["created_at"] or ""),
        "updated_at": str(row["updated_at"] or ""),
    }


class EvidenceGraph:
    """Revision-aware persistent fact & dependency graph for Riddle 1.0 Swarm."""

    def __init__(self, *, db_path: str | Path | None = None) -> None:
        self.db_path = db_path
        ensure_schema_once(db_path)

    def assert_fact(
        self,
        *,
        task_id: str,
        fact_key: str,
        subject: str = "",
        predicate: str = "",
        value: Any = None,
        depends_on: list[str] | None = None,
        source_bee_id: str = "",
        evidence_ref: str = "",
        version: int = 1,
        supersedes_id: str = "",
        validity: str = "valid",
        revision_reason: str = "",
    ) -> dict[str, Any]:
        fid = f"fact_{uuid.uuid4().hex[:12]}"
        now = _now_iso()
        val_obj = value if isinstance(value, dict) else {"value": value}
        deps = list(dict.fromkeys(str(d).strip() for d in (depends_on or []) if str(d).strip()))
        eff_validity = str(validity or "valid")
        eff_reason = str(revision_reason or "")
        missing_deps: list[str] = []
        stale_deps: list[str] = []
        with sync_connection(self.db_path, commit=True) as conn:
            if deps and eff_validity == "valid":
                placeholders = ",".join("?" for _ in deps)
                dep_rows = conn.execute(
                    f"SELECT id, validity FROM evidence_facts WHERE id IN ({placeholders})",
                    deps,
                ).fetchall()
                dep_map = {str(r["id"]): str(r["validity"] or "") for r in dep_rows}
                missing_deps = [d for d in deps if d not in dep_map]
                stale_deps = [d for d in deps if d in dep_map and dep_map[d] != "valid"]
                if missing_deps or stale_deps:
                    eff_validity = "invalidated"
                    parts: list[str] = []
                    if missing_deps:
                        parts.append(f"missing_dependency:{','.join(missing_deps)}")
                    if stale_deps:
                        parts.append(f"stale_dependency:{','.join(stale_deps)}")
                    eff_reason = (";".join(parts) + (f"|{eff_reason}" if eff_reason else ""))[:500]
            conn.execute(
                """
                INSERT INTO evidence_facts (
                    id, task_id, fact_key, subject, predicate, value_json, version,
                    validity, supersedes_id, depends_on_json, source_bee_id,
                    evidence_ref, revision_reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fid,
                    str(task_id),
                    str(fact_key or subject or fid)[:255],
                    str(subject or "")[:500],
                    str(predicate or "")[:255],
                    json.dumps(val_obj, ensure_ascii=False),
                    max(1, int(version or 1)),
                    eff_validity,
                    str(supersedes_id or ""),
                    json.dumps(deps, ensure_ascii=False),
                    str(source_bee_id or ""),
                    str(evidence_ref or "")[:1000],
                    eff_reason[:500],
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM evidence_facts WHERE id = ?", (fid,)).fetchone()
        dto = _row_to_fact(row)
        if missing_deps:
            dto["missing_dependencies"] = missing_deps
        if stale_deps:
            dto["stale_dependencies"] = stale_deps
        return dto

    def get_fact(self, fact_id: str) -> dict[str, Any] | None:
        with sync_connection(self.db_path) as conn:
            row = conn.execute("SELECT * FROM evidence_facts WHERE id = ?", (str(fact_id),)).fetchone()
        return _row_to_fact(row) if row is not None else None

    def revise_fact(
        self,
        fact_id: str,
        new_value: Any,
        *,
        reason: str = "",
        source_bee_id: str = "",
        evidence_ref: str = "",
        validity: str = "valid",
        enqueue_recheck: bool = True,
    ) -> dict[str, Any]:
        """Atomically create version+1 superseding ``fact_id`` and cascade-invalidate all dependents.

        Uses CAS on ``validity = 'valid'`` so concurrent revisions on the same parent fact
        cannot create duplicate valid v2 branches.
        """
        old = self.get_fact(fact_id)
        if old is None:
            return {"ok": False, "error": f"fact_not_found:{fact_id}", "invalidated_ids": []}
        now = _now_iso()
        new_fid = f"fact_{uuid.uuid4().hex[:12]}"
        val_obj = new_value if isinstance(new_value, dict) else {"value": new_value}
        invalidated_ids: list[str] = []
        with sync_connection(self.db_path, commit=True) as conn:
            cur = conn.execute(
                "UPDATE evidence_facts SET validity = 'revised', revision_reason = ?, updated_at = ? "
                "WHERE id = ? AND validity = 'valid'",
                (str(reason or "superseded")[:500], now, old["id"]),
            )
            if int(cur.rowcount or 0) == 0:
                return {
                    "ok": False,
                    "conflict": True,
                    "error": "fact_already_revised_or_not_valid",
                    "fact_id": old["id"],
                    "invalidated_ids": [],
                    "recheck_tickets": [],
                }
            conn.execute(
                """
                INSERT INTO evidence_facts (
                    id, task_id, fact_key, subject, predicate, value_json, version,
                    validity, supersedes_id, depends_on_json, source_bee_id,
                    evidence_ref, revision_reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_fid,
                    old["task_id"],
                    old["fact_key"],
                    old["subject"],
                    old["predicate"],
                    json.dumps(val_obj, ensure_ascii=False),
                    int(old["version"]) + 1,
                    str(validity or "valid"),
                    old["id"],
                    json.dumps(old["depends_on"], ensure_ascii=False),
                    str(source_bee_id or ""),
                    str(evidence_ref or old["evidence_ref"])[:1000],
                    str(reason or "")[:500],
                    now,
                    now,
                ),
            )
            new_row = conn.execute("SELECT * FROM evidence_facts WHERE id = ?", (new_fid,)).fetchone()
            new_fact = _row_to_fact(new_row)

            all_rows = conn.execute(
                "SELECT id, depends_on_json, validity FROM evidence_facts WHERE task_id = ? AND validity = 'valid'",
                (old["task_id"],),
            ).fetchall()
            # Build reverse adjacency: parent_id -> [child_id...]
            children: dict[str, list[str]] = {}
            for r in all_rows:
                rid = str(r["id"])
                if rid == new_fact["id"]:
                    continue
                for dep in _loads_json(r["depends_on_json"], []):
                    children.setdefault(str(dep), []).append(rid)

            queue: deque[str] = deque([old["id"]])
            visited: set[str] = {old["id"]}
            while queue:
                cur_id = queue.popleft()
                for child_id in children.get(cur_id, []):
                    if child_id in visited:
                        continue
                    visited.add(child_id)
                    invalidated_ids.append(child_id)
                    conn.execute(
                        "UPDATE evidence_facts SET validity = 'invalidated', revision_reason = ?, updated_at = ? WHERE id = ?",
                        (f"upstream_revised:{old['id']}:{reason}"[:500], now, child_id),
                    )
                    queue.append(child_id)

        # Broadcast revision pheromone & schedule recheck tickets for ALL invalidated dependents (no silent [:5] cap)
        recheck_tickets: list[str] = []
        try:
            from app.swarm.board import SwarmBoard
            from app.swarm.frontier import SwarmFrontier

            SwarmBoard(db_path=self.db_path).publish_signal(
                old["task_id"],
                "FalsificationRevision",
                {
                    "old_fact_id": old["id"],
                    "new_fact_id": new_fact["id"],
                    "invalidated_ids": invalidated_ids,
                    "reason": reason,
                },
                source_bee_id=source_bee_id,
                ttl_seconds=600,
            )
            if enqueue_recheck and invalidated_ids:
                frontier = SwarmFrontier(db_path=self.db_path)
                for inv_id in invalidated_ids:
                    tk = frontier.enqueue_ticket(
                        task_id=old["task_id"],
                        kind="recheck",
                        host="",
                        title=f"事实修订复核：{inv_id}",
                        objective=f"上游事实 {old['id']} 已修订为 {new_fact['id']}（{reason}），重新核验依赖结论",
                        priority=180.0,
                        context={"invalidated_fact_id": inv_id, "new_fact_id": new_fact["id"]},
                        dedup_surface=False,
                    )
                    if tk is not None:
                        recheck_tickets.append(tk.id)
        except Exception:
            pass

        return {
            "ok": True,
            "old_fact_id": old["id"],
            "new_fact": new_fact,
            "invalidated_ids": invalidated_ids,
            "recheck_tickets": recheck_tickets,
        }

    def list_facts(self, task_id: str, *, validity: str = "", limit: int = 200) -> list[dict[str, Any]]:
        clauses = ["task_id = ?"]
        params: list[Any] = [str(task_id)]
        if validity:
            clauses.append("validity = ?")
            params.append(str(validity))
        params.append(max(1, min(int(limit or 200), 500)))
        with sync_connection(self.db_path) as conn:
            rows = conn.execute(
                f"SELECT * FROM evidence_facts WHERE {' AND '.join(clauses)} ORDER BY updated_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [_row_to_fact(r) for r in rows]

    def snapshot(self, task_id: str, *, limit: int = 100) -> dict[str, Any]:
        facts = self.list_facts(task_id, limit=limit)
        with sync_connection(self.db_path) as conn:
            cap_rows = conn.execute(
                "SELECT * FROM evidence_capabilities WHERE task_id = ? ORDER BY created_at DESC LIMIT ?",
                (str(task_id), max(1, min(int(limit or 100), 200))),
            ).fetchall()
        caps = [
            {
                "id": str(r["id"]),
                "kind": str(r["kind"]),
                "label": str(r["label"] or ""),
                "vault_ref": str(r["vault_ref"] or ""),
                "scope": str(r["scope"] or "*"),
                "verified": bool(r["verified"]),
                "unlocked_tickets_count": int(r["unlocked_tickets_count"] or 0),
                "source_bee_id": str(r["source_bee_id"] or ""),
                "metadata": _loads_json(r["metadata_json"], {}),
                "created_at": str(r["created_at"] or ""),
            }
            for r in cap_rows
        ]
        return {"task_id": str(task_id), "facts": facts, "capabilities": caps}
