"""External Out-of-Loop Swarm Watchdog (DeepSeek Super-Agent inspired).

Operates completely outside any Bee's reasoning loop:
1. Detects stalled Bees (heartbeat timeout) -> terminates & reopens ticket.
2. Detects identical repeated tool-call loops -> flags stalled & reopens with steering hint.
3. Detects WAF 403/429 cascades -> broadcasts WafThrottleAlert pheromone.
4. Enforces Mandate token budget convergence (90% warn / 100% hard stop).
5. Recovers orphaned ``running`` tickets whose owning Bee is no longer alive.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection
from app.superagent.mandate import get_mandate
from app.swarm.board import SwarmBoard
from app.swarm.frontier import SwarmFrontier


def _parse_iso(raw: str) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class SwarmWatchdog:
    """Autonomous self-healing supervisor for Swarm Bees, Tickets & Budgets."""

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        heartbeat_timeout_seconds: int = 180,
        max_repeat_tool_calls: int = 4,
    ) -> None:
        self.db_path = db_path
        self.heartbeat_timeout_seconds = max(15, int(heartbeat_timeout_seconds or 180))
        self.max_repeat_tool_calls = max(2, int(max_repeat_tool_calls or 4))
        ensure_schema_once(db_path)
        self.board = SwarmBoard(db_path=db_path)
        self.frontier = SwarmFrontier(db_path=db_path)

    def inspect_and_heal(
        self,
        task_id: str | None = None,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        cur = now or datetime.now(timezone.utc)
        cutoff = cur - timedelta(seconds=self.heartbeat_timeout_seconds)
        report: dict[str, Any] = {
            "ok": True,
            "stalled_bees_recovered": 0,
            "looping_bees_aborted": 0,
            "orphan_tickets_reopened": 0,
            "waf_alerts_emitted": 0,
            "budget_alerts": [],
        }

        clauses = ["state = 'running'"]
        params: list[Any] = []
        if task_id:
            clauses.append("task_id = ?")
            params.append(str(task_id))

        tickets_to_reopen: list[tuple[str, str]] = []
        signals_to_emit: list[tuple[str, str, dict[str, Any], int]] = []
        tids: list[str] = []

        with sync_connection(self.db_path, commit=True) as conn:
            bee_rows = conn.execute(
                f"SELECT * FROM swarm_bees WHERE {' AND '.join(clauses)}",
                params,
            ).fetchall()

            for b in bee_rows:
                bid = str(b["id"])
                tid = str(b["task_id"])
                tk_id = str(b["ticket_id"] or "")
                hb = _parse_iso(str(b["heartbeat_at"] or b["updated_at"] or ""))
                repeats = int(b["repeat_tool_count"] or 0)

                if repeats >= self.max_repeat_tool_calls:
                    conn.execute(
                        "UPDATE swarm_bees SET state = 'stalled', focus = 'watchdog:tool_loop_aborted', updated_at = ? WHERE id = ?",
                        (cur.isoformat(), bid),
                    )
                    report["looping_bees_aborted"] += 1
                    if tk_id:
                        tickets_to_reopen.append((tk_id, f"watchdog:tool_loop({repeats})"))
                    signals_to_emit.append((
                        tid,
                        "DirectiveBroadcast",
                        {"reason": "tool_loop_aborted", "bee_id": bid, "ticket_id": tk_id},
                        180,
                    ))
                    continue

                if hb is not None and hb < cutoff:
                    conn.execute(
                        "UPDATE swarm_bees SET state = 'stalled', focus = 'watchdog:heartbeat_timeout', updated_at = ? WHERE id = ?",
                        (cur.isoformat(), bid),
                    )
                    report["stalled_bees_recovered"] += 1
                    if tk_id:
                        tickets_to_reopen.append((tk_id, "watchdog:heartbeat_timeout"))

            # Recover orphaned running tickets whose Bee is no longer running
            tk_clauses = ["state = 'running'"]
            tk_params: list[Any] = []
            if task_id:
                tk_clauses.append("task_id = ?")
                tk_params.append(str(task_id))
            tk_rows = conn.execute(
                f"SELECT id, task_id, claimed_by_bee_id, updated_at FROM swarm_tickets WHERE {' AND '.join(tk_clauses)}",
                tk_params,
            ).fetchall()
            reopen_ids = {tid_r for tid_r, _ in tickets_to_reopen}
            for tk in tk_rows:
                tk_id = str(tk["id"])
                if tk_id in reopen_ids:
                    continue
                owner = str(tk["claimed_by_bee_id"] or "")
                b_row = conn.execute("SELECT state FROM swarm_bees WHERE id = ?", (owner,)).fetchone() if owner else None
                if b_row is not None and str(b_row["state"]) == "running":
                    continue
                updated = _parse_iso(str(tk["updated_at"] or ""))
                if owner == "" or (updated is not None and updated < cutoff) or (b_row is not None and str(b_row["state"]) != "running"):
                    tickets_to_reopen.append((tk_id, "watchdog:orphan_ticket_recovered"))
                    report["orphan_tickets_reopened"] += 1

            tids = [str(task_id)] if task_id else [
                str(r["task_id"]) for r in conn.execute("SELECT DISTINCT task_id FROM superagent_mandates").fetchall()
            ]

        # Execute secondary DB operations outside the lock transaction
        for tk_id, reason in tickets_to_reopen:
            self.frontier.reopen_ticket(tk_id, reason=reason)
        for tid, kind, payload, ttl in signals_to_emit:
            self.board.publish_signal(tid, kind, payload, source_bee_id="watchdog", ttl_seconds=ttl)
        for tid in tids:
            mandate = get_mandate(tid, db_path=self.db_path)
            if mandate is None or mandate.max_token_budget <= 0:
                continue
            ratio = mandate.budget_used_tokens / mandate.max_token_budget
            if ratio >= 0.9:
                stage = "hard_stop" if ratio >= 1.0 else "convergence"
                report["budget_alerts"].append({"task_id": tid, "ratio": round(ratio, 3), "stage": stage})
                self.board.publish_signal(
                    tid,
                    "DirectiveBroadcast",
                    {"reason": f"budget_{stage}", "utilization_ratio": round(ratio, 3)},
                    source_bee_id="watchdog",
                    ttl_seconds=300,
                )

        return report

    def record_http_status_cascade(
        self,
        task_id: str,
        host: str,
        status_codes: list[int],
        *,
        threshold: int = 3,
    ) -> bool:
        """Emit a shared WafThrottleAlert pheromone when 403/429 hits exceed threshold."""
        hits = sum(1 for sc in status_codes if int(sc) in (403, 429, 503))
        if hits >= max(1, int(threshold)):
            self.board.publish_signal(
                task_id,
                "WafThrottleAlert",
                {"status_codes": list(status_codes)[-10:], "waf_hits": hits, "action": "backoff_and_rotate_proxy"},
                host=host,
                source_bee_id="watchdog",
                ttl_seconds=240,
            )
            return True
        return False
