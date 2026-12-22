"""Riddle 1.0 Mandate policy store & auto pre-approval engine.

Humans define ONLY the Mandate (goal, scope hosts, redline forbidden actions,
optional credentials, and swarm budget ceilings). Inside those boundaries,
non-destructive probes, OOB checks, and PoC verification execute autonomously
without interrupting human attention.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.db.gateway import ensure_schema_once, sync_connection

_DESTRUCTIVE_PATTERNS = re.compile(
    r"(?i)(\brm\s+-[a-z]*r[a-z]*f\b|\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b"
    r"|\bmkfs\b|\bshutdown\b|\breboot\b|\bformat\s+[a-z]:|\bdd\s+if=|\bdelete\s+from\s+\w+\s*(?:;|$)"
    r"|\bcurl\b[^|]*\|\s*(?:sh|bash)\b|\bwget\b[^|]*\|\s*(?:sh|bash)\b)"
)
_READONLY_PROBE_PATTERNS = re.compile(
    r"(?i)(^\s*(?:curl|http|httpx|nmap|subfinder|nuclei|whatweb|ffuf|dirsearch|dig|nslookup|whois|host|python3?\s+-c)\b"
    r"|\b--version\b|\b-I\b|\b-sI\b|\bGET\b|\bHEAD\b|\bOPTIONS\b)"
)
_OOB_PATTERNS = re.compile(r"(?i)(oob|dnslog|interactsh|callback|collaborator|dig\s+|nslookup\s+)")
_POC_VERIFY_PATTERNS = re.compile(r"(?i)(poc|verify|repro|check|probe|pytest|unittest|nuclei\s+-t|sqlmap\s+.*--batch\s+.*--banner)")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    try:
        parsed = json.loads(str(raw or "[]"))
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except Exception:
        pass
    return []


def _extract_hosts(targets: list[str]) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    for t in targets:
        raw = str(t or "").strip()
        if not raw:
            continue
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or raw.split("/")[0]).strip().lower()
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def _extract_command_hosts(command: str) -> list[str]:
    urls = re.findall(r"https?://([A-Za-z0-9._-]+)(?::\d+)?", command or "")
    out: list[str] = []
    seen: set[str] = set()
    for h in urls:
        hl = h.lower()
        if hl not in seen:
            seen.add(hl)
            out.append(hl)
    return out


def _host_in_scope(host: str, scope_hosts: list[str]) -> bool:
    if not scope_hosts:
        return True
    hl = host.lower().strip(".")
    for s in scope_hosts:
        sl = s.lower().strip(".")
        if not sl or sl == "*":
            return True
        if sl.startswith("*."):
            suffix = sl[1:]
            if hl == sl[2:] or hl.endswith(suffix):
                return True
        elif hl == sl or hl.endswith("." + sl):
            return True
    return False


@dataclass
class Mandate:
    id: str
    task_id: str
    goal: str = ""
    scope_hosts: list[str] = field(default_factory=list)
    forbidden_actions: list[str] = field(default_factory=list)
    auto_approve_readonly: bool = True
    auto_approve_oob: bool = True
    auto_approve_poc_verify: bool = True
    max_active_bees: int = 6
    max_fission_depth: int = 3
    max_token_budget: int = 500000
    budget_used_tokens: int = 0
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _row_to_mandate(row: Any) -> Mandate:
    return Mandate(
        id=str(row["id"]),
        task_id=str(row["task_id"]),
        goal=str(row["goal"] or ""),
        scope_hosts=_loads_list(row["scope_hosts_json"]),
        forbidden_actions=_loads_list(row["forbidden_actions_json"]),
        auto_approve_readonly=bool(row["auto_approve_readonly"]),
        auto_approve_oob=bool(row["auto_approve_oob"]),
        auto_approve_poc_verify=bool(row["auto_approve_poc_verify"]),
        max_active_bees=max(1, int(row["max_active_bees"] or 6)),
        max_fission_depth=max(0, int(row["max_fission_depth"] or 3)),
        max_token_budget=max(1000, int(row["max_token_budget"] or 500000)),
        budget_used_tokens=max(0, int(row["budget_used_tokens"] or 0)),
        created_at=str(row["created_at"] or ""),
        updated_at=str(row["updated_at"] or ""),
    )


def upsert_mandate(
    task_id: str,
    *,
    goal: str = "",
    scope_hosts: list[str] | None = None,
    forbidden_actions: list[str] | None = None,
    auto_approve_readonly: bool = True,
    auto_approve_oob: bool = True,
    auto_approve_poc_verify: bool = True,
    max_active_bees: int | None = None,
    max_fission_depth: int | None = None,
    max_token_budget: int | None = None,
    db_path: str | Path | None = None,
) -> Mandate:
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id is required")
    ensure_schema_once(db_path)
    from app.superagent.engine_policy import get_engine_policy

    pol = get_engine_policy(db_path)
    eff_bees = pol.max_active_bees if max_active_bees is None else max_active_bees
    eff_depth = pol.max_fission_depth if max_fission_depth is None else max_fission_depth
    eff_budget = pol.max_token_budget if max_token_budget is None else max_token_budget
    now = _now_iso()
    norm_hosts = _extract_hosts(scope_hosts or [])
    norm_forbidden = [str(x).strip() for x in (forbidden_actions or []) if str(x).strip()]
    existing = get_mandate(tid, db_path=db_path)
    mid = existing.id if existing else f"mnd_{uuid.uuid4().hex[:12]}"
    created_at = existing.created_at if existing else now
    used_tokens = existing.budget_used_tokens if existing else 0
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            INSERT INTO superagent_mandates (
                id, task_id, goal, scope_hosts_json, forbidden_actions_json,
                auto_approve_readonly, auto_approve_oob, auto_approve_poc_verify,
                max_active_bees, max_fission_depth, max_token_budget, budget_used_tokens,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                goal = excluded.goal,
                scope_hosts_json = excluded.scope_hosts_json,
                forbidden_actions_json = excluded.forbidden_actions_json,
                auto_approve_readonly = excluded.auto_approve_readonly,
                auto_approve_oob = excluded.auto_approve_oob,
                auto_approve_poc_verify = excluded.auto_approve_poc_verify,
                max_active_bees = excluded.max_active_bees,
                max_fission_depth = excluded.max_fission_depth,
                max_token_budget = excluded.max_token_budget,
                updated_at = excluded.updated_at
            """,
            (
                mid,
                tid,
                str(goal or "")[:2000],
                json.dumps(norm_hosts, ensure_ascii=False),
                json.dumps(norm_forbidden, ensure_ascii=False),
                1 if auto_approve_readonly else 0,
                1 if auto_approve_oob else 0,
                1 if auto_approve_poc_verify else 0,
                max(1, min(int(eff_bees or 6), 32)),
                max(0, min(int(eff_depth if eff_depth is not None else 3), 6)),
                max(1000, int(eff_budget or 500000)),
                used_tokens,
                created_at,
                now,
            ),
        )
    saved = get_mandate(tid, db_path=db_path)
    assert saved is not None
    return saved


def get_mandate(task_id: str, *, db_path: str | Path | None = None) -> Mandate | None:
    tid = str(task_id or "").strip()
    if not tid:
        return None
    ensure_schema_once(db_path)
    with sync_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM superagent_mandates WHERE task_id = ?", (tid,)).fetchone()
    return _row_to_mandate(row) if row is not None else None


def count_active_mandates(*, db_path: str | Path | None = None) -> int:
    """Count mandates whose parent task is actually active (``running``/``idle``), ignoring pagination."""
    ensure_schema_once(db_path)
    with sync_connection(db_path) as conn:
        try:
            row = conn.execute(
                """
                SELECT COUNT(*) AS c
                FROM superagent_mandates m
                LEFT JOIN tasks t ON m.task_id = t.id
                WHERE LOWER(COALESCE(t.status, '')) IN ('running', 'idle')
                """
            ).fetchone()
        except Exception:
            row = conn.execute("SELECT COUNT(*) AS c FROM superagent_mandates").fetchone()
    return int(row["c"]) if row is not None else 0


def list_mandates(*, limit: int = 100, db_path: str | Path | None = None) -> list[Mandate]:
    ensure_schema_once(db_path)
    with sync_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM superagent_mandates ORDER BY updated_at DESC LIMIT ?",
            (max(1, min(int(limit or 100), 500)),),
        ).fetchall()
    return [_row_to_mandate(r) for r in rows]


def add_mandate_token_usage(task_id: str, tokens: int, *, db_path: str | Path | None = None) -> int:
    tid = str(task_id or "").strip()
    delta = max(0, int(tokens or 0))
    if not tid or delta <= 0:
        return 0
    ensure_schema_once(db_path)
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            "UPDATE superagent_mandates SET budget_used_tokens = COALESCE(budget_used_tokens, 0) + ?, updated_at = ? WHERE task_id = ?",
            (delta, now, tid),
        )
        row = conn.execute("SELECT budget_used_tokens FROM superagent_mandates WHERE task_id = ?", (tid,)).fetchone()
    return int(row["budget_used_tokens"]) if row is not None else 0


def evaluate_mandate_preapproval(
    task_id: str,
    tool: str,
    command: str,
    tier: str,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Decide whether an ``ask``/``judge``-deferred action is pre-authorized by Mandate.

    Never pre-approves ``deny`` tier commands, destructive operations, or explicit
    forbidden keywords declared in the Mandate.
    """
    tid = str(task_id or "").strip()
    cmd = str(command or "").strip()
    if not tid or not cmd:
        return {"preapproved": False, "reason": "no_task_mandate", "mandate_id": ""}
    if str(tier or "").lower() == "deny":
        return {"preapproved": False, "reason": "deny_tier_never_preapproved", "mandate_id": ""}
    if _DESTRUCTIVE_PATTERNS.search(cmd):
        return {"preapproved": False, "reason": "destructive_pattern_blocked", "mandate_id": ""}

    mandate = get_mandate(tid, db_path=db_path)
    if mandate is None:
        return {"preapproved": False, "reason": "mandate_not_configured", "mandate_id": ""}

    low_cmd = cmd.lower()
    for fb in mandate.forbidden_actions:
        if fb and fb.lower() in low_cmd:
            return {"preapproved": False, "reason": f"mandate_forbidden:{fb}", "mandate_id": mandate.id}

    cmd_hosts = _extract_command_hosts(cmd)
    if mandate.scope_hosts and cmd_hosts:
        out_of_scope = [h for h in cmd_hosts if not _host_in_scope(h, mandate.scope_hosts)]
        if out_of_scope:
            return {
                "preapproved": False,
                "reason": f"out_of_scope_host:{out_of_scope[0]}",
                "mandate_id": mandate.id,
            }

    if mandate.budget_used_tokens >= mandate.max_token_budget:
        return {"preapproved": False, "reason": "token_budget_exhausted", "mandate_id": mandate.id}

    tool_low = str(tool or "").lower()
    if mandate.auto_approve_oob and ("oob" in tool_low or _OOB_PATTERNS.search(cmd)):
        return {
            "preapproved": True,
            "reason": f"Mandate({mandate.id}) 预授权：范围内的带外回连检测（OOB）",
            "mandate_id": mandate.id,
        }
    if mandate.auto_approve_poc_verify and ("verify" in tool_low or _POC_VERIFY_PATTERNS.search(cmd)):
        return {
            "preapproved": True,
            "reason": f"Mandate({mandate.id}) 预授权：范围内的无害化 PoC 验证",
            "mandate_id": mandate.id,
        }
    if mandate.auto_approve_readonly and (tool_low in ("http_client", "http_request", "browser_runtime", "asset_discover") or _READONLY_PROBE_PATTERNS.search(cmd)):
        return {
            "preapproved": True,
            "reason": f"Mandate({mandate.id}) 预授权：范围内的只读探测动作",
            "mandate_id": mandate.id,
        }
    return {"preapproved": False, "reason": "requires_human_boundary_decision", "mandate_id": mandate.id}
