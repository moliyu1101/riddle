"""Riddle 1.0 Unified GlobalEnginePolicy singleton.

Replaces the legacy 8-role ``agent_profiles`` split-brain for Swarm & Super-Agent.
One canonical policy governs every homogeneous SwarmBee and the /chat Super-Agent:
custom directives, reasoning effort, Swarm concurrency/fission/budget ceilings,
autonomous evolution & tool-forge toggles, disabled atomic primitives, and active
skills/MCPs. Edits mirror back to legacy ``worker`` / ``assistant`` profile rows so
any remaining legacy paths stay consistent.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.db.gateway import ensure_schema_once, sync_connection

DEFAULT_POLICY_ID = "default"
VALID_PROMPT_MODES = ("append", "replace", "prepend")
VALID_REASONING_EFFORTS = ("auto", "low", "medium", "high")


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


@dataclass
class GlobalEnginePolicy:
    id: str = DEFAULT_POLICY_ID
    custom_prompt: str = ""
    prompt_mode: str = "append"
    reasoning_effort: str = "auto"
    max_rounds_per_bee: int = 12
    max_active_bees: int = 6
    max_fission_depth: int = 3
    max_token_budget: int = 500000
    auto_evolve_enabled: bool = True
    auto_tool_forge_enabled: bool = True
    auto_tier_routing_enabled: bool = True
    disabled_primitives: list[str] = field(default_factory=list)
    active_skills: list[str] = field(default_factory=list)
    active_mcps: list[str] = field(default_factory=list)
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _row_to_policy(row: Any) -> GlobalEnginePolicy:
    pm = str(row["prompt_mode"] or "append").lower()
    if pm not in VALID_PROMPT_MODES:
        pm = "append"
    re_eff = str(row["reasoning_effort"] or "auto").lower()
    if re_eff not in VALID_REASONING_EFFORTS:
        re_eff = "auto"
    return GlobalEnginePolicy(
        id=str(row["id"] or DEFAULT_POLICY_ID),
        custom_prompt=str(row["custom_prompt"] or ""),
        prompt_mode=pm,
        reasoning_effort=re_eff,
        max_rounds_per_bee=max(2, min(int(row["max_rounds_per_bee"] or 12), 40)),
        max_active_bees=max(1, min(int(row["max_active_bees"] or 6), 32)),
        max_fission_depth=max(0, min(int(row["max_fission_depth"] if row["max_fission_depth"] is not None else 3), 6)),
        max_token_budget=max(1000, int(row["max_token_budget"] or 500000)),
        auto_evolve_enabled=bool(row["auto_evolve_enabled"] if row["auto_evolve_enabled"] is not None else 1),
        auto_tool_forge_enabled=bool(row["auto_tool_forge_enabled"] if row["auto_tool_forge_enabled"] is not None else 1),
        auto_tier_routing_enabled=bool(row["auto_tier_routing_enabled"] if row["auto_tier_routing_enabled"] is not None else 1),
        disabled_primitives=_loads_list(row["disabled_primitives_json"]),
        active_skills=_loads_list(row["active_skills_json"]),
        active_mcps=_loads_list(row["active_mcps_json"]),
        updated_at=str(row["updated_at"] or ""),
    )


def _migrate_from_legacy_worker(conn: Any) -> tuple[str, str, str, list[str], list[str], list[str]]:
    """One-time migration from legacy ``agent_profiles`` ``worker`` row if present."""
    try:
        row = conn.execute(
            "SELECT custom_prompt, prompt_mode, reasoning_effort, bound_skills_json, bound_mcps_json, disabled_tools_json "
            "FROM agent_profiles WHERE key = 'worker' LIMIT 1"
        ).fetchone()
    except Exception:
        return "", "append", "auto", [], [], []
    if row is None:
        return "", "append", "auto", [], [], []
    pm = str(row["prompt_mode"] or "append").lower()
    if pm not in VALID_PROMPT_MODES:
        pm = "append"
    eff = str(row["reasoning_effort"] or "auto").lower()
    if eff not in VALID_REASONING_EFFORTS:
        eff = "auto"
    return (
        str(row["custom_prompt"] or ""),
        pm,
        eff,
        _loads_list(row["disabled_tools_json"]),
        _loads_list(row["bound_skills_json"]),
        _loads_list(row["bound_mcps_json"]),
    )


def _ensure_default_row(db_path: str | Path | None = None) -> GlobalEnginePolicy:
    ensure_schema_once(db_path)
    with sync_connection(db_path, commit=True) as conn:
        row = conn.execute(
            "SELECT * FROM global_engine_policy WHERE id = ? LIMIT 1",
            (DEFAULT_POLICY_ID,),
        ).fetchone()
        if row is not None:
            return _row_to_policy(row)
        custom_prompt, pm, eff, disabled, skills, mcps = _migrate_from_legacy_worker(conn)
        now = _now_iso()
        conn.execute(
            """
            INSERT OR IGNORE INTO global_engine_policy (
                id, custom_prompt, prompt_mode, reasoning_effort,
                max_rounds_per_bee, max_active_bees, max_fission_depth, max_token_budget,
                auto_evolve_enabled, auto_tool_forge_enabled, auto_tier_routing_enabled,
                disabled_primitives_json, active_skills_json, active_mcps_json, updated_at
            ) VALUES (?, ?, ?, ?, 12, 6, 3, 500000, 1, 1, 1, ?, ?, ?, ?)
            """,
            (
                DEFAULT_POLICY_ID,
                custom_prompt,
                pm,
                eff,
                json.dumps(disabled, ensure_ascii=False),
                json.dumps(skills, ensure_ascii=False),
                json.dumps(mcps, ensure_ascii=False),
                now,
            ),
        )
        saved = conn.execute(
            "SELECT * FROM global_engine_policy WHERE id = ? LIMIT 1",
            (DEFAULT_POLICY_ID,),
        ).fetchone()
    return _row_to_policy(saved) if saved is not None else GlobalEnginePolicy()


def get_engine_policy(db_path: str | Path | None = None) -> GlobalEnginePolicy:
    return _ensure_default_row(db_path)


def _sync_legacy_agent_profiles(policy: GlobalEnginePolicy, db_path: str | Path | None = None) -> None:
    """Best-effort mirror of GlobalEnginePolicy back to legacy worker/assistant rows."""
    try:
        eff_val = "" if policy.reasoning_effort == "auto" else policy.reasoning_effort
        with sync_connection(db_path, commit=True) as conn:
            for key in ("worker", "assistant"):
                exists = conn.execute("SELECT key FROM agent_profiles WHERE key = ? LIMIT 1", (key,)).fetchone()
                if exists is None:
                    continue
                conn.execute(
                    """
                    UPDATE agent_profiles
                    SET custom_prompt = ?,
                        prompt_mode = ?,
                        reasoning_effort = ?,
                        max_turns = ?,
                        disabled_tools_json = ?,
                        bound_skills_json = ?,
                        bound_mcps_json = ?,
                        updated_at = ?
                    WHERE key = ?
                    """,
                    (
                        policy.custom_prompt,
                        policy.prompt_mode,
                        eff_val,
                        policy.max_rounds_per_bee,
                        json.dumps(policy.disabled_primitives, ensure_ascii=False),
                        json.dumps(policy.active_skills, ensure_ascii=False),
                        json.dumps(policy.active_mcps, ensure_ascii=False),
                        policy.updated_at,
                        key,
                    ),
                )
    except Exception:
        pass


def update_engine_policy(
    patch: dict[str, Any],
    *,
    db_path: str | Path | None = None,
    sync_legacy: bool = True,
) -> GlobalEnginePolicy:
    cur = _ensure_default_row(db_path)
    pm = str(patch.get("prompt_mode", cur.prompt_mode) or "append").strip().lower()
    if pm not in VALID_PROMPT_MODES:
        raise ValueError(f"Invalid prompt_mode: {pm}")
    eff = str(patch.get("reasoning_effort", cur.reasoning_effort) or "auto").strip().lower()
    if eff not in VALID_REASONING_EFFORTS:
        raise ValueError(f"Invalid reasoning_effort: {eff}")

    custom_prompt = str(patch.get("custom_prompt", cur.custom_prompt) or "")[:12000]
    max_rounds = max(2, min(int(patch.get("max_rounds_per_bee", cur.max_rounds_per_bee) or 12), 40))
    max_bees = max(1, min(int(patch.get("max_active_bees", cur.max_active_bees) or 6), 32))
    raw_depth = patch.get("max_fission_depth", cur.max_fission_depth)
    max_depth = max(0, min(int(raw_depth if raw_depth is not None else 3), 6))
    max_budget = max(1000, int(patch.get("max_token_budget", cur.max_token_budget) or 500000))

    auto_evolve = bool(patch.get("auto_evolve_enabled", cur.auto_evolve_enabled))
    auto_forge = bool(patch.get("auto_tool_forge_enabled", cur.auto_tool_forge_enabled))
    auto_tier = bool(patch.get("auto_tier_routing_enabled", cur.auto_tier_routing_enabled))

    disabled = _loads_list(patch.get("disabled_primitives", cur.disabled_primitives))
    skills = _loads_list(patch.get("active_skills", cur.active_skills))
    mcps = _loads_list(patch.get("active_mcps", cur.active_mcps))
    now = _now_iso()

    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            UPDATE global_engine_policy SET
                custom_prompt = ?,
                prompt_mode = ?,
                reasoning_effort = ?,
                max_rounds_per_bee = ?,
                max_active_bees = ?,
                max_fission_depth = ?,
                max_token_budget = ?,
                auto_evolve_enabled = ?,
                auto_tool_forge_enabled = ?,
                auto_tier_routing_enabled = ?,
                disabled_primitives_json = ?,
                active_skills_json = ?,
                active_mcps_json = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                custom_prompt,
                pm,
                eff,
                max_rounds,
                max_bees,
                max_depth,
                max_budget,
                1 if auto_evolve else 0,
                1 if auto_forge else 0,
                1 if auto_tier else 0,
                json.dumps(disabled, ensure_ascii=False),
                json.dumps(skills, ensure_ascii=False),
                json.dumps(mcps, ensure_ascii=False),
                now,
                DEFAULT_POLICY_ID,
            ),
        )
        row = conn.execute("SELECT * FROM global_engine_policy WHERE id = ? LIMIT 1", (DEFAULT_POLICY_ID,)).fetchone()
    policy = _row_to_policy(row) if row is not None else cur
    if sync_legacy:
        _sync_legacy_agent_profiles(policy, db_path=db_path)
    return policy


def compose_bee_system_prompt(base_prompt: str, policy: GlobalEnginePolicy | None = None) -> str:
    """Merge GlobalEnginePolicy custom prompt into the SwarmBee system prompt."""
    pol = policy or get_engine_policy()
    extra = (pol.custom_prompt or "").strip()
    if not extra:
        return base_prompt
    if pol.prompt_mode == "replace":
        return extra
    if pol.prompt_mode == "prepend":
        return f"{extra}\n\n{base_prompt}"
    return f"{base_prompt}\n\n# 全局策略补充准则\n{extra}"
