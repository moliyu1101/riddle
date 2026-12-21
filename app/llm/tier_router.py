"""Zero-config Capability-Tiered Model Router for Riddle 1.0.

Replaces legacy human-defined 4-role routing (planner/worker/reviewer/judge) with
automatic capability & complexity tiering:
- ``fast``     : triage, classification, shallow recon, and budget-preservation fallback (>=80%)
- ``standard`` : routine active probing and multi-step exploration
- ``deep``     : blind peer verification, complex exploit chains (depth >= 2), whitebox audit
- ``vision``   : screenshots, DOM visual verification, and OCR/captcha inspection

Humans only supply API keys/endpoints. The router automatically probes latency,
classifies tiers, tracks live error rates, trips circuit breakers on failing nodes,
and downgrades non-critical work to ``fast`` when budget utilization reaches 80%.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from app.db.gateway import ensure_schema_once, sync_connection

VALID_TIERS = ("fast", "standard", "deep", "vision")
_FAST_HINTS = ("mini", "flash", "lite", "haiku", "turbo", "small", "nano", "fast", "8b", "7b", "3b")
_DEEP_HINTS = ("o1", "o3", "o4", "r1", "reasoner", "opus", "pro", "thinking", "coder", "max", "70b", "671b", "405b", "2.5-pro")
_VISION_HINTS = ("vision", "vl", "4o", "gpt-4.1", "gemini", "claude-3", "claude-4", "pixtral", "qwen-vl", "glm-4v")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(raw: str) -> datetime | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def infer_model_tier(
    model_name: str,
    *,
    latency_ms: int = 0,
    supports_vision: bool = False,
) -> str:
    """Automatically classify a model into fast / standard / deep / vision."""
    low = str(model_name or "").lower()
    if supports_vision and any(k in low for k in ("-vl", "vision", "4v", "pixtral")):
        return "vision"
    if any(k in low for k in _DEEP_HINTS):
        return "deep"
    if any(k in low for k in _FAST_HINTS) or (0 < latency_ms <= 650):
        return "fast"
    return "standard"


def infer_supports_vision(model_name: str) -> bool:
    low = str(model_name or "").lower()
    return any(k in low for k in _VISION_HINTS)


def _row_to_profile(r: Any) -> dict[str, Any]:
    until = str(r["circuit_open_until"] or "")
    dt_until = _parse_iso(until)
    is_open = bool(dt_until and dt_until > datetime.now(timezone.utc))
    return {
        "endpoint_id": str(r["endpoint_id"]),
        "model_name": str(r["model_name"] or ""),
        "auto_tier": str(r["auto_tier"] or "standard"),
        "supports_tools": bool(r["supports_tools"]),
        "supports_vision": bool(r["supports_vision"]),
        "latency_ms": int(r["latency_ms"] or 0),
        "success_rate": round(float(r["success_rate"] if r["success_rate"] is not None else 1.0), 4),
        "total_calls": int(r["total_calls"] or 0),
        "failed_calls": int(r["failed_calls"] or 0),
        "error_streak": int(r["error_streak"] or 0),
        "circuit_open": is_open,
        "circuit_open_until": until,
        "probed_at": str(r["probed_at"] or ""),
    }


def upsert_model_tier_profile(
    endpoint_id: str,
    model_name: str,
    *,
    latency_ms: int = 0,
    supports_tools: bool = True,
    supports_vision: bool | None = None,
    auto_tier: str = "",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    ensure_schema_once(db_path)
    vis = infer_supports_vision(model_name) if supports_vision is None else bool(supports_vision)
    tier = auto_tier if auto_tier in VALID_TIERS else infer_model_tier(model_name, latency_ms=latency_ms, supports_vision=vis)
    now = _now_iso()
    with sync_connection(db_path, commit=True) as conn:
        conn.execute(
            """
            INSERT INTO model_tier_profiles (
                endpoint_id, model_name, auto_tier, supports_tools, supports_vision,
                latency_ms, success_rate, total_calls, failed_calls, error_streak,
                circuit_open_until, probed_at
            ) VALUES (?, ?, ?, ?, ?, ?, 1.0, 0, 0, 0, '', ?)
            ON CONFLICT(endpoint_id) DO UPDATE SET
                model_name = excluded.model_name,
                auto_tier = excluded.auto_tier,
                supports_tools = excluded.supports_tools,
                supports_vision = excluded.supports_vision,
                latency_ms = excluded.latency_ms,
                probed_at = excluded.probed_at
            """,
            (str(endpoint_id), str(model_name), tier, 1 if supports_tools else 0, 1 if vis else 0, max(0, int(latency_ms)), now),
        )
        row = conn.execute("SELECT * FROM model_tier_profiles WHERE endpoint_id = ? LIMIT 1", (str(endpoint_id),)).fetchone()
    return _row_to_profile(row)


def record_endpoint_outcome(
    endpoint_id: str,
    *,
    succeeded: bool,
    latency_ms: int = 0,
    circuit_threshold: int = 3,
    cooldown_seconds: int = 120,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    ensure_schema_once(db_path)
    now = datetime.now(timezone.utc)
    with sync_connection(db_path, commit=True) as conn:
        row = conn.execute("SELECT * FROM model_tier_profiles WHERE endpoint_id = ? LIMIT 1", (str(endpoint_id),)).fetchone()
        if row is None:
            return None
        total = int(row["total_calls"] or 0) + 1
        failed = int(row["failed_calls"] or 0) + (0 if succeeded else 1)
        streak = 0 if succeeded else int(row["error_streak"] or 0) + 1
        sr = max(0.0, (total - failed) / max(1, total))
        cur_lat = int(row["latency_ms"] or 0)
        new_lat = int(latency_ms) if latency_ms > 0 and cur_lat == 0 else (int(cur_lat * 0.7 + latency_ms * 0.3) if latency_ms > 0 else cur_lat)
        open_until = "" if succeeded else (
            (now + timedelta(seconds=cooldown_seconds)).isoformat() if streak >= circuit_threshold else str(row["circuit_open_until"] or "")
        )
        conn.execute(
            """
            UPDATE model_tier_profiles
            SET total_calls = ?, failed_calls = ?, error_streak = ?,
                success_rate = ?, latency_ms = ?, circuit_open_until = ?
            WHERE endpoint_id = ?
            """,
            (total, failed, streak, round(sr, 4), new_lat, open_until, str(endpoint_id)),
        )
        updated = conn.execute("SELECT * FROM model_tier_profiles WHERE endpoint_id = ? LIMIT 1", (str(endpoint_id),)).fetchone()
    return _row_to_profile(updated) if updated is not None else None


def list_model_tier_profiles(*, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    ensure_schema_once(db_path)
    with sync_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM model_tier_profiles ORDER BY auto_tier ASC, latency_ms ASC").fetchall()
    return [_row_to_profile(r) for r in rows]


def _load_configured_endpoints() -> list[dict[str, Any]]:
    """Read configured LLM profiles/models from the existing settings store."""
    try:
        from app.settings_service import list_llm_profiles_sync  # type: ignore

        items = list_llm_profiles_sync()
        if isinstance(items, list):
            return items
    except Exception:
        pass
    try:
        from app.db.gateway import sync_connection as _sc

        with _sc() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = 'llm_profiles' LIMIT 1").fetchone()
            if row:
                import json

                data = json.loads(str(row[0] or "[]"))
                if isinstance(data, list):
                    return data
    except Exception:
        pass
    return []


def probe_and_classify_endpoints(
    *,
    endpoints: list[dict[str, Any]] | None = None,
    prober: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Probe latency/reachability of enabled endpoints and auto-classify tiers."""
    eps = endpoints if endpoints is not None else _load_configured_endpoints()
    results: list[dict[str, Any]] = []
    for ep in eps:
        if not isinstance(ep, dict):
            continue
        eid = str(ep.get("id") or ep.get("name") or ep.get("model") or "").strip()
        model = str(ep.get("model") or ep.get("default_model") or eid).strip()
        if not eid:
            continue
        lat_ms = 0
        ok = True
        if prober is not None:
            t0 = time.perf_counter()
            probe = prober(ep) or {}
            lat_ms = int(probe.get("latency_ms") or (time.perf_counter() - t0) * 1000)
            ok = bool(probe.get("ok", True))
        else:
            # Lightweight connectivity check when base_url is configured
            base_url = str(ep.get("base_url") or "").strip()
            if base_url.startswith(("http://", "https://")):
                import httpx

                t0 = time.perf_counter()
                try:
                    with httpx.Client(timeout=4.0, verify=False) as client:
                        client.get(f"{base_url.rstrip('/')}/models")
                    lat_ms = int((time.perf_counter() - t0) * 1000)
                except Exception:
                    ok = False
                    lat_ms = int((time.perf_counter() - t0) * 1000)
        prof = upsert_model_tier_profile(eid, model, latency_ms=lat_ms, db_path=db_path)
        record_endpoint_outcome(eid, succeeded=ok, latency_ms=lat_ms, db_path=db_path)
        results.append(prof)
    items = list_model_tier_profiles(db_path=db_path)
    return {"ok": True, "probed": len(results), "items": items}


def target_tier_for_ticket(
    ticket_kind: str,
    depth: int = 0,
    budget_ratio: float = 0.0,
    *,
    needs_vision: bool = False,
) -> tuple[str, bool]:
    """Return ``(desired_tier, downgraded_for_budget)``."""
    kind = str(ticket_kind or "").lower()
    if needs_vision:
        return "vision", False
    if kind in ("verify_peer", "code_audit", "exploit_chain") or int(depth or 0) >= 2:
        return "deep", False
    if float(budget_ratio or 0.0) >= 0.80:
        return "fast", True
    if kind in ("triage", "summary", "classify", "session_heal"):
        return "fast", False
    return "standard", False


def select_model_for_ticket(
    ticket_kind: str,
    depth: int = 0,
    budget_ratio: float = 0.0,
    *,
    needs_vision: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Automatically select the best healthy endpoint for a ticket."""
    desired, downgraded = target_tier_for_ticket(ticket_kind, depth=depth, budget_ratio=budget_ratio, needs_vision=needs_vision)
    profiles = list_model_tier_profiles(db_path=db_path)
    healthy = [p for p in profiles if not p["circuit_open"]]
    if not healthy:
        return {"selected": None, "desired_tier": desired, "downgraded_for_budget": downgraded, "reason": "no_healthy_endpoints"}

    fallback_order = {
        "fast": ("fast", "standard", "deep", "vision"),
        "standard": ("standard", "fast", "deep", "vision"),
        "deep": ("deep", "standard", "fast", "vision"),
        "vision": ("vision", "deep", "standard", "fast"),
    }[desired]

    for tier in fallback_order:
        matches = [p for p in healthy if p["auto_tier"] == tier or (tier == "vision" and p["supports_vision"])]
        if matches:
            matches.sort(key=lambda x: (-x["success_rate"], x["latency_ms"]))
            chosen = matches[0]
            return {
                "selected": chosen,
                "desired_tier": desired,
                "matched_tier": tier,
                "downgraded_for_budget": downgraded,
                "reason": "tier_match" if tier == desired else f"fallback_from_{desired}_to_{tier}",
            }
    chosen = healthy[0]
    return {"selected": chosen, "desired_tier": desired, "matched_tier": chosen["auto_tier"], "downgraded_for_budget": downgraded, "reason": "any_healthy"}
