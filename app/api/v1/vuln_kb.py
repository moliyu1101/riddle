"""Upgraded Vulnerability Knowledge Base & Parallel Online Intel API (/api/v1/vuln-kb/*)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.agents.component_fingerprints import (
    COMPONENT_FINGERPRINTS,
    detect_component_signals,
    list_component_rules,
)
from app.db.gateway import ensure_schema_once, sync_connection
from app.fusion.vuln_lookup_engine import lookup_component_vulns

router = APIRouter(prefix="/vuln-kb", tags=["vuln-kb-1.0"])


class VulnLookupRequest(BaseModel):
    text: str = ""
    url: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    online: bool = True


@router.get("/fingerprints")
def get_vuln_kb_fingerprints() -> dict[str, Any]:
    rules = list_component_rules()
    return {
        "ok": True,
        "count": len(rules),
        "eol_tracked_count": sum(1 for r in rules if r.get("eol_max_version")),
        "items": rules,
    }


@router.post("/lookup")
def post_vuln_kb_lookup(body: VulnLookupRequest) -> dict[str, Any]:
    signals = detect_component_signals(body.text or "", headers=body.headers or None, url=body.url or "")
    res = lookup_component_vulns(signals, online=bool(body.online))
    return {"ok": True, "signals_detected": len(signals), **res}


@router.get("/stats")
def get_vuln_kb_stats() -> dict[str, Any]:
    ensure_schema_once()
    cve_count = 0
    knowledge_count = 0
    exp_count = 0
    with sync_connection() as conn:
        tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "intel" in tbls:
            for r in conn.execute(
                "SELECT kind, COUNT(*) AS c FROM intel WHERE kind IN ('cve_feed', 'knowledge') "
                "AND COALESCE(confidence, '') != 'revoked' GROUP BY kind"
            ).fetchall():
                if r["kind"] == "cve_feed":
                    cve_count = int(r["c"] or 0)
                elif r["kind"] == "knowledge":
                    knowledge_count = int(r["c"] or 0)
        if "knowledge_experiences" in tbls:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM knowledge_experiences WHERE COALESCE(status, 'active') IN ('active', 'promoted')"
            ).fetchone()
            exp_count = int(row["c"] or 0) if row else 0
    return {
        "ok": True,
        "fingerprint_rules": len(COMPONENT_FINGERPRINTS),
        "eol_tracked_rules": sum(1 for r in COMPONENT_FINGERPRINTS if r.eol_max_version),
        "local_cve_feed": cve_count,
        "active_knowledge_articles": knowledge_count,
        "active_experiences": exp_count,
    }
