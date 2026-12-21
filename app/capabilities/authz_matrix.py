"""Multi-role Authorization Matrix & Semantic JSON Differential Analyzer."""
from __future__ import annotations

import json
from typing import Any

import httpx


def _flatten_keys(obj: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                out.update(_flatten_keys(v, full))
            else:
                out[full] = v
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:5]):
            out.update(_flatten_keys(item, f"{prefix}[{i}]"))
    return out


def semantic_json_similarity(a_text: str, b_text: str) -> dict[str, Any]:
    """Compare two JSON responses semantically by key/value overlap."""
    try:
        a_obj = json.loads(a_text)
        b_obj = json.loads(b_text)
    except Exception:
        a_s, b_s = (a_text or "").strip(), (b_text or "").strip()
        same = bool(a_s and a_s == b_s)
        return {"is_json": False, "exact_match": same, "key_overlap": 1.0 if same else 0.0, "shared_values": 0}

    fa, fb = _flatten_keys(a_obj), _flatten_keys(b_obj)
    ka, kb = set(fa.keys()), set(fb.keys())
    union = ka | kb
    key_overlap = len(ka & kb) / len(union) if union else 0.0
    shared_vals = sum(1 for k in (ka & kb) if fa[k] == fb[k] and fa[k] not in (None, "", 0, False))
    return {
        "is_json": True,
        "exact_match": a_obj == b_obj,
        "key_overlap": round(key_overlap, 3),
        "shared_values": shared_vals,
        "shared_fields": sorted(k for k in (ka & kb) if fa[k] == fb[k])[:15],
    }


def run_authz_matrix(
    endpoints: list[dict[str, Any]],
    role_headers: dict[str, dict[str, str]],
    *,
    owner_role: str = "owner",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Replay each endpoint across multiple role identities and flag cross-role exposure gaps.

    Each endpoint entry: ``{url, method='GET', body=None, sensitive_fields=[]}``.
    ``role_headers`` maps role name (e.g. ``anon``, ``user_b``, ``admin``) to auth header dicts.
    """
    matrix: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    with httpx.Client(timeout=timeout, follow_redirects=False, verify=False) as client:
        for ep in endpoints[:40]:
            url = str(ep.get("url") or "").strip()
            if not url:
                continue
            method = str(ep.get("method") or "GET").upper()
            body = ep.get("body")
            sensitive = [str(f).lower() for f in (ep.get("sensitive_fields") or [])]

            role_results: dict[str, dict[str, Any]] = {}
            for role, hdrs in role_headers.items():
                try:
                    resp = client.request(method, url, headers=dict(hdrs or {}), json=body if isinstance(body, (dict, list)) else None)
                    role_results[role] = {
                        "status": resp.status_code,
                        "len": len(resp.content or b""),
                        "text": (resp.text or "")[:12_000],
                    }
                except Exception as exc:
                    role_results[role] = {"status": 0, "len": 0, "text": "", "error": str(exc)}

            base = role_results.get(owner_role)
            ep_row = {"url": url, "method": method, "roles": {r: {"status": v["status"], "len": v["len"]} for r, v in role_results.items()}}
            matrix.append(ep_row)

            if base and 200 <= base["status"] < 300:
                for role, res in role_results.items():
                    if role == owner_role or not (200 <= res["status"] < 300):
                        continue
                    sim = semantic_json_similarity(base["text"], res["text"])
                    low_body = res["text"].lower()
                    hit_sensitive = [f for f in sensitive if f in low_body]
                    if sim["exact_match"] or (sim["key_overlap"] >= 0.8 and sim["shared_values"] >= 1) or hit_sensitive:
                        findings.append({
                            "url": url,
                            "method": method,
                            "owner_role": owner_role,
                            "bypass_role": role,
                            "owner_status": base["status"],
                            "bypass_status": res["status"],
                            "similarity": sim,
                            "sensitive_hits": hit_sensitive,
                            "kind": "unauthenticated_access" if role.lower() in ("anon", "anonymous", "unauth") else "cross_role_authz_gap",
                        })

    return {
        "ok": True,
        "endpoints_checked": len(matrix),
        "roles": list(role_headers.keys()),
        "matrix": matrix,
        "candidates": findings,
    }


def run_multitenant_broker_matrix(
    endpoints: list[dict[str, Any]],
    role_handles: dict[str, str],
    broker: Any,
    *,
    owner_role: str = "tenant_a",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Resolve opaque Identity Broker handles into ephemeral headers strictly in-memory."""
    resolved_headers: dict[str, dict[str, str]] = {}
    for role, handle in (role_handles or {}).items():
        if handle and hasattr(broker, "resolve_headers"):
            resolved_headers[role] = dict(broker.resolve_headers(handle) or {})
        else:
            resolved_headers[role] = {}
    res = run_authz_matrix(endpoints, resolved_headers, owner_role=owner_role, timeout=timeout)
    res["zero_secret_broker"] = True
    return res
