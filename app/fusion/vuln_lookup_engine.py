"""Parallel Local Vuln KB + Live Online CVE Lookup Engine (EOL-Aware).

Triggered automatically by Worker & SwarmBee whenever tool outputs reveal any
of the 60+ framework/component signals (IIS, Tomcat, Serv-U, Spring, Nacos, etc.).

Runs two branches concurrently via ``ThreadPoolExecutor``:
1. Local KB branch: ``Intel(kind='cve_feed')`` + ``Intel(kind='knowledge')`` +
   active ``VectorExperienceStore`` entries + component baseline CVEs.
2. Online Intel branch (optional, injected ``fetcher`` supported for offline tests):
   NVD 2.0 keyword search + GitHub Security Advisories (GHSA), returning:
   - latest disclosures (sorted newest first)
   - total public CVE count (``total_results``)
   - official verification reference links
   And automatically upserts online hits back into local ``Intel(kind='cve_feed')``
   so every search continuously enriches the platform vulnerability database!
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlencode

from app.db.gateway import ensure_schema_once, sync_connection
from app.fusion import vulnintel

_CACHE_LOCK = threading.Lock()
_LOOKUP_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CACHE_TTL_SECONDS = 900.0  # 15 min per component+version
_MAX_CACHE_ENTRIES = 512

Fetcher = Callable[[str, dict, dict], dict]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_http_get_json(url: str, params: dict, headers: dict, *, timeout: float = 5.0) -> dict[str, Any]:
    import urllib.request

    full_url = f"{url}?{urlencode(params)}" if params else url
    req = urllib.request.Request(full_url, headers={"User-Agent": "Riddle-1.0-VulnIntel/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"items": parsed}


def query_nvd_by_keyword(
    keyword: str,
    *,
    fetcher: Fetcher | None = None,
    limit: int = 10,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Query NVD 2.0 by keyword for total CVE count and latest high-signal disclosures."""
    kw = str(keyword or "").strip()
    if not kw:
        return {"source": "nvd", "total_results": 0, "items": [], "ok": False}
    params = {"keywordSearch": kw, "resultsPerPage": max(1, min(int(limit or 10), 25))}
    try:
        fn = fetcher or (lambda u, p, h: _default_http_get_json(u, p, h, timeout=timeout))
        payload = fn(vulnintel.NVD_URL, params, {"Accept": "application/json"})
        if not isinstance(payload, dict):
            return {"source": "nvd", "total_results": 0, "items": [], "ok": False}
        total = int(payload.get("totalResults") or 0)
        parsed = vulnintel.parse_nvd(payload)
        parsed.sort(key=lambda x: (str(x.get("published") or ""), float(x.get("cvss") or 0.0)), reverse=True)
        return {
            "source": "nvd",
            "ok": True,
            "total_results": max(total, len(parsed)),
            "items": parsed[:limit],
        }
    except Exception as exc:
        return {"source": "nvd", "ok": False, "error": f"{type(exc).__name__}: {exc}", "total_results": 0, "items": []}


def query_ghsa_by_keyword(
    keyword: str,
    *,
    fetcher: Fetcher | None = None,
    limit: int = 8,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Query GitHub Security Advisories for recent disclosures & official reference links."""
    kw = str(keyword or "").strip()
    if not kw:
        return {"source": "ghsa", "total_results": 0, "items": [], "ok": False}
    params = {"per_page": max(1, min(int(limit or 8), 20)), "type": "reviewed", "affects": kw}
    try:
        fn = fetcher or (lambda u, p, h: _default_http_get_json(u, p, h, timeout=timeout))
        payload = fn(vulnintel.GHSA_URL, params, {"Accept": "application/vnd.github+json"})
        raw_list = payload.get("items") if isinstance(payload, dict) else payload
        if not isinstance(raw_list, list):
            return {"source": "ghsa", "ok": True, "total_results": 0, "items": []}
        items: list[dict[str, Any]] = []
        for adv in raw_list[:limit]:
            if not isinstance(adv, dict):
                continue
            cve_id = str(adv.get("cve_id") or adv.get("ghsa_id") or "").strip()
            if not cve_id:
                continue
            cvss_obj = adv.get("cvss") or {}
            score = float(cvss_obj.get("score") or 0.0) if isinstance(cvss_obj, dict) else 0.0
            items.append(
                {
                    "cve_id": cve_id,
                    "summary": str(adv.get("summary") or adv.get("description") or "")[:360],
                    "cvss": score,
                    "published": str(adv.get("published_at") or ""),
                    "products": [kw],
                    "references": [str(adv.get("html_url") or "")] if adv.get("html_url") else [],
                    "source": "ghsa",
                }
            )
        return {"source": "ghsa", "ok": True, "total_results": len(raw_list), "items": items}
    except Exception as exc:
        return {"source": "ghsa", "ok": False, "error": f"{type(exc).__name__}: {exc}", "total_results": 0, "items": []}


def upsert_cve_feed_items(items: list[dict[str, Any]], *, db_path: str | Path | None = None) -> int:
    """Idempotently enrich local ``intel`` (kind='cve_feed') from online lookups (sync SQLite)."""
    if not items:
        return 0
    ensure_schema_once(db_path)
    saved = 0
    now = _now_iso()
    try:
        with sync_connection(db_path, commit=True) as conn:
            tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "intel" not in tbls:
                return 0
            for item in items:
                cve_id = str(item.get("cve_id") or "").strip()
                if not cve_id:
                    continue
                dh = "cve:" + hashlib.sha1(cve_id.lower().encode("utf-8", errors="ignore")).hexdigest()[:16]
                summary = f"{cve_id} (CVSS {float(item.get('cvss') or 0.0):.1f}): {str(item.get('summary') or '')[:320]}"
                payload_str = json.dumps(item, ensure_ascii=False)
                existing = conn.execute(
                    "SELECT id, hit_count FROM intel WHERE kind = 'cve_feed' AND match_key = ? LIMIT 1",
                    (cve_id,),
                ).fetchone()
                if existing is not None:
                    conn.execute(
                        "UPDATE intel SET payload = ?, summary = ?, hit_count = COALESCE(hit_count, 1) + 1, "
                        "last_seen = ? WHERE id = ?",
                        (payload_str, summary[:500], now, existing["id"]),
                    )
                else:
                    conn.execute(
                        "INSERT INTO intel (id, kind, match_key, dedup_hash, payload, summary, source_host, "
                        "source_task_id, confidence, hit_count, first_seen, last_seen) "
                        "VALUES (?, 'cve_feed', ?, ?, ?, ?, ?, '', 'verified', 1, ?, ?)",
                        (uuid.uuid4().hex, cve_id, dh, payload_str, summary[:500], str(item.get("source") or "online"), now, now),
                    )
                saved += 1
    except Exception:
        return saved
    return saved


def _query_local_kb_for_signal(sig: dict[str, Any], *, db_path: str | Path | None = None) -> dict[str, Any]:
    """Query local ``intel`` (cve_feed & knowledge) + ``knowledge_experiences`` + baseline CVEs."""
    kw = str(sig.get("cpe_keyword") or sig.get("display_name") or "").lower().strip()
    short_tok = kw.split()[0] if kw else ""
    ver = str(sig.get("version") or "").strip()
    cves: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for b in sig.get("baseline_cves") or []:
        cid = str(b.get("cve_id") or "")
        if cid and cid not in seen_ids:
            seen_ids.add(cid)
            cves.append({**b, "source": "baseline_kb", "published": str(b.get("published") or "")})

    kb_articles: list[dict[str, Any]] = []
    exp_hits: list[dict[str, Any]] = []
    try:
        ensure_schema_once(db_path)
        with sync_connection(db_path) as conn:
            tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "intel" in tbls and short_tok:
                like = f"%{short_tok}%"
                rows = conn.execute(
                    "SELECT kind, match_key, summary, payload, confidence FROM intel "
                    "WHERE kind IN ('cve_feed', 'knowledge') AND COALESCE(confidence, '') != 'revoked' "
                    "AND (LOWER(match_key) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(payload) LIKE ?) "
                    "ORDER BY last_seen DESC LIMIT 20",
                    (like, like, like),
                ).fetchall()
                for r in rows:
                    try:
                        pl = json.loads(str(r["payload"] or "{}"))
                    except Exception:
                        pl = {}
                    if r["kind"] == "knowledge":
                        if pl.get("enabled") is False or pl.get("revoked"):
                            continue
                        kb_articles.append({"match_key": str(r["match_key"] or ""), "summary": str(r["summary"] or "")})
                    else:
                        cid = str(pl.get("cve_id") or r["match_key"] or "")
                        if cid and cid not in seen_ids:
                            vr = pl.get("version_ranges")
                            v_status = vulnintel.evaluate_version_range(ver, vr) if (ver and vr) else "unknown"
                            if v_status == "unaffected":
                                continue
                            seen_ids.add(cid)
                            cves.append(
                                {
                                    "cve_id": cid,
                                    "cvss": float(pl.get("cvss") or 0.0),
                                    "published": str(pl.get("published") or ""),
                                    "summary": str(pl.get("summary") or r["summary"] or "")[:320],
                                    "references": list(pl.get("references") or []),
                                    "kev": bool(pl.get("kev")),
                                    "version_status": v_status,
                                    "source": "local_cve_feed",
                                }
                            )
    except Exception:
        pass

    try:
        from app.knowledge_memory.vector_store import VectorExperienceStore

        store = VectorExperienceStore(db_path=db_path)
        for ex in store.recall_verified_experiences(
            f"{sig.get('display_name', '')} {short_tok}",
            {"framework": sig.get("id", "")},
            top_k=3,
            require_preconditions=False,
            min_similarity=0.12,
        ):
            exp_hits.append(
                {
                    "id": ex["id"],
                    "fingerprint": ex.get("fingerprint"),
                    "method_summary": str(ex.get("method_summary") or "")[:200],
                    "polarity": ex.get("polarity"),
                }
            )
    except Exception:
        pass

    cves.sort(key=lambda x: (bool(x.get("kev")), str(x.get("published") or ""), float(x.get("cvss") or 0.0)), reverse=True)
    return {"cves": cves, "kb_articles": kb_articles, "experiences": exp_hits}


def _build_injected_directive(
    signals: list[dict[str, Any]],
    *,
    total_cve_count: int,
    latest_disclosures: list[dict[str, Any]],
    local_kb_count: int,
    eol_warnings: list[str],
    refs: list[str],
) -> str:
    comp_labels = [
        f"{s['display_name']} {s['version']}".strip() + (" [EOL]" if s.get("is_eol") else "")
        for s in signals
    ]
    lines = [
        f"【强制联网搜洞指令 · 检测到组件信号：{', '.join(comp_labels)}】",
        f"- 漏洞情报汇总：公开漏洞总量≈{total_cve_count} 条｜本地漏洞库/经验命中 {local_kb_count} 条（已并行检索并自动回写本地漏洞库）。",
    ]
    if eol_warnings:
        lines.append("- EOL 平台警示（EOL 平台 ≠ 无新洞）：" + "；".join(eol_warnings[:3]))
    if latest_disclosures:
        top_str = "；".join(
            f"{d['cve_id']}(CVSS {float(d.get('cvss') or 0):.1f}{'/' + str(d.get('published'))[:10] if d.get('published') else ''})"
            for d in latest_disclosures[:6]
        )
        lines.append(f"- 最新披露与高危优先：{top_str}")
    if refs:
        lines.append("- 官方参考与核验资料：" + " , ".join(refs[:5]))
    lines.append("- 执行要求：不得因旧版本/EOL 假设“没有新漏洞”；请结合最新披露 CVE、本地历史库与官方参考，仅使用只读/无害特征验证确认真实受影响范围与 PoC 证据。")
    return "\n".join(lines)


def lookup_component_vulns(
    signals: list[dict[str, Any]],
    *,
    online: bool = True,
    fetcher: Fetcher | None = None,
    db_path: str | Path | None = None,
    timeout: float = 4.5,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Run parallel Local KB + Online (NVD/GHSA) lookup for detected component signals."""
    if not signals:
        return {
            "ok": True,
            "components": [],
            "eol_warnings": [],
            "total_cve_count": 0,
            "latest_disclosures": [],
            "local_kb_hits": [],
            "online_hits": [],
            "experience_hits": [],
            "verification_references": [],
            "enriched_local_count": 0,
            "injected_directive": "",
        }

    # Check cache only when no custom fetcher is injected
    cache_key = ""
    if use_cache and fetcher is None:
        cache_key = "|".join(sorted(f"{s.get('id')}:{s.get('version')}:{int(online)}" for s in signals))
        with _CACHE_LOCK:
            hit = _LOOKUP_CACHE.get(cache_key)
            if hit and (time.time() - hit[0]) < _CACHE_TTL_SECONDS:
                return hit[1]

    local_cves: list[dict[str, Any]] = []
    kb_hits: list[dict[str, Any]] = []
    exp_hits: list[dict[str, Any]] = []
    online_cves: list[dict[str, Any]] = []
    online_total = 0
    eol_warnings: list[str] = []
    refs: list[str] = []

    for s in signals:
        if s.get("eol_warning"):
            eol_warnings.append(str(s["eol_warning"]))

    with ThreadPoolExecutor(max_workers=min(8, max(2, len(signals) * 3))) as pool:
        local_futs = [pool.submit(_query_local_kb_for_signal, s, db_path=db_path) for s in signals]
        online_futs = []
        if online:
            for s in signals[:4]:  # Cap concurrent online queries per tool call
                kw = str(s.get("cpe_keyword") or s.get("display_name") or "").strip()
                if kw:
                    online_futs.append(pool.submit(query_nvd_by_keyword, kw, fetcher=fetcher, limit=8, timeout=timeout))
                    online_futs.append(pool.submit(query_ghsa_by_keyword, kw, fetcher=fetcher, limit=6, timeout=timeout))

        for fut in as_completed(local_futs):
            try:
                res = fut.result()
                local_cves.extend(res["cves"])
                kb_hits.extend(res["kb_articles"])
                exp_hits.extend(res["experiences"])
            except Exception:
                pass
        for fut in as_completed(online_futs):
            try:
                res = fut.result()
                online_total += int(res.get("total_results") or 0)
                online_cves.extend(res.get("items") or [])
            except Exception:
                pass

    # Auto-enrich local CVE database from online findings
    enriched = upsert_cve_feed_items(online_cves, db_path=db_path) if online_cves else 0

    # Deduplicate disclosures & sort newest + highest severity first
    dedup: dict[str, dict[str, Any]] = {}
    for item in [*online_cves, *local_cves]:
        cid = str(item.get("cve_id") or "").strip()
        if not cid:
            continue
        if cid not in dedup:
            dedup[cid] = item
        for ref in (item.get("references") or []):
            r_s = str(ref or "").strip()
            if r_s and r_s not in refs:
                refs.append(r_s)

    latest_disclosures = sorted(
        dedup.values(),
        key=lambda x: (bool(x.get("kev")), str(x.get("published") or ""), float(x.get("cvss") or 0.0)),
        reverse=True,
    )[:15]
    total_cve_count = max(len(dedup), online_total)
    local_kb_count = len(local_cves) + len(kb_hits) + len(exp_hits)

    directive = _build_injected_directive(
        signals,
        total_cve_count=total_cve_count,
        latest_disclosures=latest_disclosures,
        local_kb_count=local_kb_count,
        eol_warnings=eol_warnings,
        refs=refs,
    )
    out = {
        "ok": True,
        "components": [
            {
                "id": s["id"],
                "display_name": s["display_name"],
                "category": s["category"],
                "version": s.get("version") or "",
                "is_eol": bool(s.get("is_eol")),
                "eol_warning": s.get("eol_warning") or "",
            }
            for s in signals
        ],
        "eol_warnings": eol_warnings,
        "total_cve_count": total_cve_count,
        "online_total_results": online_total,
        "latest_disclosures": latest_disclosures,
        "local_kb_hits": kb_hits[:10],
        "online_hits": online_cves[:12],
        "experience_hits": exp_hits[:8],
        "verification_references": refs[:12],
        "enriched_local_count": enriched,
        "injected_directive": directive,
    }
    if cache_key:
        with _CACHE_LOCK:
            if len(_LOOKUP_CACHE) >= _MAX_CACHE_ENTRIES:
                now_ts = time.time()
                expired = [k for k, (ts, _) in _LOOKUP_CACHE.items() if (now_ts - ts) >= _CACHE_TTL_SECONDS]
                for k in expired:
                    _LOOKUP_CACHE.pop(k, None)
                if len(_LOOKUP_CACHE) >= _MAX_CACHE_ENTRIES:
                    oldest_key = min(_LOOKUP_CACHE, key=lambda k: _LOOKUP_CACHE[k][0])
                    _LOOKUP_CACHE.pop(oldest_key, None)
            _LOOKUP_CACHE[cache_key] = (time.time(), out)
    return out


def clear_lookup_cache() -> None:
    with _CACHE_LOCK:
        _LOOKUP_CACHE.clear()
