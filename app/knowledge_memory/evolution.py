"""Autonomous Continuous Evolution Engine for Riddle 1.0.

Zero-human closed-loop learning after every SwarmTicket:
1. Credit assignment — rewards/penalizes recalled experience IDs from the ticket.
2. Positive distillation — verified findings become sanitized, precondition-checked playbooks.
3. Negative distillation — disproved false positives / soft-404 traps become anti-patterns.
4. Evasion distillation — successful probes after WafThrottleAlert become bypass memories.
5. Darwinian pruning — low-reliability unlocked experiences auto-archive.
6. Autonomous Skill Promotion — high-reliability cross-host experiences pass the
   offline Replay Guard (no secret leakage, no conflict with high-confidence anti-pattern)
   and auto-promote into standard ``skills_packages/auto-<slug>/SKILL.md`` packages.
7. VulnIntel compilation — compiles high-CVSS / KEV advisories directly into executable
   experience records & optional read-only probe specs (consumed by ``verify_chain``).
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.db.gateway import resolve_sync_db_path
from app.knowledge_memory.vector_store import VectorExperienceStore, log_evolution_event

_SECRET_PATTERNS = re.compile(
    r"(?i)(authorization\s*:\s*bearer\s+[A-Za-z0-9._\-+=/]{8,}"
    r"|cookie\s*:\s*[^\r\n]+"
    r"|x-api-key\s*:\s*[^\r\n]+"
    r"|sk-[A-Za-z0-9]{16,}"
    r"|ghp_[A-Za-z0-9]{20,})"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_NEG_SIGNALS = ("false positive", "假阳性", "误报", "软 404", "soft 404", "soft-404", "honeypot", "蜜罐", "disproved", "证伪", "不可利用")
_AUTH_HEADER_RE = re.compile(r"(?im)^((?:cookie|authorization|x-api-key|x-auth-token|token)\s*:\s*).+$")


def sanitize_experience_text(text: str, *, host: str = "") -> str:
    """Strip hostnames, IPv4 addresses, and live auth headers before storing experiences."""
    s = str(text or "").strip()
    if not s:
        return ""
    if host and "." in host:
        s = re.sub(re.escape(host), "<TARGET_HOST>", s, flags=re.IGNORECASE)
    s = _IP_RE.sub("<TARGET_IP>", s)
    s = _AUTH_HEADER_RE.sub(r"\1<REDACTED>", s)
    s = _SECRET_PATTERNS.sub("<REDACTED>", s)
    return s


def _extract_host(url_or_host: str) -> str:
    raw = str(url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return (urlparse(raw).hostname or "").strip().lower()
    return raw.split("/")[0].split(":")[0].strip().lower()


def _detect_fingerprint_label(text: str, host: str = "") -> str:
    try:
        from app.agents.intel import detect_fingerprints

        fps = detect_fingerprints(text, host)
        if fps:
            return str(fps[0]).removeprefix("fp_")
    except Exception:
        pass
    low = str(text or "").lower()
    for kw in ("nacos", "druid", "swagger", "actuator", "shiro", "grafana", "jenkins", "weblogic", "thinkphp", "ruoyi", "solr", "zabbix", "elasticsearch", "wordpress", "graphql", "jwt", "idor"):
        if kw in low:
            return kw
    return "generic_web"


def verify_evolution_replay_guard(
    exp: dict[str, Any],
    store: VectorExperienceStore,
    *,
    eval_cases: list[dict[str, Any]] | None = None,
) -> tuple[bool, str]:
    """Static text/secret/conflict guard before promoting an experience to a SkillPackage.

    Explicitly separates static text validation (``text_guard_passed``) from real
    offline replay evaluation (``offline_eval_passed`` is ``None`` when no cases ran).
    """
    summary = str(exp.get("method_summary") or "").strip()
    payload = str(exp.get("payload_template") or "")
    if len(summary) < 12:
        return False, "summary_too_short"
    blob = f"{summary}\n{payload}"
    if _SECRET_PATTERNS.search(blob):
        return False, "credential_leak_detected"
    # Check conflict against high-confidence negative anti-patterns on the same fingerprint
    fp = str(exp.get("fingerprint") or "").strip()
    if fp and fp != "generic_web":
        negs = store.list_experiences(polarity="negative", status="active", q=fp, limit=10)
        for neg in negs:
            if neg["reliability"] >= 0.85 and neg["fail_count"] == 0 and neg["success_count"] >= 3:
                if neg["method_summary"][:40].lower() == summary[:40].lower():
                    return False, f"conflicts_with_antipattern:{neg['id']}"
    if eval_cases:
        eval_res = run_experience_offline_eval(exp["id"], eval_cases, db_path=store.db_path)
        if not eval_res.get("offline_eval_passed"):
            return False, f"offline_eval_failed:{eval_res.get('passed', 0)}/{eval_res.get('total', 0)}"
        return True, "offline_eval_passed"
    return True, "text_guard_passed_no_replay"


def run_experience_offline_eval(
    exp_id: str,
    eval_cases: list[dict[str, Any]],
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run deterministic offline replay evaluation cases against an experience."""
    store = VectorExperienceStore(db_path=db_path)
    exp = store.get_experience(exp_id)
    if exp is None:
        return {"ok": False, "offline_eval_passed": None, "total": 0, "passed": 0, "failed": 0, "reason": "experience_not_found"}
    if not eval_cases:
        return {"ok": True, "offline_eval_passed": None, "total": 0, "passed": 0, "failed": 0, "reason": "not_evaluated"}
    passed = 0
    failed = 0
    details: list[dict[str, Any]] = []
    haystack = f"{exp.get('fingerprint', '')} {exp.get('method_summary', '')} {exp.get('payload_template', '')}".lower()
    for case in eval_cases:
        expect_match = bool(case.get("expect_match", True))
        must_contain = [str(k).lower() for k in (case.get("must_contain") or []) if str(k).strip()]
        must_not_contain = [str(k).lower() for k in (case.get("must_not_contain") or []) if str(k).strip()]
        matched = all(k in haystack for k in must_contain) and not any(k in haystack for k in must_not_contain)
        ok = matched == expect_match
        if ok:
            passed += 1
        else:
            failed += 1
        details.append({"case": str(case.get("name") or "")[:60], "ok": ok})
    total = passed + failed
    all_passed = failed == 0 and total > 0
    log_evolution_event(
        "offline_eval",
        f"经验离线回放评测：{passed}/{total} 通过（{'PASS' if all_passed else 'FAIL'}）",
        experience_id=exp_id,
        target_ref=str(exp.get("fingerprint") or ""),
        detail={"passed": passed, "failed": failed, "total": total, "offline_eval_passed": all_passed},
        db_path=db_path,
    )
    return {
        "ok": True,
        "text_guard_passed": True,
        "offline_eval_passed": all_passed,
        "total": total,
        "passed": passed,
        "failed": failed,
        "details": details,
    }


def maybe_promote_to_skill(
    exp_id: str,
    *,
    db_path: str | Path | None = None,
    skills_root: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Auto-promote a high-reliability cross-host positive experience to a SkillPackage."""
    store = VectorExperienceStore(db_path=db_path)
    exp = store.get_experience(exp_id)
    if exp is None:
        return {"ok": False, "promoted": False, "reason": "experience_not_found"}
    if exp["status"] == "promoted":
        return {"ok": True, "promoted": True, "skill_name": exp["promoted_skill"], "reason": "already_promoted"}
    if exp["polarity"] != "positive" and not force:
        return {"ok": True, "promoted": False, "reason": "only_positive_auto_promoted"}

    sc = int(exp["success_count"])
    rel = float(exp["reliability"])
    host_cnt = len(exp.get("distinct_hosts") or [])
    if not force:
        eligible = ((sc >= 3 and host_cnt >= 2) or sc >= 5) and rel >= 0.80
        if not eligible:
            return {
                "ok": True,
                "promoted": False,
                "reason": f"threshold_not_met(success={sc},hosts={host_cnt},rel={rel:.2f})",
            }

    guard_ok, guard_reason = verify_evolution_replay_guard(exp, store)
    if not guard_ok:
        return {"ok": False, "promoted": False, "reason": guard_reason}

    fp_slug = re.sub(r"[^a-z0-9]+", "-", str(exp["fingerprint"] or "play").lower()).strip("-")[:24] or "play"
    short_hash = hashlib.sha1(exp_id.encode("utf-8")).hexdigest()[:6]
    skill_name = f"auto-{fp_slug}-{short_hash}"

    if skills_root is not None:
        root = skills_root
    else:
        env_dir = os.environ.get("RIDDLE_SKILLS_DATA_DIR", "").strip()
        root = Path(env_dir) if env_dir else (Path(resolve_sync_db_path(db_path)).resolve().parent / "promoted_skills")
    skill_dir = root / skill_name
    skill_dir.mkdir(parents=True, exist_ok=True)
    title = f"[自进化] {exp['fingerprint']} {exp['kind']}"
    desc = sanitize_experience_text(exp["method_summary"])[:140]
    pre_lines = "\n".join(f"- `{k}` = `{v}`" for k, v in (exp.get("preconditions") or {}).items()) or "- 通用适用"
    skill_md = (
        f"---\n"
        f"name: {skill_name}\n"
        f"title: {title}\n"
        f"description: {desc}\n"
        f"tags: [auto-evolved, {fp_slug}, {exp['kind']}]\n"
        f"---\n\n"
        f"# {title}\n\n"
        f"## 来源与可靠性\n"
        f"- 自动晋升自经验 `{exp_id}`（成功 {sc} 次 · 跨目标 {host_cnt} 个 · 可靠性 {rel:.0%}）\n\n"
        f"## 前置条件\n{pre_lines}\n\n"
        f"## 标准化方法论\n{exp['method_summary']}\n\n"
        f"## 载荷模板（已脱敏）\n```\n{exp['payload_template'] or '(按目标上下文构造只读验证探针)'}\n```\n\n"
        f"## 判定标准\n- 成功判据：{exp['success_criteria'] or '拿到真实越界或敏感业务数据'}\n"
        f"- 失败判据：{exp['failure_criteria'] or '统一 200 软 404 或无实质影响'}\n"
    )
    (skill_dir / "SKILL.md").write_text(skill_md, encoding="utf-8")
    store.mark_promoted(exp_id, skill_name)
    log_evolution_event(
        "skill_promoted",
        f"高可靠经验自动晋升为技能包：{skill_name}",
        experience_id=exp_id,
        target_ref=skill_name,
        detail={"success_count": sc, "distinct_hosts": host_cnt, "reliability": rel, "guard": guard_reason},
        db_path=db_path,
    )
    return {"ok": True, "promoted": True, "skill_name": skill_name, "reason": guard_reason}


def distill_from_bee_result(
    task_id: str,
    ticket: Any,
    bee_result: Any,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Post-ticket autonomous evolution hook invoked by SwarmEngine."""
    from app.superagent.engine_policy import get_engine_policy

    pol = get_engine_policy(db_path)
    if not pol.auto_evolve_enabled:
        return {"ok": True, "skipped": "auto_evolve_disabled"}

    store = VectorExperienceStore(db_path=db_path)
    t_id = str(getattr(ticket, "id", "") or "")
    t_kind = str(getattr(ticket, "kind", "") or "")
    t_host = _extract_host(getattr(ticket, "host", "") or getattr(ticket, "target_url", ""))
    t_url = str(getattr(ticket, "target_url", "") or "")
    t_title = str(getattr(ticket, "title", "") or "")
    summary = str(getattr(bee_result, "summary", "") or "")
    status = str(getattr(bee_result, "status", "") or "")
    facts = list(getattr(bee_result, "facts", None) or [])
    candidates = list(getattr(bee_result, "candidates", None) or [])
    pos_recalled_raw = getattr(bee_result, "recalled_positive_ids", None)
    if pos_recalled_raw is not None:
        recalled_pos_ids = list(pos_recalled_raw)
    else:
        recalled_pos_ids = list(getattr(bee_result, "recalled_experience_ids", None) or [])

    actions: dict[str, Any] = {"ok": True, "credit_updated": 0, "distilled_ids": [], "promoted": [], "pruned": 0}
    if status in ("protocol_error", "incomplete", "error", "blocked", "timeout", "waiting_input"):
        # Invalid protocol outputs, blocked/waiting runs, timeouts, or exhausted rounds NEVER learn or credit
        actions["skipped_reason"] = f"non_terminal_or_invalid_status:{status}"
        return actions

    low_sum = f"{summary} {' '.join(str(x) for x in facts)}".lower()
    is_disproved = any(sig in low_sum for sig in _NEG_SIGNALS)
    has_explicit_verified_cand = any(isinstance(c, dict) and bool(c.get("verified")) for c in candidates)
    has_verify_evidence = bool(getattr(bee_result, "verified_confirmed", False) or (facts and candidates))
    is_peer_verified = status == "done" and not is_disproved and (
        has_explicit_verified_cand or (t_kind == "verify_peer" and has_verify_evidence)
    )

    # 1. Closed-loop credit assignment on POSITIVE recalled experiences ONLY (never credit/penalize anti-patterns here)
    for eid in dict.fromkeys(str(x) for x in recalled_pos_ids if x):
        exp_obj = store.get_experience(eid)
        if exp_obj is None or str(exp_obj.get("polarity") or "positive") != "positive":
            continue
        ev_id = f"ticket:{t_id}:exp:{eid}" if t_id else ""
        if is_peer_verified:
            res_fb = store.record_outcome(
                eid,
                succeeded=True,
                host=t_host,
                event_id=ev_id,
                task_id=task_id,
                source_ref=f"ticket:{t_id}" if t_id else "",
            )
            if res_fb.get("applied"):
                actions["credit_updated"] += 1
            promo = maybe_promote_to_skill(eid, db_path=db_path)
            if promo.get("promoted") and promo.get("reason") != "already_promoted":
                actions["promoted"].append(promo["skill_name"])
        elif status == "failed" or is_disproved:
            res_fb = store.record_outcome(
                eid,
                succeeded=False,
                host=t_host,
                event_id=ev_id,
                task_id=task_id,
                source_ref=f"ticket:{t_id}" if t_id else "",
            )
            if res_fb.get("applied"):
                actions["credit_updated"] += 1

    blob = f"{t_title} {t_url} {summary} {' '.join(str(x) for x in facts[:6])}"
    fp = _detect_fingerprint_label(blob, t_host)
    src_ref = f"ticket:{t_id}" if t_id else ""

    # 2. Positive distillation (strictly requires peer-verified confirmation or explicit verified=True candidate)
    if is_peer_verified:
        cand = candidates[0] if candidates and isinstance(candidates[0], dict) else {}
        payload_tpl = sanitize_experience_text(str(cand.get("poc") or cand.get("payload") or t_url), host=t_host)
        method_sum = sanitize_experience_text(
            f"[{t_title}] {summary}" + (f" | 关键事实: {'; '.join(str(f) for f in facts[:3])}" if facts else ""),
            host=t_host,
        )
        probe_spec: dict[str, Any] = {}
        if cand.get("probe_path"):
            probe_spec = {
                "label": str(cand.get("title") or fp)[:60],
                "method": "GET",
                "path": str(cand["probe_path"]),
                "expect": list(cand.get("expect") or []),
            }
        rec = store.store_experience(
            kind=str(cand.get("vuln_type") or "verified_technique")[:48],
            fingerprint=fp,
            preconditions={"framework": fp} if fp != "generic_web" else {},
            method_summary=method_sum,
            payload_template=payload_tpl,
            success_criteria=str(cand.get("success_criteria") or "独立盲测复现取得真实影响证据"),
            failure_criteria="仅状态码 200 或模板回显",
            polarity="positive",
            origin="distilled",
            source_task_id=task_id,
            source_ref=src_ref,
            host=t_host,
            probe_spec=probe_spec,
        )
        actions["distilled_ids"].append(rec["id"])
        log_evolution_event(
            "distill_positive",
            f"盲测通过自动蒸馏正向经验：{fp}",
            source_task_id=task_id,
            experience_id=rec["id"],
            target_ref=fp,
            detail={"ticket_kind": t_kind, "host_redacted": True, "deduplicated": bool(rec.get("deduplicated"))},
            db_path=db_path,
        )

    # 3. Negative anti-pattern distillation (disproved FP / trap)
    elif is_disproved or (t_kind == "verify_peer" and status == "failed"):
        method_sum = sanitize_experience_text(f"[避坑] {t_title}：{summary}", host=t_host)
        rec = store.store_experience(
            kind="anti_pattern",
            fingerprint=fp,
            preconditions={"framework": fp} if fp != "generic_web" else {},
            method_summary=method_sum,
            payload_template=sanitize_experience_text(t_url, host=t_host),
            success_criteria="跳过假阳性并节省 Token",
            failure_criteria="已证伪或软 404/蜜罐特征",
            polarity="negative",
            origin="distilled",
            source_task_id=task_id,
            source_ref=src_ref,
            host=t_host,
        )
        actions["distilled_ids"].append(rec["id"])
        log_evolution_event(
            "distill_negative",
            f"自动沉淀负向避坑记忆：{fp}",
            source_task_id=task_id,
            experience_id=rec["id"],
            target_ref=fp,
            detail={"ticket_kind": t_kind, "deduplicated": bool(rec.get("deduplicated"))},
            db_path=db_path,
        )

    # 4. Evasion distillation (succeeded despite active WAF throttle on this host)
    try:
        from app.swarm.board import SwarmBoard

        if status == "done" and not is_disproved and t_host:
            waf = SwarmBoard(db_path=db_path).active_waf_throttle(task_id, t_host)
            if waf is not None:
                rec = store.store_experience(
                    kind="waf_evasion",
                    fingerprint=fp,
                    preconditions={"waf_throttled": "true"},
                    method_summary=sanitize_experience_text(f"[WAF 绕过] {t_title} 限流后恢复探测：{summary}", host=t_host),
                    payload_template="",
                    success_criteria="在限流环境下稳定返回有效响应",
                    polarity="evasion",
                    origin="distilled",
                    source_task_id=task_id,
                    source_ref=src_ref,
                    host=t_host,
                )
                actions["distilled_ids"].append(rec["id"])
                log_evolution_event(
                    "distill_evasion",
                    f"自动沉淀 WAF 绕过经验：{fp}",
                    source_task_id=task_id,
                    experience_id=rec["id"],
                    target_ref=fp,
                    db_path=db_path,
                )
    except Exception:
        pass

    # 5. Darwinian pruning
    actions["pruned"] = store.prune_low_reliability()
    return actions


def compile_vulnintel_to_experiences(
    items: list[dict[str, Any]],
    *,
    db_path: str | Path | None = None,
    min_cvss: float = 7.0,
) -> dict[str, Any]:
    """Compile high-severity / KEV advisories into condition-checked executable experiences."""
    store = VectorExperienceStore(db_path=db_path)
    existing_fps = {e["fingerprint"].lower() for e in store.list_experiences(origin="cve_compiled", limit=500)}
    compiled = 0
    skipped = 0
    for item in items or []:
        if not isinstance(item, dict):
            skipped += 1
            continue
        cve_id = str(item.get("cve_id") or item.get("id") or "").strip()
        if not cve_id:
            skipped += 1
            continue
        cvss = float(item.get("cvss") or 0.0)
        is_kev = bool(item.get("kev"))
        if not is_kev and cvss < min_cvss:
            skipped += 1
            continue
        products = [str(p).strip().lower() for p in (item.get("products") or []) if str(p).strip()]
        fp = f"{cve_id} {products[0]}".strip() if products else cve_id
        if fp.lower() in existing_fps:
            skipped += 1
            continue
        summary = str(item.get("summary") or cve_id).strip()[:500]
        probe_path = str(item.get("probe_path") or "").strip()
        probe_spec = (
            {"label": cve_id, "method": "GET", "path": probe_path, "expect": list(item.get("expect") or [])}
            if probe_path.startswith("/")
            else {}
        )
        rec = store.store_experience(
            kind="cve_advisory",
            fingerprint=fp,
            preconditions={"product": products[0]} if products else {},
            method_summary=f"[{cve_id} · CVSS {cvss:.1f}{' · KEV' if is_kev else ''}] {summary}",
            payload_template=probe_path,
            success_criteria="结合版本范围与只读响应特征确认受影响，禁止破坏性利用",
            polarity="positive",
            origin="cve_compiled",
            probe_spec=probe_spec,
        )
        existing_fps.add(fp.lower())
        compiled += 1
        log_evolution_event(
            "cve_compiled",
            f"情报自动编译为可执行经验：{cve_id}",
            experience_id=rec["id"],
            target_ref=cve_id,
            detail={"cvss": cvss, "kev": is_kev, "products": products[:3]},
            db_path=db_path,
        )
    return {"ok": True, "compiled": compiled, "skipped": skipped}
