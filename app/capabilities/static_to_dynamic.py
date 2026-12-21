"""Greybox/Whitebox Static-to-Dynamic Bridge.

Maps extracted source/JS/APK routes and risky sinks into structured
``Entry -> AuthGuard -> Sink`` records and ready-to-verify hypotheses.
"""
from __future__ import annotations

import re
from typing import Any

_ROUTE_RE = re.compile(
    r"""(?:@(?:app|router)\.(?:get|post|put|delete|patch)|(?:app|router)\.(?:get|post|put|delete|patch)|fetch|axios\.(?:get|post|put|delete))\s*\(\s*["'](/[^"'\s]{1,160})["']""",
    re.I,
)
_AUTH_GUARD_RE = re.compile(r"\b(require_auth|login_required|Depends\(|verify_token|check_role|is_admin|authorize)\b", re.I)
_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str], str, float], ...] = (
    ("command_exec", re.compile(r"\b(os\.system|subprocess\.(?:Popen|run|call)|eval|exec|Runtime\.getRuntime)\b"), "injection_rce", 92.0),
    ("sql_concat", re.compile(r"\b(execute|raw|query)\s*\(\s*f?[\"'].*(?:SELECT|INSERT|UPDATE|DELETE).*(\{|\+|%s)", re.I), "injection_rce", 88.0),
    ("path_file", re.compile(r"\b(open|send_file|readFile|createReadStream)\s*\(", re.I), "file_transfer", 80.0),
    ("outbound_fetch", re.compile(r"\b(requests\.(?:get|post)|httpx\.(?:get|post)|urllib\.request\.urlopen|fetch)\s*\(", re.I), "injection_rce", 76.0),
    ("mass_assign", re.compile(r"(\.update\(\s*request\.|\*\*payload|\*\*data|Object\.assign\()", re.I), "business_logic", 82.0),
    ("secret_literal", re.compile(r"(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|BEGIN (?:RSA )?PRIVATE KEY)"), "unauth_exposure", 90.0),
)


def analyze_static_to_dynamic(
    source_text: str,
    *,
    base_url: str = "",
    filename: str = "",
) -> dict[str, Any]:
    """Extract routes, auth guard presence, risky sinks, and dynamic hypotheses from source code."""
    text = source_text or ""
    lines = text.splitlines()
    routes = sorted(set(_ROUTE_RE.findall(text)))
    has_auth_guard = bool(_AUTH_GUARD_RE.search(text))

    sinks: list[dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        for kind, pat, dim, prio in _SINK_PATTERNS:
            if pat.search(line):
                sinks.append({
                    "kind": kind,
                    "dimension": dim,
                    "priority": prio + (0.0 if has_auth_guard else 6.0),
                    "line": idx,
                    "snippet": line.strip()[:200],
                    "auth_guard_detected": has_auth_guard,
                    "file": filename,
                })

    hypotheses: list[dict[str, Any]] = []
    for r in routes[:15]:
        full_url = (base_url.rstrip("/") + r) if base_url else r
        hypotheses.append({
            "title": f"灰盒路由动态核验: {r}" + (" (未见鉴权守卫)" if not has_auth_guard else ""),
            "target_url": full_url,
            "dimension": "auth_idor" if not has_auth_guard else "business_logic",
            "priority": 86.0 if not has_auth_guard else 68.0,
            "rationale": f"静态分析自 {filename or 'source'} 提取到路由 {r}，auth_guard={has_auth_guard}",
        })
    for s in sinks[:15]:
        hypotheses.append({
            "title": f"危险汇点动态验证 ({s['kind']} @ L{s['line']})",
            "target_url": base_url or filename,
            "dimension": s["dimension"],
            "priority": s["priority"],
            "rationale": s["snippet"],
        })

    return {
        "ok": True,
        "file": filename,
        "routes": routes,
        "auth_guard_detected": has_auth_guard,
        "sinks": sinks[:40],
        "hypotheses": sorted(hypotheses, key=lambda h: -float(h["priority"]))[:25],
    }
