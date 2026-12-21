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


# ── Riddle 1.0: Real Python AST Taint Engine + Optional Semgrep + Swarm Bridge ─
import ast as _ast
import json as _json
import shutil as _shutil
import subprocess as _subprocess
from pathlib import Path as _Path

_PY_TAINT_SINKS: dict[str, tuple[str, str, float]] = {
    "os.system": ("command_exec", "injection_rce", 95.0),
    "os.popen": ("command_exec", "injection_rce", 95.0),
    "subprocess.Popen": ("command_exec", "injection_rce", 92.0),
    "subprocess.run": ("command_exec", "injection_rce", 90.0),
    "subprocess.call": ("command_exec", "injection_rce", 90.0),
    "eval": ("code_exec", "injection_rce", 96.0),
    "exec": ("code_exec", "injection_rce", 96.0),
    "open": ("path_file", "file_transfer", 78.0),
    "requests.get": ("ssrf_outbound", "injection_rce", 80.0),
    "requests.post": ("ssrf_outbound", "injection_rce", 80.0),
    "httpx.get": ("ssrf_outbound", "injection_rce", 80.0),
    "cursor.execute": ("sql_exec", "injection_rce", 88.0),
    "conn.execute": ("sql_exec", "injection_rce", 88.0),
}
_AUTH_DEC_MARKERS = ("require_auth", "login_required", "auth", "permission", "role", "admin", "verify_token")


def _dotted_name(node: _ast.AST) -> str:
    parts: list[str] = []
    cur: _ast.AST = node
    while isinstance(cur, _ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, _ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _analyze_python_ast(source_text: str, filename: str, base_url: str) -> dict[str, Any]:
    try:
        tree = _ast.parse(source_text or "")
    except SyntaxError:
        return {"routes": [], "findings": []}
    routes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for node in _ast.walk(tree):
        if not isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
            continue
        route_path = ""
        http_method = "GET"
        has_auth = False
        for dec in node.decorator_list:
            dname = _dotted_name(dec.func) if isinstance(dec, _ast.Call) else _dotted_name(dec)
            low = dname.lower()
            if any(m in low for m in _AUTH_DEC_MARKERS):
                has_auth = True
            if isinstance(dec, _ast.Call) and any(k in low for k in (".get", ".post", ".put", ".delete", ".patch", ".route")):
                if dec.args and isinstance(dec.args[0], _ast.Constant) and isinstance(dec.args[0].value, str):
                    route_path = dec.args[0].value
                    http_method = low.split(".")[-1].upper()
        for arg in node.args.defaults:
            if isinstance(arg, _ast.Call) and "depends" in _dotted_name(arg.func).lower():
                has_auth = True
        if route_path:
            routes.append({
                "path": route_path,
                "method": http_method,
                "handler": node.name,
                "auth_guard": has_auth,
                "line": node.lineno,
                "file": filename,
            })

        # Track tainted variable names AND their originating function parameters
        taint_origins: dict[str, set[str]] = {
            a.arg: {a.arg} for a in node.args.args if a.arg not in ("self", "cls", "request", "db", "session")
        }
        for sub in _ast.walk(node):
            if isinstance(sub, _ast.Assign):
                val_names = {n.id for n in _ast.walk(sub.value) if isinstance(n, _ast.Name)}
                origins: set[str] = set()
                for vn in val_names:
                    origins |= taint_origins.get(vn, set())
                if origins:
                    for tgt in sub.targets:
                        if isinstance(tgt, _ast.Name):
                            taint_origins.setdefault(tgt.id, set()).update(origins)
            if isinstance(sub, _ast.Call):
                cname = _dotted_name(sub.func)
                sink_meta = _PY_TAINT_SINKS.get(cname)
                if sink_meta is None:
                    for suffix in ("execute",):
                        if cname.endswith(f".{suffix}"):
                            sink_meta = ("sql_exec", "injection_rce", 86.0)
                            break
                if sink_meta is None:
                    continue
                arg_names = {n.id for a in sub.args for n in _ast.walk(a) if isinstance(n, _ast.Name)}
                kw_names = {n.id for kw in sub.keywords for n in _ast.walk(kw.value) if isinstance(n, _ast.Name)}
                hit_set: set[str] = set()
                for vn in (arg_names | kw_names):
                    if vn in taint_origins:
                        hit_set.add(vn)
                        hit_set.update(taint_origins[vn])
                hit_vars = sorted(hit_set)
                is_fstring = any(isinstance(a, _ast.JoinedStr) for a in sub.args)
                if hit_vars or is_fstring:
                    kind, dim, prio = sink_meta
                    full_url = (base_url.rstrip("/") + route_path) if (base_url and route_path) else (route_path or base_url or filename)
                    findings.append({
                        "kind": kind,
                        "dimension": dim,
                        "priority": prio + (0.0 if has_auth else 5.0),
                        "engine": "python_ast",
                        "file": filename,
                        "line": getattr(sub, "lineno", node.lineno),
                        "handler": node.name,
                        "route": route_path,
                        "target_url": full_url,
                        "auth_guard": has_auth,
                        "tainted_vars": hit_vars,
                        "fstring_sink": is_fstring,
                    })
    return {"routes": routes, "findings": findings}


def _try_semgrep(source_dir: _Path) -> list[dict[str, Any]]:
    bin_path = _shutil.which("semgrep")
    if not bin_path:
        return []
    try:
        proc = _subprocess.run(
            [bin_path, "--config=auto", "--json", "--quiet", str(source_dir)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if not proc.stdout:
            return []
        data = _json.loads(proc.stdout)
        out: list[dict[str, Any]] = []
        for r in (data.get("results") or [])[:40]:
            out.append({
                "kind": str(r.get("check_id") or "semgrep_rule"),
                "dimension": "injection_rce",
                "priority": 88.0,
                "engine": "semgrep",
                "file": str(r.get("path") or ""),
                "line": int(((r.get("start") or {}).get("line")) or 0),
                "message": str(((r.get("extra") or {}).get("message")) or "")[:240],
            })
        return out
    except Exception:
        return []


def analyze_source_tree(source_dir: str, *, base_url: str = "", use_semgrep: bool = True) -> dict[str, Any]:
    """Run AST taint/route analysis (plus optional Semgrep) over a source directory or single file."""
    root = _Path(source_dir)
    if not root.exists():
        return {"ok": False, "error": f"source_path_not_found:{source_dir}", "routes": [], "findings": []}

    files = [root] if root.is_file() else [
        p for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() in (".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go")
        and not any(seg in p.parts for seg in ("node_modules", ".git", "__pycache__", "dist", "out"))
    ][:120]

    all_routes: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if fp.suffix.lower() == ".py":
            ar = _analyze_python_ast(text, str(fp), base_url)
            all_routes.extend(ar["routes"])
            all_findings.extend(ar["findings"])
        else:
            res = analyze_static_to_dynamic(text, base_url=base_url, filename=str(fp))
            for r in res["routes"]:
                all_routes.append({"path": r, "method": "GET", "handler": "", "auth_guard": res["auth_guard_detected"], "file": str(fp)})
            for s in res["sinks"]:
                all_findings.append({**s, "engine": "regex_fallback", "target_url": (base_url.rstrip("/") + "/") if base_url else str(fp)})

    semgrep_hits = _try_semgrep(root) if (use_semgrep and root.is_dir()) else []
    all_findings.extend(semgrep_hits)
    all_findings.sort(key=lambda x: -float(x.get("priority") or 0))
    return {
        "ok": True,
        "engine": "ast+semgrep" if semgrep_hits else "ast",
        "files_scanned": len(files),
        "routes": all_routes[:100],
        "findings": all_findings[:80],
        "semgrep_used": bool(semgrep_hits),
    }


def emit_swarm_tickets_from_audit(task_id: str, audit_result: dict[str, Any], *, db_path: str | _Path | None = None) -> list[str]:
    """Convert whitebox AST/Semgrep findings into dynamic greybox SwarmTickets."""
    from app.swarm.frontier import SwarmFrontier

    frontier = SwarmFrontier(db_path=db_path)
    created: list[str] = []
    for item in (audit_result.get("findings") or [])[:20]:
        target_url = str(item.get("target_url") or item.get("route") or "")
        tk = frontier.enqueue_ticket(
            task_id=task_id,
            kind="whitebox_dynamic",
            target_url=target_url,
            title=f"灰盒污点验证：{item.get('kind')} @ L{item.get('line', 0)}",
            objective=f"基于静态分析 ({item.get('engine')}) 定位 {item.get('file')}:{item.get('line')}，构造无害化动态 PoC 并执行负对照校验",
            priority=float(item.get("priority") or 170.0),
            context=item,
            dedup_surface=False,
        )
        if tk is not None:
            created.append(tk.id)
    return created
