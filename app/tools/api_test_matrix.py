"""契约驱动的自动测试矩阵：OpenAPI / JS 接口清单 → 安全用例 → 执行判定。

- ``build_test_matrix`` 基于 OpenAPI/契约端点生成三类低侵入用例：
  1. 未授权访问探测（受保护接口匿名 GET，预期 401/403）；
  2. 参数边界/对象引用变异（id/userId/orderId 等 0/1/2 替换，观察越权与差异）；
  3. 写方法（POST/PUT/PATCH/DELETE）仅生成计划，默认不执行，需 ``allow_write=True``。
- ``run_test_matrix`` 通过执行器 http_request 实际发送（受 Program Profile / dry_run / 限速约束），
  自动归类 protected / candidate / blocked / skipped，并产出可写入 finding 证据链的候选列表。
- ``auto_contract_matrix`` 自动探测 OpenAPI 或 JS/SourceMap 契约后执行矩阵（无人工挑选接口）。
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

_ID_PARAM_RE = re.compile(r"(?i)(?:^|_)(?:id|uid|userid|orderid|tenantid|deptid|accountid|memberid|no)$|(?:id|uid)$")
_SENSITIVE_BODY_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|id[_-]?card|mobile|phone|email|"
    r"admin|internal|private|jwt|session|auth)"
)
_LOGIN_FORM_RE = re.compile(r"(?i)<input[^>]+type=[\"']?password|请登录|sign\s*in|login", re.I)
_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def _origin_of(url: str) -> str:
    p = urlsplit(url if "://" in (url or "") else f"https://{url or ''}")
    return f"{p.scheme}://{p.netloc}" if p.netloc else ""


def _with_query(url: str, params: dict[str, Any]) -> str:
    if not params:
        return url
    p = urlsplit(url)
    pairs = []
    for k, v in params.items():
        if v is None:
            continue
        pairs.append((str(k), str(v)))
    qs = urlencode(pairs)
    new_query = (p.query + "&" + qs).strip("&") if p.query else qs
    return urlunsplit((p.scheme, p.netloc, p.path, new_query, p.fragment))


def _path_with_param(path: str, param: str, value: str) -> str:
    if "{" + param + "}" in path:
        return path.replace("{" + param + "}", value)
    return path


def build_test_matrix(
    endpoints: list[dict[str, Any]],
    *,
    base_url: str = "",
    include_write: bool = False,
    max_endpoints: int = 30,
) -> dict[str, Any]:
    """把接口契约清单转换为结构化测试矩阵（含安全性分层与写方法门控）。"""
    origin = _origin_of(base_url)
    cases: list[dict[str, Any]] = []
    skipped_write: list[dict[str, Any]] = []
    count = 0
    for ep in endpoints or []:
        if not isinstance(ep, dict):
            continue
        if count >= max(1, min(int(max_endpoints or 30), 100)):
            break
        method = str(ep.get("method") or "GET").upper()
        raw_url = str(ep.get("url") or ep.get("path") or "").strip()
        if not raw_url:
            continue
        if not raw_url.startswith(("http://", "https://")):
            if not origin:
                continue
            raw_url = origin + (raw_url if raw_url.startswith("/") else "/" + raw_url)
        params = [str(p) for p in (ep.get("params") or []) if str(p)]
        auth_required = bool(ep.get("auth_required", True))
        summary = str(ep.get("summary") or "")[:120]
        base_case = {
            "endpoint": raw_url,
            "method": method,
            "params": params,
            "auth_required": auth_required,
            "summary": summary,
        }
        count += 1

        if method in _WRITE_METHODS:
            write_case = {
                **base_case,
                "id": f"write:{method}:{raw_url}",
                "kind": "write_method",
                "safe": False,
                "expected": "requires_authorization",
                "json_body": {p: "riddle_probe" for p in params[:3]} if params else {},
            }
            if include_write:
                cases.append(write_case)
            else:
                skipped_write.append(write_case)
            continue

        if auth_required:
            anon_url = raw_url
            for p in params:
                anon_url = _path_with_param(anon_url, p, "1")
            cases.append({
                **base_case,
                "id": f"unauth:{method}:{raw_url}",
                "kind": "auth_bypass",
                "url": anon_url,
                "safe": True,
                "expected": "deny_401_403",
            })

        id_params = [p for p in params if _ID_PARAM_RE.search(p)]
        for p in id_params[:3]:
            for val in ("0", "1", "2"):
                cases.append({
                    **base_case,
                    "id": f"idor:{method}:{raw_url}:{p}={val}",
                    "kind": "idor_boundary",
                    "url": _with_query(_path_with_param(raw_url, p, val), {k: "1" for k in params if k not in ("id", p) and not _ID_PARAM_RE.search(k)}),
                    "safe": True,
                    "param": p,
                    "value": val,
                    "expected": "diff_or_forbidden",
                })

        probe_params = [p for p in params if p not in id_params][:2]
        if probe_params:
            probe_map = {p: "__riddle_probe__" for p in probe_params}
            cases.append({
                **base_case,
                "id": f"probe:{method}:{raw_url}",
                "kind": "param_probe",
                "url": _with_query(_path_with_param(raw_url, probe_params[0], "__riddle_probe__"), probe_map),
                "safe": True,
                "param": probe_params[0],
                "expected": "reflect_or_error",
            })

    return {
        "ok": True,
        "origin": origin,
        "endpoint_count": count,
        "cases": cases[:120],
        "skipped_write_cases": skipped_write[:40],
        "summary": {
            "total_cases": len(cases),
            "auth_bypass": sum(1 for c in cases if c["kind"] == "auth_bypass"),
            "idor_boundary": sum(1 for c in cases if c["kind"] == "idor_boundary"),
            "param_probe": sum(1 for c in cases if c["kind"] == "param_probe"),
            "write_cases": sum(1 for c in cases if c["kind"] == "write_method"),
            "write_skipped": len(skipped_write),
        },
    }


def _body_text(res: dict[str, Any]) -> str:
    body = res.get("body") or res.get("response_body") or ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "ignore")
    return str(body or "")


def _judge_case(case: dict[str, Any], res: dict[str, Any]) -> dict[str, Any]:
    status = int(res.get("status_code") or 0)
    body = _body_text(res)
    body_l = body.lower()
    kind = case.get("kind")
    if kind == "auth_bypass":
        if status in (401, 403):
            return {"verdict": "protected", "reason": f"匿名访问被拒绝 HTTP {status}"}
        if status == 0 and not res.get("ok"):
            return {"verdict": "error", "reason": str(res.get("error") or "请求失败")[:200]}
        if 200 <= status < 400 and body and not _LOGIN_FORM_RE.search(body) and not res.get("redirect_chain"):
            candidate = bool(_SENSITIVE_BODY_RE.search(body) or len(body) >= 80)
            return {
                "verdict": "candidate" if candidate else "info",
                "reason": f"受保护接口匿名可达 HTTP {status}（bingo）" if candidate else f"匿名可达但未识别敏感内容 HTTP {status}",
            }
        return {"verdict": "protected", "reason": "匿名访问被重定向至登录或返回登录页"}
    if kind == "idor_boundary":
        if status in (401, 403):
            return {"verdict": "protected", "reason": f"越权边界值被拒绝 HTTP {status}"}
        if 200 <= status < 300 and (_SENSITIVE_BODY_RE.search(body) or len(body) > 0):
            return {
                "verdict": "candidate",
                "reason": f"对象参数 {case.get('param')}={case.get('value')} 返回 HTTP {status}，需人工/差分确认归属",
            }
        return {"verdict": "info", "reason": f"返回 HTTP {status}"}
    if kind == "param_probe":
        reflected = "__riddle_probe__" in body
        if status >= 500:
            return {"verdict": "candidate", "reason": f"异常输入触发 HTTP {status}，疑似参数处理缺陷"}
        if reflected:
            return {"verdict": "info", "reason": "探针值被原样反射，需进一步验证输出上下文"}
        return {"verdict": "info", "reason": f"返回 HTTP {status}，未观察异常"}
    if kind == "write_method":
        return {"verdict": "executed", "reason": f"写方法已执行 HTTP {status}"}
    return {"verdict": "info", "reason": f"HTTP {status}"}


def run_test_matrix(
    executor: Any,
    cases: list[dict[str, Any]],
    *,
    max_cases: int = 12,
    allow_write: bool = False,
) -> dict[str, Any]:
    """执行测试矩阵；写方法默认跳过，所有请求经执行器 Program Profile/限速/出网守卫。"""
    tested = 0
    blocked = 0
    skipped = 0
    candidates: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    for case in (cases or [])[: max(1, min(int(max_cases or 12), 50))]:
        if case.get("kind") == "write_method" and not allow_write:
            skipped += 1
            results.append({"id": case.get("id"), "kind": case.get("kind"), "verdict": "skipped",
                            "reason": "写方法默认不自动执行（allow_write=false）"})
            continue
        method = str(case.get("method") or "GET").upper()
        if method in _WRITE_METHODS and not allow_write:
            skipped += 1
            continue
        kwargs: dict[str, Any] = {"method": method, "headers": case.get("headers") or {}, "follow_redirects": True, "timeout": 15}
        if case.get("json_body") is not None:
            kwargs["json_body"] = case["json_body"]
        try:
            res = executor.http_request(str(case.get("url") or case.get("endpoint") or ""), **kwargs)
        except Exception as exc:  # noqa: BLE001
            res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        tested += 1
        if res.get("blocked"):
            blocked += 1
            verdict = {"verdict": "blocked", "reason": str(res.get("error") or "被护栏拦截")[:200]}
        else:
            verdict = _judge_case(case, res)
        item = {
            "id": case.get("id"), "kind": case.get("kind"), "method": method,
            "url": case.get("url") or case.get("endpoint"), "status_code": int(res.get("status_code") or 0),
            **verdict,
        }
        results.append(item)
        if verdict.get("verdict") == "candidate":
            candidates.append(item)
    return {
        "ok": True,
        "tested": tested,
        "blocked": blocked,
        "skipped": skipped,
        "candidate_count": len(candidates),
        "candidates": candidates[:20],
        "results": results[:50],
    }


def auto_contract_matrix(
    executor: Any,
    *,
    url: str = "",
    spec_text: str = "",
    include_write: bool = False,
    max_cases: int = 12,
    max_endpoints: int = 20,
) -> dict[str, Any]:
    """自动发现契约（OpenAPI/JS/SourceMap）并执行测试矩阵。"""
    audit = executor.audit_api_contracts(url=url, spec_text=spec_text)
    if not isinstance(audit, dict) or not audit.get("ok"):
        return {
            "ok": False,
            "error": str((audit or {}).get("error") if isinstance(audit, dict) else "契约解析失败"),
            "audit": audit if isinstance(audit, dict) else {},
        }
    endpoints = audit.get("endpoints") or []
    matrix = build_test_matrix(
        endpoints, base_url=url or audit.get("base_url") or "", include_write=include_write,
        max_endpoints=max_endpoints,
    )
    run = run_test_matrix(executor, matrix["cases"], max_cases=max_cases, allow_write=include_write)
    return {
        "ok": True,
        "contract_type": audit.get("contract_type") or "",
        "endpoint_count": audit.get("endpoint_count") or len(endpoints),
        "unauth_count": len(audit.get("unauth_endpoints") or []),
        "matrix_summary": matrix["summary"],
        "run": run,
        "evidence_hint": (
            "candidate 仅代表需确认线索：请用双账号/响应对比复核归属并补齐最小证据后再 submit_finding"
            if run.get("candidate_count") else "未发现明显未授权/越权候选，可切换其他接口或收敛"
        ),
    }
