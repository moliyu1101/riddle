"""业务流程自动探索：从页面/浏览器快照识别表单与多步流程，生成状态机测试计划与低风险探针。

- ``parse_page_snapshot`` 支持 browser_action 页面结构或原始 HTML 文本，抽取表单/输入/链接；
- ``plan_workflow_tests`` 结合现有业务状态机模式生成流程清单与用例（GET 只读探针自动执行，写操作默认仅规划）；
- ``auto_workflow_explore(executor, url=...)`` 自动抓取页面并完成探索与安全探针执行。
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from app.agents.state_machine import detect_flow_patterns

_FORM_RE = re.compile(r"(?is)<form\b([^>]*)>(.*?)</form>")
_ACTION_RE = re.compile(r'(?i)\baction\s*=\s*["\']([^"\']*)["\']')
_METHOD_RE = re.compile(r'(?i)\bmethod\s*=\s*["\']?([a-zA-Z]+)')
_INPUT_RE = re.compile(r"(?is)<(?:input|select|textarea)\b[^>]*>")
_NAME_RE = re.compile(r'(?i)\bname\s*=\s*["\']([^"\']+)["\']')
_TYPE_RE = re.compile(r'(?i)\btype\s*=\s*["\']?([a-zA-Z]+)')
_HREF_RE = re.compile(r'(?is)<a\b[^>]*\bhref\s*=\s*["\']([^"\']+)["\']')


def parse_page_snapshot(*, html: str = "", snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
    """从 HTML 或 browser_action 快照提取页面结构（forms/inputs/links/text）。"""
    forms: list[dict[str, Any]] = []
    links: list[str] = []
    page_url = str((snapshot or {}).get("url") or "")
    if html:
        for fm in _FORM_RE.finditer(html):
            attrs, inner = fm.group(1) or "", fm.group(2) or ""
            action_m = _ACTION_RE.search(attrs)
            method_m = _METHOD_RE.search(attrs)
            fields: list[dict[str, str]] = []
            for inp in _INPUT_RE.finditer(inner):
                tag = inp.group(0)
                nm = _NAME_RE.search(tag)
                if not nm:
                    continue
                tm = _TYPE_RE.search(tag)
                fields.append({"name": nm.group(1)[:80], "type": (tm.group(1) if tm else "text")[:24]})
            forms.append({
                "action": (action_m.group(1) if action_m else "").strip()[:400],
                "method": (method_m.group(1) if method_m else "GET").upper(),
                "fields": fields[:30],
            })
        links = list(dict.fromkeys(_HREF_RE.findall(html)))[:60]
        text = re.sub(r"(?is)<script.*?</script>|<style.*?</style>", " ", html)
        text = re.sub(r"<[^>]+>", " ", text)
        title_m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
        title = (title_m.group(1) if title_m else "").strip()[:200]
        text = " ".join(text.split())[:4000]
    else:
        snap = snapshot or {}
        page_url = str(snap.get("url") or page_url)
        title = str(snap.get("title") or "")[:200]
        text = str(snap.get("visible_text") or snap.get("aria_snapshot") or "")[:4000]
        links = [str(x) for x in (snap.get("links") or []) if str(x)][:60]
        for f in snap.get("forms") or []:
            if isinstance(f, dict):
                forms.append({
                    "action": str(f.get("action") or "")[:400],
                    "method": str(f.get("method") or "GET").upper(),
                    "fields": [
                        {"name": str(i.get("name") or ""), "type": str(i.get("type") or "text")}
                        for i in (f.get("fields") or snap.get("inputs") or [])
                        if isinstance(i, dict) and str(i.get("name") or "")
                    ][:30],
                })
    return {"url": page_url, "title": title, "text": text, "forms": forms[:30], "links": links}


def plan_workflow_tests(
    page: dict[str, Any],
    *,
    business_id: str = "",
    target_host: str = "",
    include_write: bool = False,
    max_flows: int = 3,
) -> dict[str, Any]:
    """基于页面结构与业务类型生成流程测试计划 + 只读探针用例。"""
    url = str(page.get("url") or "")
    title = str(page.get("title") or "")
    text = str(page.get("text") or "")[:1200]
    flows_raw = detect_flow_patterns(business_id=business_id, title=title, description=text, url=url)
    flows = [
        {"flow_id": p.flow_id, "label": p.label, "techniques": list(p.techniques)}
        for p in flows_raw[: max(1, max_flows)]
    ]
    cases: list[dict[str, Any]] = []
    skipped_write: list[dict[str, Any]] = []
    host = (target_host or urlparse(url).hostname or "").lower()
    for form in page.get("forms") or []:
        action = str(form.get("action") or url) or url
        full_action = urljoin(url or "http://localhost/", action) if url else action
        method = str(form.get("method") or "GET").upper()
        fields = [f for f in (form.get("fields") or []) if isinstance(f, dict) and f.get("name")]
        names = [str(f["name"]) for f in fields]
        case = {
            "action": full_action, "method": method, "fields": names,
            "target_host": host, "source_url": url,
        }
        if method == "GET":
            cases.append({
                **case,
                "id": f"workflow_get:{full_action}",
                "kind": "form_get_probe",
                "url": full_action,
                "safe": True,
            })
        else:
            # 写表单仅生成计划项，默认不发送
            if include_write:
                cases.append({**case, "id": f"workflow_write:{method}:{full_action}", "kind": "form_write", "safe": False})
            else:
                skipped_write.append(case)
    # 链接中带业务关键词的入口作为 GET 只读探针
    kw = ("order", "pay", "refund", "approve", "audit", "apply", "book", "upload", "reset", "invite", "coupon", "cart", "checkout")
    for link in page.get("links") or []:
        if not any(k in link.lower() for k in kw):
            continue
        full = urljoin(url or "http://localhost/", link)
        if urlparse(full).hostname and host and not (urlparse(full).hostname.lower() == host or urlparse(full).hostname.lower().endswith("." + host)):
            continue
        cases.append({
            "id": f"workflow_link:{full}", "kind": "flow_entry_probe", "method": "GET",
            "url": full, "safe": True, "action": full, "fields": [],
        })
        if len(cases) >= 20:
            break
    return {
        "ok": True,
        "url": url,
        "title": title,
        "flows": flows,
        "forms": page.get("forms") or [],
        "cases": cases[:40],
        "skipped_write_forms": skipped_write[:20],
        "summary": {
            "flow_count": len(flows), "form_count": len(page.get("forms") or []),
            "case_count": len(cases), "write_skipped": len(skipped_write),
        },
        "checklist": [
            f"[{f['flow_id']}] {f['label']}：" + "；".join(f["techniques"][:3]) for f in flows
        ],
    }


def run_workflow_probes(executor: Any, cases: list[dict[str, Any]], *, max_cases: int = 6) -> dict[str, Any]:
    """执行只读流程探针（仅 GET/HEAD），返回状态与页面变化线索。"""
    tested = 0
    candidates: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    for c in (cases or [])[: max(1, min(int(max_cases or 6), 20))]:
        method = str(c.get("method") or "GET").upper()
        if method not in ("GET", "HEAD"):
            results.append({"id": c.get("id"), "verdict": "skipped", "reason": "写方法默认不自动执行"})
            continue
        try:
            res = executor.http_request(str(c.get("url") or ""), method=method, follow_redirects=True, timeout=15)
        except Exception as exc:  # noqa: BLE001
            res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        tested += 1
        status = int(res.get("status_code") or 0)
        body = str(res.get("body") or res.get("response_body") or "")
        verdict = "info"
        reason = f"HTTP {status}"
        if res.get("blocked"):
            verdict, reason = "blocked", str(res.get("error") or "护栏拦截")[:160]
        elif status in (401, 403):
            verdict, reason = "protected", f"访问受限 HTTP {status}（可能需要登录态）"
        elif status >= 500:
            verdict, reason = "candidate", f"流程入口触发 HTTP {status}，需进一步确认参数/状态"
        elif status in (301, 302, 303, 307, 308):
            loc = res.get("redirect_chain") or res.get("final_url") or res.get("headers", {}).get("location") or ""
            reason = f"重定向线索：{str(loc)[:120]}"
        item = {"id": c.get("id"), "kind": c.get("kind"), "url": c.get("url"), "status_code": status,
                "verdict": verdict, "reason": reason}
        results.append(item)
        if verdict == "candidate":
            candidates.append(item)
    return {"ok": True, "tested": tested, "candidate_count": len(candidates), "candidates": candidates[:10], "results": results}


def auto_workflow_explore(
    executor: Any,
    *,
    url: str = "",
    business_id: str = "",
    include_write: bool = False,
    max_cases: int = 6,
) -> dict[str, Any]:
    """自动获取页面 → 识别业务流程 → 生成测试计划 → 执行只读探针。"""
    target = str(url or getattr(executor, "target", "") or "").strip()
    if not target:
        return {"ok": False, "error": "缺少目标 URL"}
    resp = executor.http_request(target, method="GET", follow_redirects=True, timeout=15)
    if not resp.get("ok"):
        return {"ok": False, "error": f"页面获取失败：{resp.get('error') or resp.get('status_code')}"}
    body = resp.get("body") or resp.get("response_body") or ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "ignore")
    final_url = str(resp.get("final_url") or target)
    page = parse_page_snapshot(html=str(body or ""), snapshot={"url": final_url})
    plan = plan_workflow_tests(
        page, business_id=business_id, target_host=urlparse(final_url).hostname or "",
        include_write=include_write, max_flows=3,
    )
    run = run_workflow_probes(executor, plan["cases"], max_cases=max_cases)
    return {
        "ok": True,
        "url": final_url,
        "page_title": page.get("title") or "",
        "flows": plan["flows"],
        "summary": plan["summary"],
        "checklist": plan.get("checklist") or [],
        "run": run,
        "guidance": (
            "按 checklist 用登录态/双账号对识别出的流程做跳步、重放、并发与金额/状态篡改最小验证；"
            "写操作必须先确认授权范围"
        ),
    }
