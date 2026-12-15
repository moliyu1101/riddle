"""对抗式自检：对可执行 curl PoC 生成三类变体重放，确认复现不依赖单一请求特征。

- 换参数顺序（param_order）：query 参数顺序轮转后重放；
- 换客户端（client_ua）：替换/注入 User-Agent 后重放；
- 换身份（identity_anon）：去掉 Cookie / Authorization 以匿名身份对照重放。

变体判定复用 reviewer 的确定性信号提取与判定（强正=一致，强负=分歧，其余=不确定）。
任何变体「明确失败」都会把结论标为 divergent，供 Reviewer 降级置信度并写回复审备注。
"""
from __future__ import annotations

import re
from typing import Any, Callable

_UA_FLAG_RE = re.compile(r"(?:-A|--user-agent)\s+(['\"])(.*?)\1", re.I)
_H_UA_RE = re.compile(r"(-H\s+['\"]User-Agent\s*:\s*[^'\"]*['\"])", re.I)
_COOKIE_FLAG_RE = re.compile(r"\s+(?:-b|--cookie)\s+(['\"]).*?\1", re.I)
_H_COOKIE_OR_AUTH_RE = re.compile(r"\s+-H\s+(['\"])(?:Cookie|Authorization)\s*:\s*[^'\"]*\1", re.I)

_CHECK_UA = "Riddle-Adversarial-Check/1.0"


def _extract_url(poc: str) -> str:
    m = re.search(r"https?://[^\s'\"]+", poc or "")
    return m.group(0) if m else ""


def _reorder_query(url: str) -> str:
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    parts = urlsplit(url)
    if not parts.query:
        return url
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if len(pairs) < 2:
        return url
    rotated = pairs[1:] + pairs[:1]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(rotated), parts.fragment))


def build_variants(poc: str) -> list[dict[str, str]]:
    """生成对抗式自检变体命令列表：[{label, command, note}]。"""
    text = str(poc or "").strip()
    if not text:
        return []
    variants: list[dict[str, str]] = []

    url = _extract_url(text)
    if url:
        reordered = _reorder_query(url)
        if reordered != url:
            variants.append({
                "label": "param_order",
                "command": text.replace(url, reordered, 1),
                "note": "query 参数顺序轮转后重放",
            })

    if _UA_FLAG_RE.search(text):
        cmd_ua = _UA_FLAG_RE.sub(f'-A "{_CHECK_UA}"', text, count=1)
    elif _H_UA_RE.search(text):
        cmd_ua = _H_UA_RE.sub(f'-H "User-Agent: {_CHECK_UA}"', text, count=1)
    else:
        cmd_ua = f'{text} -A "{_CHECK_UA}"'
    if cmd_ua != text:
        variants.append({"label": "client_ua", "command": cmd_ua, "note": "更换客户端 UA 后重放"})

    cmd_anon = _H_COOKIE_OR_AUTH_RE.sub("", text)
    cmd_anon = _COOKIE_FLAG_RE.sub("", cmd_anon).strip()
    if cmd_anon and cmd_anon != text:
        variants.append({"label": "identity_anon", "command": cmd_anon, "note": "去除 Cookie/Authorization 以匿名身份对照重放"})
    return variants


def run_adversarial_checks(
    poc: str,
    runner: Callable[[str], str],
    *,
    vuln_type: str = "",
    description: str = "",
) -> dict[str, Any]:
    """执行变体重放并做确定性一致性判定；runner(cmd) 返回命令输出文本。"""
    variants = build_variants(poc)
    if not variants:
        return {
            "checked": 0, "consistent": 0, "inconclusive": 0, "divergent": 0,
            "variants": [], "verdict": "skipped",
            "summary": "PoC 无可变异特征（无查询参数/无身份头），跳过对抗式自检",
        }
    from app.agents.reviewer import _extract_reproduce_signals, _reproduce_deterministic_verdict

    counts = {"consistent": 0, "inconclusive": 0, "divergent": 0}
    results: list[dict[str, Any]] = []
    for v in variants:
        try:
            out = str(runner(v["command"]) or "")[:4000]
        except Exception as exc:  # noqa: BLE001
            results.append({**v, "outcome": "inconclusive", "reason": f"变体执行异常: {type(exc).__name__}: {exc}"[:200]})
            counts["inconclusive"] += 1
            continue
        signals = _extract_reproduce_signals(out)
        det, reason = _reproduce_deterministic_verdict(signals, vuln_type, description)
        if det is True:
            outcome, why = "consistent", reason or "变体重放仍命中确定性复现信号"
        elif det is False:
            outcome, why = "divergent", reason or "变体重放未命中复现信号"
        else:
            codes = signals.get("status_codes") or []
            non_empty = bool(out.strip()) and not signals.get("error_page") and not (
                codes and all(c >= 500 for c in codes)
            )
            if non_empty:
                outcome, why = "inconclusive", "变体输出无确定性强信号，暂按不确定处理"
            else:
                outcome, why = "divergent", "变体输出为空或服务端错误页"
        counts[outcome] += 1
        results.append({**v, "outcome": outcome, "reason": why[:200], "output_len": len(out)})

    checked = len(results)
    if counts["divergent"] > 0:
        verdict = "divergent"
    elif counts["consistent"] > 0:
        verdict = "consistent"
    elif counts["inconclusive"] > 0:
        verdict = "inconclusive"
    else:
        verdict = "error"
    summary = (
        f"对抗式自检 {checked} 项变体：一致 {counts['consistent']} / 不确定 {counts['inconclusive']} / "
        f"分歧 {counts['divergent']}（{verdict}）"
    )
    return {"checked": checked, **counts, "variants": results, "verdict": verdict, "summary": summary}
