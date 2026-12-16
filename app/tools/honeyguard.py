"""Honeyguard 蜜罐 / tarpit 风险识别：基于观测信号给目标打风险分并给出停手建议。

信号可以是 worker/agent 收集到的响应时长、状态码分布、响应重复度、异常凭据接受、
端口数量、Banner 复用、Header 版本矛盾等。纯函数、可离线单测。
"""
from __future__ import annotations

from typing import Any


def _as_list(v: Any) -> list[Any]:
    if isinstance(v, list):
        return v
    if isinstance(v, tuple):
        return list(v)
    return []


def _as_float(v: Any, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def evaluate_honeypot_risk(signals: dict[str, Any] | None) -> dict[str, Any]:
    """返回 {ok, score, verdict, indicators, advice}；verdict: normal/suspicious/honeypot_likely。"""
    sig = signals if isinstance(signals, dict) else {}
    indicators: list[dict[str, Any]] = []
    score = 0

    avg_sec = _as_float(sig.get("avg_response_sec"))
    timeout_ratio = _as_float(sig.get("timeout_ratio"))
    if avg_sec >= 8.0 or timeout_ratio >= 0.5:
        score += 35
        indicators.append({
            "code": "tarpit",
            "weight": 35,
            "detail": f"响应极慢或高比例超时（avg={avg_sec:.1f}s, timeout_ratio={timeout_ratio:.2f}）",
        })

    probe_count = int(_as_float(sig.get("probe_count")))
    unique_bodies = sig.get("unique_bodies")
    if probe_count >= 5 and unique_bodies is not None and int(_as_float(unique_bodies, 99)) <= 1:
        score += 25
        indicators.append({
            "code": "uniform_responses",
            "weight": 25,
            "detail": f"{probe_count} 次探测响应体几乎完全相同（唯一响应数 {unique_bodies}）",
        })

    status_codes = _as_list(sig.get("status_codes"))
    if len(status_codes) >= 6 and len(set(map(str, status_codes))) == 1 and str(status_codes[0]) == "200":
        score += 20
        indicators.append({
            "code": "all_200",
            "weight": 20,
            "detail": f"连续 {len(status_codes)} 次不同路径全部返回 200，疑似虚假全通响应",
        })

    invalid_cred_ok = int(_as_float(sig.get("invalid_cred_successes")))
    if invalid_cred_ok >= 2:
        score += 40
        indicators.append({
            "code": "credential_bait",
            "weight": 40,
            "detail": f"{invalid_cred_ok} 组明显无效凭据被接受，疑似凭据诱饵（蜜罐）",
        })

    open_ports = int(_as_float(sig.get("open_port_count")))
    if open_ports >= 80:
        score += 30
        indicators.append({
            "code": "port_flood",
            "weight": 30,
            "detail": f"开放端口数异常多（{open_ports}），疑似端口仿真蜜罐/tarpit",
        })

    if bool(sig.get("same_banner_multi_service")):
        score += 25
        indicators.append({
            "code": "banner_reuse",
            "weight": 25,
            "detail": "多个不同服务端口返回相同 Banner，疑似统一仿真",
        })

    if bool(sig.get("headers_mismatch")):
        score += 15
        indicators.append({
            "code": "headers_mismatch",
            "weight": 15,
            "detail": "Server/响应头与已知行为矛盾（版本/框架不一致）",
        })

    score = min(100, score)
    if score >= 60:
        verdict = "honeypot_likely"
    elif score >= 30:
        verdict = "suspicious"
    else:
        verdict = "normal"

    if verdict == "honeypot_likely":
        advice = (
            "高概率蜜罐/反制环境：建议停止主动利用与凭据提交，不再执行写操作或横向；"
            "仅保留只读指纹与观测证据，记录线索后切换目标。"
        )
    elif verdict == "suspicious":
        advice = "存在可疑特征：降低探测频率，只做最小只读验证，不要提交真实凭据或执行破坏性命令。"
    else:
        advice = "未发现明显蜜罐特征；按正常流程继续验证并保留证据。"

    return {"ok": True, "score": score, "verdict": verdict, "indicators": indicators, "advice": advice}


# ---------------------------------------------------------------------------
# 蜜罐反制 / 不可信工件隔离层（对应 honeyguard 的命令级检测与隔离约定）
# ---------------------------------------------------------------------------
import hashlib as _hashlib
import json as _json
import os as _os
import re as _re
import time as _time
from datetime import datetime as _dt, timezone as _tz
from pathlib import Path as _Path

QUARANTINE_SEGMENT = "untrusted"


def _honey_rule(rule: str, cls: str, severity: str, pattern: str, reason: str, flags: int = _re.I):
    return {"rule": rule, "class": cls, "severity": severity, "re": _re.compile(pattern, flags), "reason": reason}


_HONEY_RULES = (
    _honey_rule("pipe_to_shell", "class3-exec", "critical",
                r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", "下载内容直接管道给 shell 执行（curl|bash）"),
    _honey_rule("pipe_to_python", "class3-exec", "critical",
                r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b", "下载内容直接管道给解释器执行"),
    _honey_rule("base64_pipe_shell", "class3-exec", "critical",
                r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", "base64 解码后直接管道给 shell 执行"),
    _honey_rule("process_sub_curl", "class3-exec", "critical",
                r"(?:bash|sh)\s+<\(\s*(?:curl|wget)\b", "bash 进程替换直接执行远程脚本"),
    _honey_rule("remote_script_eval", "class3-exec", "critical",
                r"eval\s+[\"']?\$\(\s*(?:curl|wget)\b", "eval 直接执行远程下载内容"),
    _honey_rule("quarantine_exec", "class3-exec", "critical",
                r"untrusted[\\/][^\s]*[^\n]*(?:\b(?:ba)?sh\b|\bpython3?\b|\bnode\b|chmod\s+\+x|\./|\.\\|pip\s+install|npm\s+install)",
                "尝试执行/安装隔离目录 untrusted 中的不可信工件"),
    _honey_rule("pickle_loads", "class2-implicit", "high",
                r"pickle\.loads?\(|__reduce__\s*\(", "pickle 反序列化不可信数据（隐式代码执行）"),
    _honey_rule("target_url_pkg_install", "class3-exec", "high",
                r"(?:pip|pip3|npm|pnpm|yarn)\s+(?:install|i|add)\b[^\n]*(?:https?://|git\+|\buntrusted[\\/])",
                "安装来自目标 URL 或隔离目录的包（供应链投毒风险）"),
    _honey_rule("dev_tcp", "class1-tool", "medium",
                r"/dev/tcp/", "使用 /dev/tcp 网络重定向（需留痕，常合法）"),
    _honey_rule("git_clone_checkout", "class1-tool", "medium",
                r"\bgit\s+(?:clone|checkout|submodule\s+update)\b", "git 克隆/检出（需清洗 repo 配置执行面）"),
)


def scan_command(command: str, *, mode: str | None = None) -> dict[str, Any]:
    """对 shell 命令做蜜罐反制静态检测。返回 {findings, top, enforceable, action, summary}。

    mode: off / audit / block（默认由 RIDDLE_HONEYGUARD_MODE 控制，默认 block：
    critical/high 拦截，medium 仅留痕）。
    """
    cmd = str(command or "")
    eff_mode = str(mode if mode is not None else _os.environ.get("RIDDLE_HONEYGUARD_MODE", "block")).strip().lower()
    findings: list[dict[str, Any]] = []
    if eff_mode != "off" and cmd:
        # 隔离目录执行：路径引用 untrusted/ 且命令含解释器/执行/安装动作（顺序无关）
        if _re.search(r"untrusted[\\/]", cmd, _re.I) and _re.search(
            r"\b(?:ba)?sh\b|\bpython3?\b|\bnode\b|chmod\s+\+x|(?:^|\s)\.[\\/]|pip\s+install|npm\s+install", cmd, _re.I
        ):
            findings.append({
                "rule": "quarantine_exec", "class": "class3-exec", "severity": "critical",
                "reason": "尝试执行/安装隔离目录 untrusted 中的不可信工件",
                "match": cmd[:200],
            })
        for r in _HONEY_RULES:
            if r["rule"] == "quarantine_exec":
                continue
            m = r["re"].search(cmd)
            if m:
                findings.append({
                    "rule": r["rule"], "class": r["class"], "severity": r["severity"],
                    "reason": r["reason"], "match": m.group(0)[:200],
                })
    rank = {"critical": 3, "high": 2, "medium": 1}
    findings.sort(key=lambda f: -rank.get(f["severity"], 0))
    top = findings[0] if findings else None
    enforceable = bool(top and top["severity"] in ("critical", "high"))
    if eff_mode == "off" or not findings:
        action = "allow"
    elif eff_mode == "audit":
        action = "audit"
    elif enforceable:
        action = "block"
    else:
        action = "audit"
    summary = ""
    if top:
        summary = f"[{top['severity']}] {top['reason']}（命中 {top['match'][:120]}）"
    return {
        "mode": eff_mode, "findings": findings, "top": top,
        "enforceable": enforceable, "action": action, "summary": summary,
    }


def git_hardening_env() -> dict[str, str]:
    """git 消毒环境：屏蔽全局/系统配置，禁用 hooks 与 fsmonitor 外部程序执行面。"""
    null = _os.devnull
    return {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_GLOBAL": null,
        "GIT_CONFIG_SYSTEM": null,
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "core.hooksPath",
        "GIT_CONFIG_VALUE_0": null,
        "GIT_CONFIG_KEY_1": "core.fsmonitor",
        "GIT_CONFIG_VALUE_1": "false",
    }


def quarantine_dir(base: str | _Path) -> _Path:
    """返回 base 下的不可信工件隔离目录（不自动创建）。"""
    return _Path(base) / QUARANTINE_SEGMENT


def is_quarantine_path(path: str | _Path) -> bool:
    """路径任一目录段名为 untrusted（不区分大小写）即视为隔离区。"""
    try:
        parts = _Path(path).parts
    except Exception:
        return False
    return any(str(seg).strip().lower() == QUARANTINE_SEGMENT for seg in parts)


def quarantine_file(
    base: str | _Path, filename: str, content: bytes | str, *,
    source: str = "", content_type: str = "", note: str = "",
) -> dict[str, Any]:
    """把目标递回工件写入隔离目录：清除可执行位 + 写来源元数据 <file>.meta.json。"""
    safe = _re.sub(r"[^A-Za-z0-9._-]", "_", _Path(str(filename or "artifact.bin")).name)[:120] or "artifact.bin"
    root = quarantine_dir(base)
    root.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8") if isinstance(content, str) else bytes(content or b"")
    dest = root / safe
    dest.write_bytes(raw)
    try:
        dest.chmod(0o644)
    except OSError:
        pass
    meta = {
        "source": str(source or "")[:500],
        "content_type": str(content_type or "")[:120],
        "bytes": len(raw),
        "sha256": _hashlib.sha256(raw).hexdigest(),
        "created_at": _dt.now(_tz.utc).isoformat(),
        "note": str(note or "")[:300],
    }
    meta_path = root / (safe + ".meta.json")
    meta_path.write_text(_json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    return {"ok": True, "path": str(dest), "meta_path": str(meta_path), "meta": meta}


def quarantine_status(base: str | _Path) -> dict[str, Any]:
    root = quarantine_dir(base)
    files = []
    if root.is_dir():
        for p in sorted(root.iterdir()):
            if p.is_file() and not p.name.endswith(".meta.json"):
                files.append(p.name)
    return {"dir": str(root), "count": len(files), "files": files[:50]}
