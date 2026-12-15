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
