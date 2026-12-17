"""任务级 SRC / 授权渗透 Program Profile 代码级硬护栏。

对原生 HTTP 执行器强制执行：
1. 域名白名单 / 黑名单（denied_hosts 优先于 allowed_hosts，含重定向目标复核）；
2. 目标级令牌桶速率限制（RPS 硬限速）；
3. 测试时间窗检查（window_start ~ window_end，支持跨夜如 22:00 ~ 06:00）；
4. dry_run 只读约束（拒绝 POST/PUT/PATCH/DELETE，session_login 建立会话除外）；
5. 自动注入合规标识请求头（如 X-Bug-Bounty 及自定义 custom_headers）。
"""
from __future__ import annotations

import re
import threading
import time
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from app.fusion.scope_guard import normalize_host

VALID_TRACK_MODES = ("src_sweep", "deep_pentest", "hybrid")
VALID_EVIDENCE_MODES = ("block_high", "warn", "off")
_TIME_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# 进程内按 (task_id, host) 维护令牌桶状态
_BUCKET_LOCK = threading.Lock()
_BUCKETS: dict[tuple[str, str], tuple[float, float]] = {}  # key -> (tokens, last_ts)


def normalize_track_mode(value: str | None) -> str:
    mode = str(value or "src_sweep").strip().lower()
    return mode if mode in VALID_TRACK_MODES else "src_sweep"


def _clean_host_list(items: Any) -> list[str]:
    if isinstance(items, str):
        raw = [x.strip() for x in re.split(r"[\r\n,;]+", items) if x.strip()]
    elif isinstance(items, (list, tuple)):
        raw = [str(x).strip() for x in items if str(x).strip()]
    else:
        raw = []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        low = item.lower()
        prefix = "*." if low.startswith("*.") else ""
        h = normalize_host(low[2:] if prefix else low) or (low[2:] if prefix else low)
        norm = f"{prefix}{h}" if h else ""
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out[:200]


def normalize_program_profile(raw: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        return {}
    rps_raw = raw.get("rps", 0)
    try:
        rps = max(0.0, min(float(rps_raw or 0), 200.0))
    except (TypeError, ValueError):
        rps = 0.0

    w_start = str(raw.get("window_start") or "").strip()
    w_end = str(raw.get("window_end") or "").strip()
    if w_start and not _TIME_HHMM_RE.match(w_start):
        w_start = ""
    if w_end and not _TIME_HHMM_RE.match(w_end):
        w_end = ""

    tz_name = str(raw.get("timezone") or "Asia/Shanghai").strip() or "Asia/Shanghai"
    try:
        ZoneInfo(tz_name)
    except Exception:
        tz_name = "Asia/Shanghai"

    custom_headers: dict[str, str] = {}
    ch_raw = raw.get("custom_headers")
    if isinstance(ch_raw, dict):
        for k, v in ch_raw.items():
            ks, vs = str(k).strip(), str(v).strip()
            if ks and vs and "\n" not in ks and "\n" not in vs:
                custom_headers[ks[:80]] = vs[:240]

    ev_mode = str(raw.get("evidence_verify_mode") or "block_high").strip().lower()
    if ev_mode not in VALID_EVIDENCE_MODES:
        ev_mode = "block_high"

    budget_cfg = {}
    if isinstance(raw.get("budget"), dict):
        from app.llm.budget_gateway import normalize_budget_policy

        budget_cfg = normalize_budget_policy(raw.get("budget"))

    custom_tools_list: list[str] | None = None
    if isinstance(raw.get("custom_tools"), list):
        cleaned_tools: list[str] = []
        for item in raw.get("custom_tools") or []:
            t_name = str(item or "").strip().lower()
            if t_name.startswith("custom_"):
                t_name = t_name[len("custom_") :]
            if t_name and t_name not in cleaned_tools:
                cleaned_tools.append(t_name[:48])
        custom_tools_list = cleaned_tools[:30]

    task_brief = str(raw.get("task_brief") or "").strip()[:4000]
    raw_cat = str(raw.get("task_category") or "").strip().lower()
    if raw_cat in ("firmware", "net_device"):
        raw_cat = "firmware_device"
    valid_categories = ("web_src", "mobile_app", "miniprogram", "firmware_device")
    task_category = raw_cat if raw_cat in valid_categories else ""
    cat_meta = raw.get("category_meta") if isinstance(raw.get("category_meta"), dict) else {}
    raw_tls = raw.get("tls_verify")
    if isinstance(raw_tls, bool):
        tls_verify: bool | str = raw_tls
    else:
        raw_tls_s = str(raw_tls or "").strip().lower()
        tls_verify = raw_tls_s[:16] if raw_tls_s in ("1", "true", "on", "strict", "verify", "0", "false", "off", "no") else ""
    ca_bundle = str(raw.get("ca_bundle") or "").strip()[:512]

    return {
        "platform": str(raw.get("platform") or "").strip()[:60],
        "handle": str(raw.get("handle") or "").strip()[:80],
        "rps": round(rps, 2),
        "window_start": w_start,
        "window_end": w_end,
        "timezone": tz_name,
        "allowed_hosts": _clean_host_list(raw.get("allowed_hosts")),
        "denied_hosts": _clean_host_list(raw.get("denied_hosts")),
        "custom_headers": custom_headers,
        "dry_run": bool(raw.get("dry_run", False)),
        "allow_race": bool(raw.get("allow_race", False)),
        "use_proxy_pool": raw.get("use_proxy_pool") if isinstance(raw.get("use_proxy_pool"), bool) else None,
        "subprocess_proxy": bool(raw.get("subprocess_proxy", False)),
        "evidence_verify_mode": ev_mode,
        **({"tls_verify": tls_verify} if tls_verify != "" else {}),
        **({"ca_bundle": ca_bundle} if ca_bundle else {}),
        **({"task_category": task_category} if task_category else {}),
        **({"category_meta": cat_meta} if cat_meta else {}),
        **({"custom_tools": custom_tools_list} if custom_tools_list is not None else {}),
        **({"task_brief": task_brief} if task_brief else {}),
        **({"budget": budget_cfg} if budget_cfg else {}),
    }


def _host_matches_pattern(host: str, pattern: str) -> bool:
    h = host.lower().rstrip(".")
    p = pattern.lower().rstrip(".")
    if p.startswith("*."):
        base = p[2:]
        return h == base or h.endswith("." + base)
    return h == p or h.endswith("." + p)


def is_within_time_window(window_start: str, window_end: str, tz_name: str = "Asia/Shanghai", now: datetime | None = None) -> bool:
    if not window_start or not window_end:
        return True
    m1 = _TIME_HHMM_RE.match(window_start)
    m2 = _TIME_HHMM_RE.match(window_end)
    if not m1 or not m2:
        return True
    start_min = int(m1.group(1)) * 60 + int(m1.group(2))
    end_min = int(m2.group(1)) * 60 + int(m2.group(2))
    if start_min == end_min:
        return True

    tz = ZoneInfo(tz_name)
    cur = (now.astimezone(tz) if now else datetime.now(tz))
    cur_min = cur.hour * 60 + cur.minute
    if start_min < end_min:
        return start_min <= cur_min < end_min
    # 跨夜窗口（例如 22:00 ~ 06:00）
    return cur_min >= start_min or cur_min < end_min


def _throttle_rps(task_id: str, host: str, rps: float, max_wait: float = 5.0) -> tuple[bool, float]:
    """进程内令牌桶限速；等待时间不超过 max_wait 秒，超限直接拒发。"""
    if rps <= 0:
        return True, 0.0
    key = (task_id or "global", host or "default")
    capacity = max(1.0, rps * 2.0)

    with _BUCKET_LOCK:
        now = time.monotonic()
        tokens, last_ts = _BUCKETS.get(key, (capacity, now))
        tokens = min(capacity, tokens + (now - last_ts) * rps)
        if tokens >= 1.0:
            _BUCKETS[key] = (tokens - 1.0, now)
            return True, 0.0
        wait_sec = (1.0 - tokens) / rps
        if wait_sec > max_wait:
            _BUCKETS[key] = (tokens, now)
            return False, wait_sec
        _BUCKETS[key] = (0.0, now + wait_sec)

    if wait_sec > 0:
        time.sleep(wait_sec)
    return True, wait_sec


def enforce_http_profile(
    profile: dict[str, Any] | None,
    *,
    task_id: str = "",
    method: str = "GET",
    url: str = "",
    is_session_login: bool = False,
    apply_throttle: bool = True,
) -> tuple[bool, str, dict[str, str]]:
    """请求发送前执行 Program Profile 硬校验与限速。返回 (allowed, block_reason, extra_headers)。"""
    if not profile:
        return True, "", {}

    host = normalize_host(url)
    if not host:
        return False, f"Program Profile 拦截：无法解析目标主机 ({url})", {}

    denied = profile.get("denied_hosts") or []
    for pat in denied:
        if _host_matches_pattern(host, pat):
            return False, f"Program Profile 硬拦截：目标 `{host}` 命中禁测黑名单 `{pat}`", {}

    allowed = profile.get("allowed_hosts") or []
    if allowed and not any(_host_matches_pattern(host, pat) for pat in allowed):
        return False, f"Program Profile 硬拦截：目标 `{host}` 不在允许域名白名单 {allowed[:5]} 内", {}

    w_start = str(profile.get("window_start") or "")
    w_end = str(profile.get("window_end") or "")
    tz_name = str(profile.get("timezone") or "Asia/Shanghai")
    if not is_within_time_window(w_start, w_end, tz_name):
        return False, f"Program Profile 硬拦截：当前时间不在允许的测试时间窗（{w_start}~{w_end} {tz_name}）内", {}

    m_upper = (method or "GET").strip().upper()
    if profile.get("dry_run") and not is_session_login and m_upper in _WRITE_METHODS:
        return False, f"Program Profile 硬拦截：已开启只读模式（dry_run），禁止发起状态变更请求 `{m_upper}`", {}

    rps = float(profile.get("rps") or 0)
    if apply_throttle and rps > 0:
        ok, wait_s = _throttle_rps(task_id, host, rps)
        if not ok:
            return False, f"Program Profile 限速拦截：目标 `{host}` 请求过密（上限 {rps} req/s，需等待 {wait_s:.1f}s）", {}

    injected: dict[str, str] = {}
    platform = str(profile.get("platform") or "").strip()
    handle = str(profile.get("handle") or "").strip()
    if platform or handle:
        val = f"{platform}-{handle}" if (platform and handle) else (platform or handle)
        injected["X-Bug-Bounty"] = val
    for k, v in (profile.get("custom_headers") or {}).items():
        injected[str(k)] = str(v)

    return True, "", injected


def render_program_profile_block(profile: dict[str, Any] | None) -> str:
    if not profile:
        return ""
    lines = ["【SRC / 授权项目 Program Profile 硬约束】"]
    if profile.get("platform") or profile.get("handle"):
        lines.append(f"- 归属项目：{profile.get('platform', '')} {profile.get('handle', '')}".strip())
    if profile.get("rps"):
        lines.append(f"- 请求速率硬上限：{profile['rps']} req/s（原生 HTTP 已自动令牌桶限速；Shell 工具请自觉控频）")
    if profile.get("window_start") and profile.get("window_end"):
        lines.append(f"- 允许测试时间窗：{profile['window_start']} ~ {profile['window_end']} ({profile.get('timezone', 'Asia/Shanghai')})")
    if profile.get("allowed_hosts"):
        lines.append(f"- 白名单域名：{', '.join(profile['allowed_hosts'][:12])}")
    if profile.get("denied_hosts"):
        lines.append(f"- 永不可测黑名单：{', '.join(profile['denied_hosts'][:12])}")
    if profile.get("dry_run"):
        lines.append("- 只读模式（dry_run=true）：严禁执行写/删/改状态变更请求，仅允许只读取证与登录会话验证")
    if profile.get("tls_verify") in (True, "strict", "1", "true", "on", "verify"):
        lines.append("- TLS 校验：原生 HTTP 客户端开启证书校验（strict）")
    if not profile.get("allow_race", False):
        lines.append("- 并发竞态约束：未显式授权条件竞争测试，禁止对业务写接口发起高频并发重放")
    return "\n".join(lines)
