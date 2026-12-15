"""Egress Guard：子进程/Bash 出网 fail-closed 守卫。

策略：
- ``RIDDLE_EGRESS_GUARD=1`` 强制开启；``=0`` 关闭；默认 ``auto``；
- auto 模式下任务配置了 Program Profile 硬约束（allowed_hosts / denied_hosts / 时间窗 / rps / dry_run）
  时自动开启；
- 开启后：run_shell / job_start 子进程强制注入本地记录代理（HTTP + HTTPS CONNECT 隧道），
  代理逐请求执行 NetGuard SSRF 与 Program Profile 校验；代理无法启动时直接阻断子进程（fail-closed）。
"""
from __future__ import annotations

import os
from typing import Any

_HARD_FIELDS = ("allowed_hosts", "denied_hosts", "window_start", "window_end", "rps", "dry_run")


def env_mode() -> str:
    raw = os.environ.get("RIDDLE_EGRESS_GUARD", "auto").strip().lower()
    if raw in ("0", "false", "off", "no"):
        return "off"
    if raw in ("1", "true", "on", "yes"):
        return "on"
    return "auto"


def egress_guard_active(profile: dict[str, Any] | None = None) -> bool:
    mode = env_mode()
    if mode == "off":
        return False
    if mode == "on":
        return True
    prof = profile if isinstance(profile, dict) else {}
    return any(prof.get(f) for f in _HARD_FIELDS)


def egress_guard_status(profile: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "enabled": egress_guard_active(profile),
        "env_mode": env_mode(),
        "hard_fields": list(_HARD_FIELDS),
        "fail_closed": True,
        "boundary": "覆盖 run_shell / job_start 子进程（经本地记录代理转发，含 CONNECT 主机级校验）；"
                    "不覆盖不受代理环境变量约束的原始套接字程序。",
    }
