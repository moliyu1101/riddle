"""任务出口自动选路：直连 / 代理池 / SSH 跳板 SOCKS5 的统一选择与回执记录。

- 优先使用已启用的代理池节点（复用代理池轮换/熔断/least_fail 策略）；
- 未启用代理池时若配置了 SSH 跳板（RIDDLE_SSH_JUMP_HOST 等或显式传参）则返回 SSH SOCKS5 出口描述；
- 否则回退直连；选择结果记录到任务出口回执（仅保留脱敏端点与出口 IP）。
"""
from __future__ import annotations

import os
from typing import Any

from app.tools import proxy_pool


def _ssh_jump_config(ssh_jump: dict[str, Any] | None = None) -> dict[str, Any]:
    if isinstance(ssh_jump, dict) and ssh_jump.get("host"):
        return {
            "host": str(ssh_jump.get("host") or "").strip(),
            "port": int(ssh_jump.get("port") or 22),
            "user": str(ssh_jump.get("user") or "root").strip(),
            "local_url": str(ssh_jump.get("local_url") or "socks5://127.0.0.1:1080").strip(),
        }
    host = str(os.environ.get("RIDDLE_SSH_JUMP_HOST", "") or "").strip()
    if not host:
        return {}
    try:
        port = int(os.environ.get("RIDDLE_SSH_JUMP_PORT", "22") or 22)
    except ValueError:
        port = 22
    return {
        "host": host,
        "port": port,
        "user": str(os.environ.get("RIDDLE_SSH_JUMP_USER", "root") or "root").strip(),
        "local_url": str(os.environ.get("RIDDLE_SSH_JUMP_SOCKS", "socks5://127.0.0.1:1080") or "socks5://127.0.0.1:1080").strip(),
    }


def auto_select_task_egress(
    task_id: str = "",
    *,
    force_pool: bool | None = None,
    ssh_jump: dict[str, Any] | None = None,
    db_path: str | None = None,
) -> dict[str, Any]:
    """自动选择任务出口并记录出口回执；返回 {ok, mode, ...}。"""
    picked: dict[str, Any] | None = None
    try:
        picked = proxy_pool.select_proxy_for_request(force_use_pool=force_pool, db_path=db_path)
    except Exception:
        picked = None
    if picked:
        out = {
            "ok": True,
            "mode": "proxy_pool",
            "proxy_id": picked.get("id", ""),
            "proxy_url": picked.get("proxy_url", ""),
            "masked_endpoint": picked.get("masked_url", ""),
            "exit_ip": picked.get("exit_ip", ""),
            "fallback_direct": bool(picked.get("fallback_direct", True)),
            "reason": "代理池已启用且存在健康节点",
        }
        if task_id:
            try:
                proxy_pool.record_task_egress_receipt(
                    task_id, egress_mode="proxy_pool", proxy_id=str(picked.get("id") or ""),
                    masked_endpoint=str(picked.get("masked_url") or ""), exit_ip=str(picked.get("exit_ip") or ""),
                    db_path=db_path,
                )
            except Exception:
                pass
        return out

    jump = _ssh_jump_config(ssh_jump)
    if jump:
        masked = f"ssh://{jump['user']}@{jump['host']}:{jump['port']}"
        out = {
            "ok": True,
            "mode": "ssh_jump",
            "proxy_url": jump["local_url"],
            "masked_endpoint": masked,
            "ssh_jump": jump,
            "reason": "代理池不可用/未启用，使用 SSH 跳板 SOCKS5 出口",
        }
        if task_id:
            try:
                proxy_pool.record_task_egress_receipt(
                    task_id, egress_mode="ssh_jump", masked_endpoint=masked, db_path=db_path,
                )
            except Exception:
                pass
        return out

    settings = {"fallback_direct": True}
    try:
        settings = proxy_pool.get_pool_settings(db_path=db_path)
    except Exception:
        pass
    out = {
        "ok": True,
        "mode": "direct",
        "proxy_url": "",
        "masked_endpoint": "direct",
        "fallback_direct": True,
        "reason": "无可用代理池节点且未配置 SSH 跳板，回退直连",
    }
    if task_id:
        try:
            proxy_pool.record_task_egress_receipt(
                task_id, egress_mode="direct", masked_endpoint="direct", db_path=db_path,
            )
        except Exception:
            pass
    return out
