"""资源用量采样与保守并发建议（只读探测，失败降级）。"""
from __future__ import annotations

import os
import shutil
from typing import Any


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return ""


def resource_snapshot() -> dict[str, Any]:
    """读取当前主机 CPU/内存/负载快照（Linux /proc 优先，跨平台降级）。"""
    cpus = os.cpu_count() or 1
    total_mb = 0.0
    avail_mb = 0.0
    mem_used_ratio = 0.0
    mi = _read("/proc/meminfo")
    if mi:
        kv = {}
        for ln in mi.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                try:
                    kv[parts[0][:-1]] = float(parts[1]) / 1024.0  # KB -> MB
                except ValueError:
                    pass
        total_mb = kv.get("MemTotal", 0.0)
        avail_mb = kv.get("MemAvailable", kv.get("MemFree", 0.0))
        if total_mb > 0:
            mem_used_ratio = round(max(0.0, min(1.0, 1.0 - avail_mb / total_mb)), 4)
    load1 = 0.0
    try:
        load1 = round(float(os.getloadavg()[0]), 2)
    except Exception:
        load1 = 0.0
    free_disk_gb = 0.0
    try:
        free_disk_gb = round(shutil.disk_usage(os.getcwd()).free / (1024 ** 3), 2)
    except Exception:
        free_disk_gb = 0.0
    # 保守建议并发：内存越紧张越收缩
    suggested = max(1, min(8, cpus))
    if mem_used_ratio >= 0.9:
        suggested = 1
    elif mem_used_ratio >= 0.75:
        suggested = max(1, suggested // 2)
    if free_disk_gb and free_disk_gb < 2:
        suggested = min(suggested, 2)
    return {
        "ok": True,
        "cpu_count": cpus,
        "load1": load1,
        "mem_total_mb": round(total_mb, 1),
        "mem_available_mb": round(avail_mb, 1),
        "mem_used_ratio": mem_used_ratio,
        "free_disk_gb": free_disk_gb,
        "suggested_max_workers": int(suggested),
    }
