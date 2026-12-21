"""Barrier-synchronized concurrent request engine for TOCTOU / race condition checks."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx


def run_concurrency_check(
    url: str,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    data: str | None = None,
    concurrency: int = 8,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Send a tightly barrier-synchronized burst (capped at 25) to detect single-use/TOCTOU races."""
    n = max(2, min(int(concurrency or 8), 25))
    barrier = threading.Barrier(n)
    results: list[dict[str, Any]] = []
    lock = threading.Lock()

    def _fire(idx: int) -> None:
        try:
            with httpx.Client(timeout=timeout, follow_redirects=False, verify=False) as client:
                barrier.wait(timeout=5.0)
                t0 = time.perf_counter()
                resp = client.request(
                    method.upper(),
                    url,
                    headers=dict(headers or {}),
                    json=json_body,
                    content=data.encode("utf-8") if (data is not None and json_body is None) else None,
                )
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                rec = {
                    "idx": idx,
                    "status": resp.status_code,
                    "len": len(resp.content or b""),
                    "elapsed_ms": elapsed_ms,
                    "body_preview": (resp.text or "")[:240],
                }
        except Exception as exc:
            rec = {"idx": idx, "status": 0, "len": 0, "elapsed_ms": 0, "error": str(exc)}
        with lock:
            results.append(rec)

    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=n) as pool:
        futs = [pool.submit(_fire, i) for i in range(n)]
        for f in futs:
            f.result()
    total_ms = int((time.perf_counter() - t_start) * 1000)

    status_counts: dict[str, int] = {}
    success_2xx = 0
    for r in results:
        key = str(r["status"])
        status_counts[key] = status_counts.get(key, 0) + 1
        if 200 <= int(r["status"]) < 300:
            success_2xx += 1

    # Heuristic: if multiple concurrent requests succeeded where only 1 should succeed
    # (e.g. mixed 2xx + 409/400/429, or all 2xx with unique tokens), flag as race candidate.
    race_suspected = success_2xx > 1
    return {
        "ok": True,
        "url": url,
        "method": method.upper(),
        "concurrency": n,
        "total_ms": total_ms,
        "status_counts": status_counts,
        "success_2xx": success_2xx,
        "race_suspected": race_suspected,
        "samples": sorted(results, key=lambda x: x["idx"])[:12],
    }


def run_concurrent_burst(
    url: str,
    *,
    method: str = "POST",
    count: int = 8,
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Unified alias used by Riddle 1.0 `http_client(mode='race')` atomic primitive."""
    json_body = body if isinstance(body, (dict, list)) else None
    raw_data = body if isinstance(body, str) else None
    return run_concurrency_check(
        url,
        method=method,
        headers=headers,
        json_body=json_body,
        data=raw_data,
        concurrency=count,
        timeout=timeout,
    )
