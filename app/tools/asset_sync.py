"""外部资产测绘平台同步：ScopeSentry / 通用 JSON 资产接口 → 全局资产图。

- 通过 HTTP JSON 拉取资产列表（兼容列表或 {items/data/list/results/assets} 包装）；
- 归一化为 {url/host/ip/title/org} 后调用 upsert_assets_sync 写入全局资产真值库；
- 仅做资产台账同步，不自动启动扫描；Token 只随请求头发送不回显。
"""
from __future__ import annotations

from typing import Any, Callable

import httpx

Fetcher = Callable[[str, dict[str, Any], dict[str, str]], Any]


def _extract_items(data: Any) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in ("items", "data", "list", "results", "assets", "records", "rows"):
            v = data.get(k)
            if isinstance(v, list):
                return v
            if isinstance(v, dict) and isinstance(v.get("items"), list):
                return v["items"]
    return []


def _normalize_item(item: Any, company: str = "") -> dict[str, Any] | None:
    if isinstance(item, str):
        s = item.strip()
        return {"url": s if "://" in s else f"http://{s}", "host": s.split("://")[-1].split("/")[0].split(":")[0]} if s else None
    if not isinstance(item, dict):
        return None
    host = str(item.get("host") or item.get("domain") or item.get("hostname") or "").strip()
    url = str(item.get("url") or item.get("uri") or item.get("endpoint") or "").strip()
    ip = str(item.get("ip") or item.get("ip_address") or "").strip()
    port = str(item.get("port") or "").strip()
    if not url and host:
        scheme = "https" if port in ("443", "") else "http"
        url = f"{scheme}://{host}" + (f":{port}" if port and port not in ("80", "443") else "")
    if not url and ip:
        url = f"http://{ip}" + (f":{port}" if port else "")
    if not url and not host and not ip:
        return None
    out: dict[str, Any] = {
        "url": url,
        "host": host,
        "ip": ip,
        "title": str(item.get("title") or item.get("name") or "")[:300],
        "status_code": int(item.get("status_code") or item.get("status") or 0) if str(item.get("status_code") or item.get("status") or "0").isdigit() else 0,
        "technologies": item.get("technologies") if isinstance(item.get("technologies"), list) else [],
    }
    org = str(item.get("org") or item.get("company") or item.get("organization") or company or "").strip()
    if org:
        out["owner"] = org[:200]
    return out


def sync_external_assets(
    base_url: str,
    *,
    token: str = "",
    endpoint: str = "/api/assets",
    task_id: str = "",
    company: str = "",
    page_size: int = 200,
    timeout: float = 15.0,
    db_path: str | None = None,
    fetcher: Fetcher | None = None,
) -> dict[str, Any]:
    """从外部资产平台拉取资产并写入全局资产图（只读拉取，不触发扫描）。"""
    base = str(base_url or "").strip().rstrip("/")
    if not (base.startswith("http://") or base.startswith("https://")):
        return {"ok": False, "error": "base_url 必须以 http:// 或 https:// 开头"}
    path = str(endpoint or "/api/assets").strip()
    url = base + (path if path.startswith("/") else "/" + path)
    headers: dict[str, str] = {"User-Agent": "riddle-asset-sync/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {str(token).strip()}"
    params = {"page": 1, "size": max(1, min(int(page_size or 200), 1000))}
    try:
        if fetcher is not None:
            data = fetcher(url, params, headers)
        else:
            with httpx.Client(verify=False, timeout=timeout, follow_redirects=True, trust_env=False) as client:
                resp = client.get(url, params=params, headers=headers)
                if resp.status_code != 200:
                    return {"ok": False, "error": f"资产同步接口返回 HTTP {resp.status_code}", "status_code": resp.status_code}
                data = resp.json()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"资产同步请求失败: {exc}"}

    items = _extract_items(data)
    normalized = [n for n in (_normalize_item(it, company) for it in items) if n]
    if not normalized:
        return {"ok": True, "fetched": len(items), "normalized": 0, "writeback": {"ok": False, "error": "无可归一化资产"},
                "endpoint": url}
    try:
        from app.tools.graph_writeback import upsert_assets_sync

        wb = upsert_assets_sync(normalized, task_id=str(task_id or ""), source="scopesentry", db_path=db_path)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"资产写入失败: {exc}", "fetched": len(items), "normalized": len(normalized)}
    return {
        "ok": bool(wb.get("ok", True)),
        "fetched": len(items),
        "normalized": len(normalized),
        "endpoint": url,
        "writeback": wb,
    }
