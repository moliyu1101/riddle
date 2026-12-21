"""Playwright / CDP Client-Side SPA Runtime Security Auditor.

Inspects live SPA route transitions, network requests (fetch/XHR), WebSocket
connections, localStorage/sessionStorage keys, and OAuth/postMessage patterns.
Gracefully degrades when Playwright or Chromium is unavailable.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse


def _analyze_collected_telemetry(
    url: str,
    *,
    requests_seen: list[str],
    ws_urls: list[str],
    storage_keys: list[str],
    inline_postmessage: bool,
    oauth_params: list[str],
) -> list[dict[str, Any]]:
    notes: list[dict[str, Any]] = []
    if ws_urls:
        notes.append({"kind": "websocket_surface", "severity": "info", "detail": f"Discovered {len(ws_urls)} WebSocket endpoints"})
    if any(k for k in storage_keys if any(t in k.lower() for t in ("token", "jwt", "auth", "secret", "session"))):
        notes.append({"kind": "token_in_web_storage", "severity": "medium", "detail": f"Sensitive-looking WebStorage keys: {storage_keys[:10]}"})
    if inline_postmessage:
        notes.append({"kind": "postmessage_listener", "severity": "info", "detail": "Page registers window.postMessage listener; verify origin checks"})
    if oauth_params:
        notes.append({"kind": "oauth_flow_detected", "severity": "info", "detail": f"Detected OAuth/OIDC parameters: {sorted(set(oauth_params))}"})
    return notes


def audit_spa_runtime(url: str, *, timeout_ms: int = 12_000) -> dict[str, Any]:
    """Run headless Chromium inspection of a SPA target with graceful fallback."""
    parsed = urlparse(url)
    oauth_keys = [p.split("=")[0] for p in (parsed.query or "").split("&") if p.split("=")[0].lower() in ("redirect_uri", "state", "code_challenge", "client_id", "response_type")]
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except Exception as exc:
        return {
            "ok": False,
            "available": False,
            "url": url,
            "error": f"Playwright unavailable: {exc}",
            "observations": _analyze_collected_telemetry(
                url, requests_seen=[], ws_urls=[], storage_keys=[], inline_postmessage=False, oauth_params=oauth_keys
            ),
        }

    req_urls: list[str] = []
    ws_urls: list[str] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            page.on("request", lambda req: req_urls.append(req.url) if len(req_urls) < 120 else None)
            page.on("websocket", lambda ws: ws_urls.append(ws.url) if len(ws_urls) < 30 else None)
            page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            storage_keys = page.evaluate("() => [...Object.keys(localStorage), ...Object.keys(sessionStorage)]")
            has_pm = bool(page.evaluate("() => document.documentElement.innerHTML.includes('addEventListener') && document.documentElement.innerHTML.includes('message')"))
            browser.close()
        api_paths = sorted({u for u in req_urls if any(x in u.lower() for x in ("/api/", "/graphql", "/v1/", "/v2/"))})
        return {
            "ok": True,
            "available": True,
            "url": url,
            "discovered_apis": api_paths[:60],
            "websocket_urls": ws_urls,
            "storage_keys": list(storage_keys or [])[:40],
            "has_postmessage_hook": has_pm,
            "observations": _analyze_collected_telemetry(
                url,
                requests_seen=req_urls,
                ws_urls=ws_urls,
                storage_keys=list(storage_keys or []),
                inline_postmessage=has_pm,
                oauth_params=oauth_keys,
            ),
        }
    except Exception as exc:
        return {"ok": False, "available": True, "url": url, "error": f"CDP runtime audit failed: {exc}", "observations": []}
