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


# ── Riddle 1.0: SPA Contract Harvester & Client Signer Detector ──────────────
import re as _re

_SIGN_PATTERNS: tuple[tuple[str, _re.Pattern[str]], ...] = (
    ("hmac_sha256", _re.compile(r"\b(HmacSHA256|createHmac\s*\(\s*['\"]sha256|crypto\.subtle\.sign)", _re.I)),
    ("aes_crypto", _re.compile(r"\b(CryptoJS\.AES|AES\.encrypt|createCipheriv)", _re.I)),
    ("rsa_encrypt", _re.compile(r"\b(JSEncrypt|RSA-OAEP|setPublicKey)", _re.I)),
    ("md5_sign", _re.compile(r"\b(md5\s*\(|CryptoJS\.MD5)\s*[^;]{0,120}(sign|token|nonce|timestamp)", _re.I)),
    ("nonce_timestamp_header", _re.compile(r"['\"](x-sign|x-signature|x-timestamp|x-nonce|sign)['\"]", _re.I)),
)


def detect_client_signing_hooks(js_sources: list[str] | dict[str, str]) -> dict[str, Any]:
    """Scan JS bundles for client-side signing/encryption logic & emit a signer helper template."""
    items: list[tuple[str, str]] = (
        list(js_sources.items()) if isinstance(js_sources, dict) else [(f"bundle_{i}.js", s) for i, s in enumerate(js_sources or [])]
    )
    hooks: list[dict[str, Any]] = []
    for name, src in items:
        text = str(src or "")
        for kind, pat in _SIGN_PATTERNS:
            for m in pat.finditer(text):
                start = max(0, m.start() - 60)
                end = min(len(text), m.end() + 120)
                hooks.append({
                    "bundle": name,
                    "kind": kind,
                    "match": m.group(0)[:80],
                    "snippet": text[start:end].replace("\n", " ")[:240],
                })
                if len(hooks) >= 30:
                    break
    template = ""
    if hooks:
        kinds = sorted({h["kind"] for h in hooks})
        template = (
            "def sign_request(params: dict, secret: str = '', ts: str = '', nonce: str = '') -> dict:\n"
            f"    # Detected client signing hooks: {', '.join(kinds)}\n"
            "    import hashlib, hmac, time\n"
            "    ts = ts or str(int(time.time()))\n"
            "    payload = '&'.join(f'{k}={params[k]}' for k in sorted(params))\n"
            "    sig = hmac.new(secret.encode(), f'{payload}&ts={ts}&nonce={nonce}'.encode(), hashlib.sha256).hexdigest()\n"
            "    return {'X-Timestamp': ts, 'X-Nonce': nonce, 'X-Signature': sig}\n"
        )
    return {
        "ok": True,
        "hooks_detected": len(hooks),
        "hooks": hooks,
        "signer_template": template,
    }


def harvest_spa_contracts(
    url: str,
    *,
    timeout_ms: int = 12_000,
    task_id: str = "",
) -> dict[str, Any]:
    """Capture XHR/Fetch/GraphQL/WebSocket contracts & JS signing hooks from a SPA."""
    base = audit_spa_runtime(url, timeout_ms=timeout_ms)
    contracts: list[dict[str, Any]] = []
    for api in base.get("discovered_apis") or []:
        contracts.append({"url": api, "method": "GET", "kind": "graphql" if "graphql" in api.lower() else "xhr_fetch"})
    for ws in base.get("websocket_urls") or []:
        contracts.append({"url": ws, "method": "WS", "kind": "websocket"})
    if task_id and contracts:
        try:
            from app.swarm.frontier import SwarmFrontier

            frontier = SwarmFrontier()
            for c in contracts[:20]:
                frontier.enqueue_ticket(
                    task_id=task_id,
                    kind="explore",
                    target_url=c["url"],
                    title=f"SPA 契约接口核验：{c['kind']}",
                    objective=f"验证前端自动采集的 {c['method']} {c['url']} 鉴权与注入边界",
                    priority=130.0,
                )
        except Exception:
            pass
    base["contracts"] = contracts
    base["contracts_count"] = len(contracts)
    return base
