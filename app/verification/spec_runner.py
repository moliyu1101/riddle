"""Declarative VerificationSpec compiler & stateless sandbox verifier (v3.0).

Eliminates hallucinated findings by compiling every candidate finding into a
deterministic executable verification script and running it inside a fresh
stateless ``SandboxProvider``. Returns machine-checked status:
``verified`` | ``unverified`` | ``false_positive`` | ``error``.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from app.sandbox.base import SandboxConfig, SandboxProvider
from app.sandbox.factory import create_sandbox_provider


@dataclass
class VerificationSpec:
    finding_id: str
    title: str
    method: str = "GET"
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    expected_status: int | None = 200
    must_contain: list[str] = field(default_factory=list)
    must_not_contain: list[str] = field(default_factory=list)
    custom_python: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "method": self.method,
            "url": self.url,
            "headers": self.headers,
            "body": self.body,
            "expected_status": self.expected_status,
            "must_contain": self.must_contain,
            "must_not_contain": self.must_not_contain,
            "has_custom_python": bool(self.custom_python.strip()),
        }


def compile_finding_to_spec(finding: dict[str, Any]) -> VerificationSpec:
    """Compile a Finding dictionary into a reproducible declarative VerificationSpec."""
    method = "GET"
    headers: dict[str, str] = {}
    body = ""
    raw_req = str(finding.get("raw_request") or finding.get("poc_http") or "").strip()
    if raw_req:
        head_part, _, body_part = raw_req.replace("\r\n", "\n").partition("\n\n")
        lines = head_part.splitlines()
        if lines:
            parts = lines[0].split()
            if len(parts) >= 2 and parts[0].upper() in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH"):
                method = parts[0].upper()
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                if k.strip().lower() not in ("host", "content-length", "connection"):
                    headers[k.strip()] = v.strip()
        if method in ("POST", "PUT", "PATCH") and body_part.strip():
            body = body_part.strip()[:4000]

    expected_status: int | None = 200
    raw_resp = str(finding.get("raw_response") or "").strip()
    if raw_resp.startswith("HTTP/"):
        try:
            expected_status = int(raw_resp.splitlines()[0].split()[1])
        except Exception:
            expected_status = 200

    ev = finding.get("evidence") or {}
    must_contain: list[str] = []
    if isinstance(ev, dict):
        for k in ("marker", "proof_snippet", "matched_keyword"):
            val = str(ev.get(k) or "").strip()
            if val:
                must_contain.append(val[:120])

    return VerificationSpec(
        finding_id=str(finding.get("id") or "tmp"),
        title=str(finding.get("title") or "Untitled Finding"),
        method=method,
        url=str(finding.get("target_url") or ""),
        headers=headers,
        body=body,
        expected_status=expected_status,
        must_contain=must_contain,
    )


_RUNNER_SCRIPT = r"""
import json, urllib.request, urllib.error

spec = args["spec"]
url = spec["url"]
method = spec.get("method", "GET").upper()
headers = spec.get("headers") or {}
body = spec.get("body") or ""
data = body.encode("utf-8") if (body and method in ("POST", "PUT", "PATCH")) else None

req = urllib.request.Request(url, data=data, headers=headers, method=method)
status = 0
resp_body = ""
err = ""
try:
    with urllib.request.urlopen(req, timeout=10) as resp:
        status = resp.status
        resp_body = resp.read(65536).decode("utf-8", errors="replace")
except urllib.error.HTTPError as he:
    status = he.code
    resp_body = he.read(65536).decode("utf-8", errors="replace")
except Exception as e:
    err = f"{type(e).__name__}: {e}"

checks = []
ok = not err
if not err:
    exp_s = spec.get("expected_status")
    if exp_s is not None:
        pass_s = (status == int(exp_s))
        checks.append({"check": "status", "expected": int(exp_s), "actual": status, "passed": pass_s})
        ok = ok and pass_s
    for m in spec.get("must_contain") or []:
        pass_m = (m in resp_body)
        checks.append({"check": "must_contain", "expected": m, "passed": pass_m})
        ok = ok and pass_m
    for m in spec.get("must_not_contain") or []:
        pass_mn = (m not in resp_body)
        checks.append({"check": "must_not_contain", "expected": m, "passed": pass_mn})
        ok = ok and pass_mn

print(json.dumps({
    "ok": ok,
    "status": status,
    "error": err,
    "checks": checks,
    "body_preview": resp_body[:500],
}, ensure_ascii=False))
"""


def run_verification_spec_in_sandbox(
    spec: VerificationSpec,
    *,
    sandbox: SandboxProvider | None = None,
    timeout: int = 20,
    base_url_override: str = "",
) -> dict[str, Any]:
    """Execute a ``VerificationSpec`` in a fresh stateless sandbox."""
    target_url = spec.url
    if base_url_override and target_url:
        parsed = urlparse(target_url)
        base = base_url_override.rstrip("/")
        path_q = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        target_url = base + path_q

    owns_sbx = sandbox is None
    sbx = sandbox or create_sandbox_provider(SandboxConfig(timeout_sec=timeout), mode="local")
    try:
        code = spec.custom_python.strip() if spec.custom_python.strip() else _RUNNER_SCRIPT
        payload = {"spec": {**spec.to_dict(), "url": target_url, "body": spec.body, "headers": spec.headers}}
        res = sbx.exec_python(code, inputs=payload, timeout=timeout)
        if not res.ok:
            return {
                "verdict": "error",
                "verified": False,
                "finding_id": spec.finding_id,
                "sandbox_backend": res.backend,
                "error": res.error or res.output[:500],
                "checks": [],
            }
        try:
            data = json.loads((res.stdout or "").strip().splitlines()[-1])
        except Exception as exc:
            return {
                "verdict": "error",
                "verified": False,
                "finding_id": spec.finding_id,
                "sandbox_backend": res.backend,
                "error": f"Invalid verifier output: {exc}",
                "checks": [],
            }
        if data.get("error"):
            return {
                "verdict": "error",
                "verified": False,
                "finding_id": spec.finding_id,
                "sandbox_backend": res.backend,
                "error": data["error"],
                "checks": data.get("checks") or [],
            }
        passed = bool(data.get("ok"))
        return {
            "verdict": "verified" if passed else "false_positive",
            "verified": passed,
            "finding_id": spec.finding_id,
            "status_code": data.get("status"),
            "checks": data.get("checks") or [],
            "body_preview": data.get("body_preview") or "",
            "sandbox_backend": res.backend,
        }
    finally:
        if owns_sbx:
            sbx.cleanup()
