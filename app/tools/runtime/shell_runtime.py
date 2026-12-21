"""Shell & Code-Execution-as-Tool runtime backed by Zero-Trust SandboxProvider."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.sandbox.base import SandboxConfig
from app.sandbox.factory import create_sandbox_provider
from app.tools.guard import CommandBlocked, NeedsConfirm, check_command, check_task_forbidden


def run_sandbox_python(
    code: str,
    *,
    inputs: dict[str, Any] | None = None,
    timeout: int = 20,
    work_dir: str | Path | None = None,
    task_id: str = "",
    proxy_url: str = "",
    forbidden_ops: list[str] | None = None,
    enterprise: bool = False,
) -> dict[str, Any]:
    """Execute short Python analysis/verification script inside the configured SandboxProvider."""
    src = str(code or "").strip()
    if not src:
        return {"ok": False, "kind": "arg_error", "error": "code 不能为空"}
    eff_timeout = max(1, min(int(timeout or 20), 90))
    if forbidden_ops:
        try:
            check_task_forbidden(src, forbidden_ops)
        except CommandBlocked as exc:
            return {"ok": False, "blocked": True, "error": str(exc)}
    try:
        check_command(src, enterprise=enterprise)
    except (CommandBlocked, NeedsConfirm) as exc:
        return {"ok": False, "blocked": True, "error": str(exc)}

    sbx = create_sandbox_provider(
        SandboxConfig(
            task_id=task_id,
            work_dir=str(work_dir) if work_dir else "",
            timeout_sec=eff_timeout,
            proxy_url=proxy_url,
            max_output_bytes=64 * 1024,
        )
    )
    try:
        res = sbx.exec_python(src, inputs=inputs or {}, timeout=eff_timeout, cwd=work_dir)
        out = res.to_dict()
        out["sandbox_backend"] = res.backend
        return out
    finally:
        sbx.cleanup()
