"""Sandbox provider factory & live runtime status probe."""
from __future__ import annotations

import os
from typing import Any

from app.sandbox.base import ExecResult, SandboxConfig, SandboxProvider
from app.sandbox.container_sandbox import ContainerSandbox, docker_available, sandbox_image_available
from app.sandbox.local_sandbox import LocalSubprocessSandbox


class UnavailableContainerSandbox:
    """Fail-closed sandbox returned when container isolation is required but unavailable."""

    backend_name = "unavailable"

    def __init__(self, config: SandboxConfig | None = None, reason: str = "docker_unavailable") -> None:
        self.config = config or SandboxConfig()
        self.reason = reason

    def exec_command(self, command: str, *, timeout: int | None = None, cwd: Any = None, env: dict[str, str] | None = None) -> ExecResult:
        return ExecResult(ok=False, return_code=-1, backend="unavailable", error=f"container_isolation_unavailable:{self.reason}")

    def exec_python(self, code: str, *, inputs: dict[str, Any] | None = None, timeout: int | None = None, cwd: Any = None) -> ExecResult:
        return ExecResult(ok=False, return_code=-1, backend="unavailable", error=f"container_isolation_unavailable:{self.reason}")

    def write_file(self, rel_path: str, content: bytes | str) -> Any:
        raise RuntimeError(f"container_isolation_unavailable:{self.reason}")

    def read_file(self, rel_path: str) -> bytes:
        raise RuntimeError(f"container_isolation_unavailable:{self.reason}")

    def health(self) -> dict[str, Any]:
        return {"ok": False, "backend": "unavailable", "reason": self.reason}

    def cleanup(self) -> None:
        return None


def sandbox_mode() -> str:
    raw = os.environ.get("RIDDLE_SANDBOX_MODE", "auto").strip().lower()
    if raw in ("container", "docker", "oci"):
        return "container"
    if raw in ("local", "subprocess", "host"):
        return "local"
    return "auto"


def create_sandbox_provider(
    config: SandboxConfig | None = None,
    *,
    mode: str | None = None,
) -> SandboxProvider:
    chosen = (mode or sandbox_mode()).strip().lower()
    cfg = config or SandboxConfig()
    if chosen == "container":
        if not docker_available():
            return UnavailableContainerSandbox(cfg, reason="docker_unavailable")
        return ContainerSandbox(cfg)
    if chosen == "local":
        return LocalSubprocessSandbox(cfg)
    img = os.environ.get("RIDDLE_SANDBOX_IMAGE", cfg.image)
    if docker_available() and sandbox_image_available(img):
        return ContainerSandbox(cfg)
    return LocalSubprocessSandbox(cfg)


def sandbox_runtime_status() -> dict[str, Any]:
    mode = sandbox_mode()
    dk = bool(docker_available())
    img = os.environ.get("RIDDLE_SANDBOX_IMAGE", "riddle-sandbox:latest")
    img_ok = bool(sandbox_image_available(img)) if dk else False
    if mode == "container":
        actual_backend = "container" if dk else "unavailable"
    elif mode == "local":
        actual_backend = "local"
    else:
        actual_backend = "container" if (dk and img_ok) else "local"
    zero_trust = actual_backend == "container" and dk
    return {
        "configured_mode": mode,
        "active_backend": actual_backend,
        "actual_backend": actual_backend,
        "docker_available": dk,
        "image_available": img_ok,
        "image": img,
        "zero_trust_isolation": zero_trust,
        "ready": actual_backend != "unavailable",
    }
