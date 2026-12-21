"""Sandbox provider factory & live runtime status probe."""
from __future__ import annotations

import os
from typing import Any

from app.sandbox.base import SandboxConfig, SandboxProvider
from app.sandbox.container_sandbox import ContainerSandbox, docker_available
from app.sandbox.local_sandbox import LocalSubprocessSandbox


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
        return ContainerSandbox(cfg)
    if chosen == "local":
        return LocalSubprocessSandbox(cfg)
    if docker_available():
        return ContainerSandbox(cfg)
    return LocalSubprocessSandbox(cfg)


def sandbox_runtime_status() -> dict[str, Any]:
    mode = sandbox_mode()
    dk = docker_available()
    active_backend = "container" if (mode == "container" or (mode == "auto" and dk)) else "local"
    return {
        "configured_mode": mode,
        "active_backend": active_backend,
        "docker_available": dk,
        "image": os.environ.get("RIDDLE_SANDBOX_IMAGE", "riddle-sandbox:latest"),
        "zero_trust_isolation": active_backend == "container",
    }
