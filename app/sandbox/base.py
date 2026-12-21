"""Core protocols and dataclasses for the Zero-Trust Sandbox Plane."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


@dataclass
class SandboxConfig:
    """Resource and isolation policy for a sandbox execution context."""

    task_id: str = ""
    work_dir: str = ""
    timeout_sec: int = 30
    max_output_bytes: int = 256 * 1024
    memory_limit_mb: int = 512
    cpu_limit: float = 1.0
    pids_limit: int = 128
    read_only_root: bool = True
    network_mode: str = "bridge"
    image: str = "riddle-sandbox:latest"
    extra_env: dict[str, str] = field(default_factory=dict)
    proxy_url: str = ""
    allow_loopback: bool = False


@dataclass
class ExecResult:
    """Normalized execution result from any SandboxProvider."""

    ok: bool
    return_code: int = -1
    stdout: str = ""
    stderr: str = ""
    output: str = ""
    elapsed_ms: int = 0
    timed_out: bool = False
    truncated: bool = False
    backend: str = "local"
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "return_code": self.return_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "output": self.output,
            "elapsed_ms": self.elapsed_ms,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "backend": self.backend,
            "error": self.error,
        }


@runtime_checkable
class SandboxProvider(Protocol):
    backend_name: str

    def exec_command(
        self,
        command: str,
        *,
        timeout: int | None = None,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
    ) -> ExecResult: ...

    def exec_python(
        self,
        code: str,
        *,
        inputs: dict[str, Any] | None = None,
        timeout: int | None = None,
        cwd: str | Path | None = None,
    ) -> ExecResult: ...

    def write_file(self, rel_path: str, content: bytes | str) -> Path: ...
    def read_file(self, rel_path: str) -> bytes: ...
    def health(self) -> dict[str, Any]: ...
    def cleanup(self) -> None: ...
