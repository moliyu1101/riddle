"""OCI/Docker ContainerSandbox provider for Zero-Trust physical isolation.

Security invariants:
- ``--read-only`` root filesystem with bounded ``/tmp`` tmpfs.
- ``--cap-drop=ALL`` and ``--security-opt=no-new-privileges``.
- Hard ``--memory``, ``--cpus``, and ``--pids-limit`` caps.
- Mounts ONLY the dedicated task workspace volume; NEVER mounts ``/app/data``,
  SQLite DB, Vault key, or control-plane secrets.
- Passes only sanitized environment variables (optional external Identity Broker proxy URL).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from app.sandbox.base import ExecResult, SandboxConfig
from app.tools.opsec import is_sensitive_key


def docker_available() -> bool:
    exe = shutil.which("docker")
    if not exe:
        return False
    try:
        res = subprocess.run([exe, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=4)
        return res.returncode == 0
    except Exception:
        return False


def sandbox_image_available(image: str | None = None) -> bool:
    exe = shutil.which("docker")
    if not exe:
        return False
    img = str(image or os.environ.get("RIDDLE_SANDBOX_IMAGE", "riddle-sandbox:latest")).strip()
    if not img:
        return False
    try:
        res = subprocess.run([exe, "image", "inspect", img], capture_output=True, text=True, timeout=4)
        return res.returncode == 0
    except Exception:
        return False


class ContainerSandbox:
    """Ephemeral Docker/OCI container sandbox."""

    backend_name = "container"

    def __init__(self, config: SandboxConfig | None = None) -> None:
        self.config = config or SandboxConfig()
        self.image = os.environ.get("RIDDLE_SANDBOX_IMAGE", self.config.image)
        if self.config.work_dir:
            self.work_dir = Path(self.config.work_dir).resolve()
            self._owns_workdir = False
        else:
            self.work_dir = Path(tempfile.mkdtemp(prefix="riddle_csbx_")).resolve()
            self._owns_workdir = True
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def _confine_path(self, rel_path: str) -> Path:
        candidate = (self.work_dir / rel_path).resolve()
        try:
            candidate.relative_to(self.work_dir)
        except ValueError as exc:
            raise PermissionError(f"Sandbox path escape denied: {rel_path!r}") from exc
        return candidate

    def build_docker_command(
        self,
        inner_cmd: list[str],
        *,
        env: dict[str, str] | None = None,
    ) -> list[str]:
        """Construct the hardened ``docker run`` invocation (pure helper for testability)."""
        cmd: list[str] = [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--memory={max(64, int(self.config.memory_limit_mb))}m",
            f"--cpus={max(0.25, float(self.config.cpu_limit))}",
            f"--pids-limit={max(16, int(self.config.pids_limit))}",
            "--tmpfs=/tmp:rw,noexec,nosuid,size=128m",
            "--user=65534:65534",
            f"--volume={self.work_dir}:/work:rw",
            "--workdir=/work",
            f"--network={self.config.network_mode}",
        ]
        if self.config.proxy_url:
            cmd.extend(["-e", f"HTTP_PROXY={self.config.proxy_url}", "-e", f"HTTPS_PROXY={self.config.proxy_url}"])
        for src in (self.config.extra_env or {}, env or {}):
            for k, v in src.items():
                kk = str(k)
                if kk.upper() == "RIDDLE_TOOL_ARGS" or not is_sensitive_key(kk):
                    cmd.extend(["-e", f"{kk}={v}"])
        cmd.append(self.image)
        cmd.extend(inner_cmd)
        return cmd

    def write_file(self, rel_path: str, content: bytes | str) -> Path:
        target = self._confine_path(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        target.write_bytes(raw)
        return target

    def read_file(self, rel_path: str) -> bytes:
        return self._confine_path(rel_path).read_bytes()

    def _run_docker(self, docker_cmd: list[str], timeout: int) -> ExecResult:
        t0 = time.perf_counter()
        try:
            completed = subprocess.run(
                docker_cmd,
                capture_output=True,
                timeout=timeout,
            )
            cap = max(1024, int(self.config.max_output_bytes))
            out_b, err_b = completed.stdout or b"", completed.stderr or b""
            truncated = len(out_b) > cap or len(err_b) > cap
            stdout = out_b[:cap].decode("utf-8", errors="replace")
            stderr = err_b[:cap].decode("utf-8", errors="replace")
            return ExecResult(
                ok=completed.returncode == 0,
                return_code=completed.returncode,
                stdout=stdout,
                stderr=stderr,
                output=(stdout + ("\n" + stderr if stderr else "")).strip(),
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
                truncated=truncated,
                backend=self.backend_name,
            )
        except subprocess.TimeoutExpired:
            return ExecResult(
                ok=False,
                return_code=-1,
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
                timed_out=True,
                backend=self.backend_name,
                error=f"Container sandbox execution timed out after {timeout}s",
            )
        except Exception as exc:
            return ExecResult(
                ok=False,
                return_code=-1,
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
                backend=self.backend_name,
                error=f"{type(exc).__name__}: {exc}",
            )

    def exec_command(
        self,
        command: str,
        *,
        timeout: int | None = None,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        eff_timeout = max(1, min(int(timeout or self.config.timeout_sec), 180))
        return self._run_docker(self.build_docker_command(["sh", "-c", command], env=env), eff_timeout)

    def exec_python(
        self,
        code: str,
        *,
        inputs: dict[str, Any] | None = None,
        timeout: int | None = None,
        cwd: str | Path | None = None,
    ) -> ExecResult:
        eff_timeout = max(1, min(int(timeout or self.config.timeout_sec), 120))
        script_name = f"_csbx_{uuid.uuid4().hex[:10]}.py"
        wrapper = (
            "import json, os\n"
            "args = json.loads(os.environ.get('RIDDLE_TOOL_ARGS', '{}'))\n"
            f"{code}\n"
        )
        script_path = self.write_file(script_name, wrapper)
        try:
            env = {"RIDDLE_TOOL_ARGS": json.dumps(inputs or {}, ensure_ascii=False)}
            return self._run_docker(self.build_docker_command(["python3", "-I", f"/work/{script_name}"], env=env), eff_timeout)
        finally:
            try:
                script_path.unlink(missing_ok=True)
            except OSError:
                pass

    def health(self) -> dict[str, Any]:
        avail = docker_available()
        return {
            "backend": self.backend_name,
            "ok": avail,
            "isolation": "oci_container_readonly_capdrop",
            "image": self.image,
            "work_dir": str(self.work_dir),
        }

    def cleanup(self) -> None:
        if self._owns_workdir and self.work_dir.exists():
            shutil.rmtree(self.work_dir, ignore_errors=True)
