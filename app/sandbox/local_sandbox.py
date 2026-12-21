"""Hardened local subprocess sandbox (fallback when Docker/gVisor is unavailable).

Enforces:
- Strict environment sanitization (zero control-plane tokens, DB keys, or LLM secrets).
- Working-directory confinement for file read/write operations.
- Process-group isolation & reliable timeout termination.
- Hard output byte truncation.
- Optional POSIX RLIMIT_CPU / RLIMIT_NOFILE caps when running on Linux/macOS.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from app.sandbox.base import ExecResult, SandboxConfig
from app.tools.opsec import is_sensitive_key, sanitized_subprocess_env


def _posix_preexec(config: SandboxConfig):
    if os.name == "nt":
        return None

    def _apply() -> None:
        try:
            os.setsid()
        except OSError:
            pass
        try:
            import resource

            cpu_cap = max(5, int(config.timeout_sec) + 5)
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_cap, cpu_cap))
            resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
        except Exception:
            pass

    return _apply


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        if os.name != "nt":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _build_safe_env(config: SandboxConfig, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = sanitized_subprocess_env()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("PYTHONUTF8", "1")
    if config.proxy_url:
        env["HTTP_PROXY"] = config.proxy_url
        env["HTTPS_PROXY"] = config.proxy_url
    for src in (config.extra_env or {}, extra or {}):
        for k, v in src.items():
            kk = str(k)
            if kk.upper() == "RIDDLE_TOOL_ARGS" or not is_sensitive_key(kk):
                env[kk] = str(v)
    return env


class LocalSubprocessSandbox:
    """Hardened local process sandbox with sanitized env and path confinement."""

    backend_name = "local"

    def __init__(self, config: SandboxConfig | None = None) -> None:
        self.config = config or SandboxConfig()
        if self.config.work_dir:
            self.work_dir = Path(self.config.work_dir).resolve()
            self._owns_workdir = False
        else:
            self.work_dir = Path(tempfile.mkdtemp(prefix="riddle_sbx_")).resolve()
            self._owns_workdir = True
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def _confine_path(self, rel_path: str) -> Path:
        candidate = (self.work_dir / rel_path).resolve()
        try:
            candidate.relative_to(self.work_dir)
        except ValueError as exc:
            raise PermissionError(f"Sandbox path escape denied: {rel_path!r}") from exc
        return candidate

    def write_file(self, rel_path: str, content: bytes | str) -> Path:
        target = self._confine_path(rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        target.write_bytes(raw)
        return target

    def read_file(self, rel_path: str) -> bytes:
        target = self._confine_path(rel_path)
        return target.read_bytes()

    def _run_proc(
        self,
        args: list[str] | str,
        *,
        shell: bool,
        timeout: int,
        cwd: Path,
        env: dict[str, str],
    ) -> ExecResult:
        t0 = time.perf_counter()
        proc: subprocess.Popen | None = None
        try:
            proc = subprocess.Popen(
                args,
                shell=shell,
                cwd=str(cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=_posix_preexec(self.config),
            )
            try:
                out_b, err_b = proc.communicate(timeout=timeout)
                timed_out = False
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                out_b, err_b = proc.communicate(timeout=3)
                timed_out = True
            cap = max(1024, int(self.config.max_output_bytes))
            truncated = len(out_b) > cap or len(err_b) > cap
            stdout = out_b[:cap].decode("utf-8", errors="replace")
            stderr = err_b[:cap].decode("utf-8", errors="replace")
            combined = (stdout + ("\n" + stderr if stderr else "")).strip()
            rc = proc.returncode if proc.returncode is not None else -1
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            return ExecResult(
                ok=(rc == 0 and not timed_out),
                return_code=rc,
                stdout=stdout,
                stderr=stderr,
                output=combined,
                elapsed_ms=elapsed_ms,
                timed_out=timed_out,
                truncated=truncated,
                backend=self.backend_name,
                error=f"Execution timed out after {timeout}s" if timed_out else "",
            )
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            return ExecResult(
                ok=False,
                return_code=-1,
                elapsed_ms=elapsed_ms,
                backend=self.backend_name,
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if proc is not None and proc.poll() is None:
                _kill_group(proc)

    def exec_command(
        self,
        command: str,
        *,
        timeout: int | None = None,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
    ) -> ExecResult:
        eff_timeout = max(1, min(int(timeout or self.config.timeout_sec), 180))
        eff_cwd = Path(cwd).resolve() if cwd else self.work_dir
        eff_cwd.mkdir(parents=True, exist_ok=True)
        safe_env = _build_safe_env(self.config, env)
        return self._run_proc(command, shell=True, timeout=eff_timeout, cwd=eff_cwd, env=safe_env)

    def exec_python(
        self,
        code: str,
        *,
        inputs: dict[str, Any] | None = None,
        timeout: int | None = None,
        cwd: str | Path | None = None,
    ) -> ExecResult:
        eff_timeout = max(1, min(int(timeout or self.config.timeout_sec), 120))
        eff_cwd = Path(cwd).resolve() if cwd else self.work_dir
        eff_cwd.mkdir(parents=True, exist_ok=True)
        script_name = f"_sbx_{uuid.uuid4().hex[:10]}.py"
        script_path = eff_cwd / script_name
        wrapper = (
            "import json, os\n"
            "args = json.loads(os.environ.get('RIDDLE_TOOL_ARGS', '{}'))\n"
            f"{code}\n"
        )
        safe_env = _build_safe_env(
            self.config,
            {"RIDDLE_TOOL_ARGS": json.dumps(inputs or {}, ensure_ascii=False)},
        )
        try:
            script_path.write_text(wrapper, encoding="utf-8")
            return self._run_proc(
                [sys.executable, "-I", str(script_path)],
                shell=False,
                timeout=eff_timeout,
                cwd=eff_cwd,
                env=safe_env,
            )
        finally:
            try:
                script_path.unlink(missing_ok=True)
            except OSError:
                pass

    def health(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "ok": True,
            "isolation": "process_env_sanitized",
            "work_dir": str(self.work_dir),
            "note": "Local fallback sandbox; configure RIDDLE_SANDBOX_MODE=container with Docker for OS-level isolation.",
        }

    def cleanup(self) -> None:
        if self._owns_workdir and self.work_dir.exists():
            import shutil

            shutil.rmtree(self.work_dir, ignore_errors=True)
