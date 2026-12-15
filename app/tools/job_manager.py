"""异步后台作业池（job_start / job_status / job_output / job_stop）。

将长耗时子进程（如受控路径探测、证书枚举、大包解析或自定义核验脚本）与单轮 LLM 阻塞等待解耦：
1. 启动前复用与 run_shell 完全一致的安全护栏（check_task_forbidden + check_command）；
2. 独立守护线程增量收集 stdout/stderr 至有界缓冲区（512KB 上限），支持按字符游标增量拉取；
3. 支持超时自动收敛与任务/Worker 退出时整组进程树回收，杜绝僵尸进程泄漏。
"""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.tools.guard import CommandBlocked, NeedsConfirm, check_command, check_rm_cwd, check_task_forbidden

MAX_JOB_OUTPUT_CHARS = 256_000
MAX_CONCURRENT_JOBS_PER_TASK = 6
DEFAULT_JOB_TIMEOUT = 300


@dataclass
class ManagedBackgroundJob:
    job_id: str
    task_id: str
    label: str
    command: str
    cwd: str
    started_at: float
    timeout_sec: int
    proc: subprocess.Popen[str]
    state: str = "running"  # running / completed / failed / stopped / timed_out
    exit_code: int | None = None
    finished_at: float | None = None
    truncated: bool = False
    _buf: list[str] = field(default_factory=list)
    _buf_chars: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def append_output(self, chunk: str) -> None:
        if not chunk:
            return
        with self._lock:
            if self._buf_chars >= MAX_JOB_OUTPUT_CHARS:
                self.truncated = True
                return
            remain = MAX_JOB_OUTPUT_CHARS - self._buf_chars
            piece = chunk[:remain]
            self._buf.append(piece)
            self._buf_chars += len(piece)
            if len(chunk) > remain:
                self.truncated = True

    def read_output(self, offset: int = 0, max_chars: int = 8000) -> tuple[str, int]:
        with self._lock:
            full = "".join(self._buf)
        safe_off = max(0, min(int(offset or 0), len(full)))
        safe_max = max(1, min(int(max_chars or 8000), 32000))
        sliced = full[safe_off : safe_off + safe_max]
        return sliced, safe_off + len(sliced)

    def to_summary(self) -> dict[str, Any]:
        now = time.time()
        elapsed = round((self.finished_at or now) - self.started_at, 2)
        return {
            "job_id": self.job_id,
            "task_id": self.task_id,
            "label": self.label,
            "command": self.command[:300],
            "state": self.state,
            "exit_code": self.exit_code,
            "elapsed_seconds": elapsed,
            "output_chars": self._buf_chars,
            "output_truncated": self.truncated,
        }


class BackgroundJobPool:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, ManagedBackgroundJob] = {}

    @staticmethod
    def _terminate_proc(proc: subprocess.Popen[Any]) -> None:
        try:
            if proc.poll() is not None:
                return
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
            else:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def start_job(
        self,
        command: str,
        *,
        cwd: str | Path,
        task_id: str = "",
        label: str = "",
        timeout: int | None = None,
        enterprise: bool = False,
        forbidden_ops: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cmd = (command or "").strip()
        if not cmd:
            return {"ok": False, "error": "command 不能为空"}

        work_path = Path(cwd).resolve()
        work_path.mkdir(parents=True, exist_ok=True)
        try:
            check_task_forbidden(cmd, forbidden_ops or [])
            check_rm_cwd(cmd, str(work_path))
            check_command(cmd, enterprise=enterprise, confirm_destructive=False, confirm_reason="")
        except (NeedsConfirm, CommandBlocked) as exc:
            return {"ok": False, "blocked": True, "error": f"后台作业安全护栏拦截：{exc}"}

        with self._lock:
            running_for_task = sum(
                1 for j in self._jobs.values() if j.task_id == task_id and j.state == "running"
            )
            if running_for_task >= MAX_CONCURRENT_JOBS_PER_TASK:
                return {
                    "ok": False,
                    "blocked": True,
                    "error": f"当前任务并发后台作业已达上限（{MAX_CONCURRENT_JOBS_PER_TASK}），请先通过 job_status/job_stop 收敛存量作业。",
                }

        timeout_sec = max(5, min(int(timeout or DEFAULT_JOB_TIMEOUT), 900))
        try:
            from app.tools.opsec import sanitized_subprocess_env

            merged_env = {**sanitized_subprocess_env(None), **(env or {})}
        except Exception:
            merged_env = {**os.environ, **(env or {})}
        popen_kwargs: dict[str, Any] = {
            "shell": True,
            "cwd": str(work_path),
            "env": merged_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True

        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
        except Exception as exc:
            return {"ok": False, "error": f"启动后台进程失败: {exc}"}

        jid = f"job_{uuid.uuid4().hex[:12]}"
        job = ManagedBackgroundJob(
            job_id=jid,
            task_id=task_id or "global",
            label=(label or cmd[:48]).strip()[:80],
            command=cmd,
            cwd=str(work_path),
            started_at=time.time(),
            timeout_sec=timeout_sec,
            proc=proc,
        )
        with self._lock:
            self._jobs[jid] = job

        def _monitor() -> None:
            def _reader() -> None:
                try:
                    assert proc.stdout is not None
                    while True:
                        chunk = proc.stdout.read(2048)
                        if not chunk:
                            break
                        job.append_output(chunk)
                except Exception:
                    pass

            rt = threading.Thread(target=_reader, daemon=True)
            rt.start()
            try:
                rc = proc.wait(timeout=timeout_sec)
                rt.join(timeout=2.0)
                job.exit_code = rc
                job.finished_at = time.time()
                if job.state == "running":
                    job.state = "completed" if rc == 0 else "failed"
            except subprocess.TimeoutExpired:
                self._terminate_proc(proc)
                rt.join(timeout=2.0)
                job.exit_code = -1
                job.finished_at = time.time()
                if job.state == "running":
                    job.state = "timed_out"
                job.append_output(f"\n[系统] 后台作业达到超时上限 {timeout_sec}s，已自动终止。\n")
            except Exception as exc:
                self._terminate_proc(proc)
                job.finished_at = time.time()
                if job.state == "running":
                    job.state = "failed"
                job.append_output(f"\n[系统] 监控异常: {exc}\n")

        threading.Thread(target=_monitor, daemon=True).start()
        return {
            "ok": True,
            **job.to_summary(),
            "guidance": f"后台作业 `{jid}` 已启动。可先继续其它接口验证，稍后调用 job_status/job_output(job_id='{jid}') 读取结果。",
        }

    def get_status(self, job_id: str, *, task_id: str = "") -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get((job_id or "").strip())
        if job is None or (task_id and job.task_id != task_id and job.task_id != "global"):
            return {"ok": False, "error": f"未找到后台作业 `{job_id}`"}
        return {"ok": True, **job.to_summary()}

    def get_output(
        self,
        job_id: str,
        *,
        offset: int = 0,
        max_chars: int = 8000,
        task_id: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get((job_id or "").strip())
        if job is None or (task_id and job.task_id != task_id and job.task_id != "global"):
            return {"ok": False, "error": f"未找到后台作业 `{job_id}`"}
        chunk, next_offset = job.read_output(offset=offset, max_chars=max_chars)
        eof = (job.state != "running") and (next_offset >= job._buf_chars)
        return {
            "ok": True,
            **job.to_summary(),
            "offset": max(0, int(offset or 0)),
            "next_offset": next_offset,
            "eof": eof,
            "stdout": chunk,
        }

    def stop_job(self, job_id: str, *, task_id: str = "") -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get((job_id or "").strip())
        if job is None or (task_id and job.task_id != task_id and job.task_id != "global"):
            return {"ok": False, "error": f"未找到后台作业 `{job_id}`"}
        if job.state == "running":
            job.state = "stopped"
            job.finished_at = time.time()
            self._terminate_proc(job.proc)
        return {"ok": True, **job.to_summary()}

    def list_jobs(self, *, task_id: str = "") -> list[dict[str, Any]]:
        with self._lock:
            items = [
                j.to_summary()
                for j in self._jobs.values()
                if not task_id or j.task_id == task_id
            ]
        items.sort(key=lambda x: x["job_id"], reverse=True)
        return items[:60]

    def stop_all_for_task(self, task_id: str) -> int:
        if not task_id:
            return 0
        with self._lock:
            targets = [j for j in self._jobs.values() if j.task_id == task_id and j.state == "running"]
        for j in targets:
            j.state = "stopped"
            j.finished_at = time.time()
            self._terminate_proc(j.proc)
        return len(targets)


job_pool = BackgroundJobPool()
