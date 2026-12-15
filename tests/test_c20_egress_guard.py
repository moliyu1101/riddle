"""C20 Egress Guard 回归：策略判定、子进程代理注入、fail-closed、CONNECT 主机级拦截。"""
from __future__ import annotations

import socket
import tempfile

import pytest

from app.fusion.local_http_proxy import SubprocessRecordingProxy
from app.tools import egress_guard
from app.tools.executor import ToolExecutor


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("RIDDLE_EGRESS_GUARD", raising=False)
    monkeypatch.delenv("RIDDLE_SUBPROCESS_PROXY", raising=False)


def test_egress_guard_activation_modes(monkeypatch):
    assert egress_guard.egress_guard_active({}) is False
    assert egress_guard.egress_guard_active({"allowed_hosts": ["example.com"]}) is True
    assert egress_guard.egress_guard_active({"denied_hosts": ["*.corp"]}) is True
    monkeypatch.setenv("RIDDLE_EGRESS_GUARD", "1")
    assert egress_guard.egress_guard_active({}) is True
    monkeypatch.setenv("RIDDLE_EGRESS_GUARD", "0")
    assert egress_guard.egress_guard_active({"denied_hosts": ["*.corp"]}) is False


def test_env_overrides_include_https_and_connect_is_denied_for_denied_host():
    proxy = SubprocessRecordingProxy(
        task_id="t_egress_1", program_profile={"denied_hosts": ["*.internal.test"]},
        allow_loopback_for_test=True,
    )
    try:
        env = proxy.env_overrides()
        assert env["HTTP_PROXY"].startswith("http://127.0.0.1:")
        assert env["HTTPS_PROXY"] == env["HTTP_PROXY"] and env["ALL_PROXY"] == env["HTTP_PROXY"]
        port = int(env["HTTP_PROXY"].rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
            s.sendall(b"CONNECT a.internal.test:443 HTTP/1.1\r\nHost: a.internal.test:443\r\n\r\n")
            resp = s.recv(512).decode("utf-8", "replace")
        assert "403" in resp.splitlines()[0], resp[:120]
    finally:
        proxy.close()


def test_run_shell_injects_egress_proxy_and_fails_closed(monkeypatch):
    with tempfile.TemporaryDirectory() as d:
        ex = ToolExecutor("example.com", work_dir=d, program_profile={"allowed_hosts": ["example.com"]})
        res = ex.run_shell('python -c "import os;print(os.environ.get(\'HTTP_PROXY\',\'\'))"')
        assert res.get("ok") is True
        assert "127.0.0.1" in str(res.get("output") or "")
        try:
            if getattr(ex, "_subproc_proxy", None) is not None:
                ex._subproc_proxy.close()
        except Exception:
            pass

    # 代理启动失败 → fail-closed 阻断
    def _boom(self):
        raise RuntimeError("simulated proxy bind failure")

    monkeypatch.setattr(SubprocessRecordingProxy, "start", _boom)
    with tempfile.TemporaryDirectory() as d:
        ex2 = ToolExecutor("example.com", work_dir=d, program_profile={"allowed_hosts": ["example.com"]})
        r2 = ex2.run_shell("echo hi")
        assert r2.get("blocked") is True and r2.get("egress_guard_blocked") is True
        assert "Egress Guard fail-closed" in str(r2.get("error") or "")
        j2 = ex2.job_start("echo hi")
        assert j2.get("ok") is False and j2.get("egress_guard_blocked") is True
