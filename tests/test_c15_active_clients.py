"""C15 认证态/主动协议客户端回归：SQL 白名单、驱动缺失降级、Program Profile 拦截、假驱动闭环。"""
from __future__ import annotations

from types import SimpleNamespace

from app.tools import active_clients as ac
from app.tools.executor import ToolExecutor


def test_read_only_sql_whitelist_and_guards(monkeypatch):
    assert ac.is_read_only_sql("SELECT version()")
    assert ac.is_read_only_sql("  show tables")
    assert ac.is_read_only_sql("WITH x AS (SELECT 1) SELECT * FROM x")
    assert not ac.is_read_only_sql("DELETE FROM users")
    assert not ac.is_read_only_sql("DROP TABLE users")

    bad = ac.active_protocol_enum("unknown", "127.0.0.1")
    assert bad["ok"] is False
    blocked = ac.active_protocol_enum(
        "mysql", "db.corp.local", program_profile={"denied_hosts": ["*.corp.local"]},
    )
    assert blocked["ok"] is False and blocked.get("program_profile_blocked") is True

    # 驱动缺失优雅降级
    monkeypatch.setattr(ac, "_load_driver", lambda name: None)
    miss = ac.active_protocol_enum("redis", "127.0.0.1")
    assert miss["ok"] is False and miss.get("driver_missing") is True
    assert "缺少可选驱动" in miss["error"]

    # SSH 必须显式 confirm
    ssh_deny = ac.ssh_exec_command("10.0.0.5", username="root", command="id", confirm=False)
    assert ssh_deny["ok"] is False and ssh_deny.get("approval_required") is True


def test_fake_redis_and_ssh_drivers_happy_path(monkeypatch):
    class _FakeRedis:
        def __init__(self, **kw):
            self.kw = kw

        def ping(self):
            return True

        def info(self):
            return {"redis_version": "7.2.0", "os": "Linux", "connected_clients": 3}

        def dbsize(self):
            return 7

        def scan_iter(self, count=20):
            return iter(["session:1", "user:2"])

        def get(self, key):
            return f"val-{key}"

        def close(self):
            return None

    monkeypatch.setattr(ac, "_load_driver", lambda name: SimpleNamespace(Redis=_FakeRedis))
    res = ac.active_protocol_enum("redis", "127.0.0.1", password="pw")
    assert res["ok"] is True and res["authenticated"] is True
    assert res["dbsize"] == 7 and "session:1" in res["keys_sample"]
    assert res["values_sample"]["session:1"].startswith("val-")

    class _FakeChannel:
        def recv_exit_status(self):
            return 0

    class _FakeStream:
        def __init__(self, data: bytes):
            self._data = data
            self.channel = _FakeChannel()

        def read(self):
            return self._data

    class _FakeSSHClient:
        def set_missing_host_key_policy(self, policy):
            return None

        def connect(self, **kw):
            self.kw = kw

        def exec_command(self, cmd, timeout=10):
            assert cmd == "id"
            return None, _FakeStream(b"uid=0(root) gid=0(root)\n"), _FakeStream(b"")

        def close(self):
            return None

    class _AutoAddPolicy:
        pass

    fake_paramiko = SimpleNamespace(SSHClient=_FakeSSHClient, AutoAddPolicy=_AutoAddPolicy)
    monkeypatch.setattr(ac, "_load_driver", lambda name: fake_paramiko if name == "paramiko" else None)
    out = ac.ssh_exec_command("10.0.0.5", username="root", password="pw", command="id", confirm=True)
    assert out["ok"] is True and out["exit_code"] == 0 and "uid=0(root)" in out["stdout"]

    # ToolExecutor 入口同样受 Program Profile 黑名单拦截
    ex = ToolExecutor("host.corp.local", program_profile={"denied_hosts": ["*.corp.local"]})
    blk = ex.ssh_exec("host.corp.local", "root", password="pw", command="id", confirm=True)
    assert blk.get("blocked") is True and blk.get("program_profile_blocked") is True
