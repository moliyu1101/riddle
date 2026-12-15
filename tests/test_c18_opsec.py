"""C18 OPSEC 痕迹治理回归：子进程凭据剥离、统一 UA、清理策略。"""
from __future__ import annotations

import os
import tempfile

from app.tools import opsec
from app.tools.executor import ToolExecutor


def test_sanitized_env_strips_secrets_but_keeps_runtime():
    base = {
        "PATH": "/usr/bin", "HOME": "/root", "LANG": "C.UTF-8",
        "RIDDLE_API_TOKEN": "secret-token", "RIDDLE_VAULT_KEY": "vk",
        "OPENAI_API_KEY": "sk-xxx", "AWS_SECRET_ACCESS_KEY": "aws",
        "MY_COOKIE": "sid=1", "GITHUB_TOKEN": "ghp_x",
        "HTTP_PROXY": "http://user:pass@127.0.0.1:7890",
        "HTTPS_PROXY": "http://127.0.0.1:7890",
        "SAFE_VAR": "ok",
    }
    env = opsec.sanitized_subprocess_env(base_env=base)
    assert env["PATH"] == "/usr/bin" and env["HOME"] == "/root" and env["SAFE_VAR"] == "ok"
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:7890"
    for k in ("RIDDLE_API_TOKEN", "RIDDLE_VAULT_KEY", "OPENAI_API_KEY",
              "AWS_SECRET_ACCESS_KEY", "MY_COOKIE", "GITHUB_TOKEN", "HTTP_PROXY"):
        assert k not in env, k
    # profile 白名单外的敏感名即使出现在 opsec_env 也被丢弃
    env2 = opsec.sanitized_subprocess_env(
        {"opsec_env": {"CUSTOM_FLAG": "1", "X_API_KEY": "should-drop"}}, base_env=base,
    )
    assert env2.get("CUSTOM_FLAG") == "1" and "X_API_KEY" not in env2


def test_ensure_ua_header_default_custom_and_no_override(monkeypatch):
    for k in ("RIDDLE_OPSEC_UA",):
        monkeypatch.delenv(k, raising=False)
    h = opsec.ensure_ua_header({}, {})
    assert h["User-Agent"] == opsec._DEFAULT_UA
    # 显式带 UA 不覆盖
    h2 = opsec.ensure_ua_header({"user-agent": "my-ua/1.0"}, {})
    assert h2 == {"user-agent": "my-ua/1.0"}
    # profile 指定 UA 生效
    h3 = opsec.ensure_ua_header({"X-A": "1"}, {"opsec_ua": "CustomUA/9"})
    assert h3["User-Agent"] == "CustomUA/9" and h3["X-A"] == "1"


def test_run_shell_subprocess_env_is_stripped(monkeypatch, tmp_path):
    monkeypatch.setenv("RIDDLE_TEST_SECRET_ENV", "TOPSECRET-LEAK")
    ex = ToolExecutor("example.com", work_dir=str(tmp_path))
    cmd = 'python -c "import os;print(os.environ.get(\'RIDDLE_TEST_SECRET_ENV\',\'NONE\'))"'
    res = ex.run_shell(cmd)
    out = str(res.get("output") or "")
    assert "TOPSECRET-LEAK" not in out
    assert "NONE" in out


def test_opsec_policy_and_cleanup_report():
    pol = opsec.opsec_policy()
    assert pol["strip_env"] is True and pol["ua"]
    assert any("监听" in x for x in pol["cleanup_checklist"])
    with tempfile.TemporaryDirectory() as d:
        from pathlib import Path

        (Path(d) / "tmp_script.py").write_text("print(1)", encoding="utf-8")
        rep = opsec.cleanup_checklist(task_id="t1", work_dir=d)
    assert rep["task_id"] == "t1" and "tmp_script.py" in rep["candidate_temp_files"]
