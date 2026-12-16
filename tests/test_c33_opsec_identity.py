"""C33 OPSEC 命令级身份统一回归：扫描器 UA 注入与 CURL_HOME/SQLMAP_AGENT 兜底。"""
from __future__ import annotations

from app.tools import opsec


def test_rewrite_command_identity_injects_ua_for_scanners(monkeypatch):
    monkeypatch.delenv("RIDDLE_OPSEC_IDENTITY", raising=False)
    ua = "Mozilla/5.0 TestUA/1.0"
    cmd, notes = opsec.rewrite_command_identity("nuclei -u https://x.example.com", ua)
    assert "User-Agent: Mozilla/5.0 TestUA/1.0" in cmd and "nuclei:-H UA" in notes

    cmd2, _ = opsec.rewrite_command_identity("nuclei -H 'User-Agent: custom' -u https://x", ua)
    assert "TestUA" not in cmd2

    cmd3, notes3 = opsec.rewrite_command_identity("sqlmap -u https://x --batch", ua)
    assert "--user-agent=" in cmd3 and "sqlmap:--user-agent" in notes3
    cmd4, _ = opsec.rewrite_command_identity("sqlmap -u https://x --random-agent", ua)
    assert "--user-agent=" not in cmd4

    cmd5, notes5 = opsec.rewrite_command_identity("curl -s https://x/a", ua)
    assert cmd5.endswith('-A "Mozilla/5.0 TestUA/1.0"') and "curl:-A UA" in notes5
    cmd6, _ = opsec.rewrite_command_identity("curl -A old https://x/a", ua)
    assert "TestUA" not in cmd6

    cmd7, notes7 = opsec.rewrite_command_identity("ffuf -w list -u https://x/FUZZ", ua)
    assert "-H" in cmd7 and "ffuf:-H UA" in notes7

    # 无关命令原样返回
    cmd_plain, notes_plain = opsec.rewrite_command_identity("echo hello", ua)
    assert cmd_plain == "echo hello" and notes_plain == []

    monkeypatch.setenv("RIDDLE_OPSEC_IDENTITY", "off")
    assert opsec.rewrite_command_identity("curl https://x", ua)[0] == "curl https://x"
    assert opsec.opsec_env_overrides(ua) == {}
    monkeypatch.delenv("RIDDLE_OPSEC_IDENTITY", raising=False)


def test_opsec_env_overrides_writes_curlrc_and_sqlmap_agent():
    ua = "Mozilla/5.0 CurlHomeUA/2.0"
    env = opsec.opsec_env_overrides(ua)
    assert env["SQLMAP_AGENT"] == ua and env["SQLMAP_USER_AGENT"] == ua
    curl_home = env["CURL_HOME"]
    from pathlib import Path

    rc = Path(curl_home) / ".curlrc"
    assert rc.is_file()
    text = rc.read_text(encoding="utf-8")
    assert f'user-agent = "{ua}"' in text and "Accept-Language" in text
