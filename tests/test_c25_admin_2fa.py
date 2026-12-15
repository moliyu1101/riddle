"""C25 管理员 2FA/TOTP 回归：setup/enable/login/disable 与 verify_totp 窗口。"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api import console_compat
from app.vault import generate_totp, verify_totp


@pytest.fixture(autouse=True)
def _clean_failures():
    console_compat._login_failures.clear()
    yield
    console_compat._login_failures.clear()


def test_verify_totp_window_and_rejects_wrong():
    secret = "JBSWY3DPEHPK3PXP"
    code = generate_totp(secret, timestamp=1700000000)
    assert verify_totp(secret, code, timestamp=1700000000) is True
    assert verify_totp(secret, code, timestamp=1700000030) is True  # 前后 1 步容差
    assert verify_totp(secret, "000000", timestamp=1700000000) is False
    assert verify_totp(secret, "abc", timestamp=1700000000) is False


def test_admin_mfa_setup_enable_login_disable(monkeypatch):
    state = {"auth": {"full_token": "SuperSecret123"}}
    calls: list[dict] = []

    async def fake_update_settings(session, patch):
        calls.append(patch)
        state["auth"].update(patch.get("auth", {}))

    monkeypatch.setattr(console_compat, "update_settings", fake_update_settings)
    monkeypatch.setattr(console_compat, "effective_settings", lambda: {"auth": dict(state["auth"])})
    monkeypatch.setattr(console_compat, "auth_enabled", lambda: True)
    monkeypatch.setattr(console_compat, "configured_full_token", lambda: "SuperSecret123")
    monkeypatch.setattr(console_compat, "configured_read_token", lambda: "")
    monkeypatch.setattr(console_compat, "configured_observer_token", lambda: "")

    # 初始未启用 MFA
    assert asyncio.run(console_compat.console_auth_status()) == {"initialized": True, "mfa_required": False}

    setup = asyncio.run(console_compat.console_mfa_setup(None))
    assert setup["ok"] is True and setup["secret"] and setup["otpauth_uri"].startswith("otpauth://totp/")
    secret = setup["secret"]
    assert calls and calls[-1]["auth"]["totp_secret"] == secret and calls[-1]["auth"]["totp_enabled"] is False

    # 错误验证码不能启用
    with pytest.raises(HTTPException) as exc:
        asyncio.run(console_compat.console_mfa_enable(console_compat.MfaCodeReq(code="000000"), None))
    assert exc.value.status_code == 401

    ok_enable = asyncio.run(console_compat.console_mfa_enable(console_compat.MfaCodeReq(code=generate_totp(secret)), None))
    assert ok_enable == {"ok": True, "mfa_enabled": True}
    assert asyncio.run(console_compat.console_auth_status())["mfa_required"] is True

    req = SimpleNamespace(client=SimpleNamespace(host="203.0.113.20"))
    # 无 otp 登录失败
    with pytest.raises(HTTPException) as exc2:
        asyncio.run(console_compat.console_login(console_compat.LoginReq(password="SuperSecret123"), req))
    assert exc2.value.status_code == 401 and "TOTP" in exc2.value.detail or "two" in exc2.value.detail.lower() or "验证码" in str(exc2.value.detail)
    console_compat._login_failures.clear()
    # 正确 otp 登录成功
    login_ok = asyncio.run(console_compat.console_login(
        console_compat.LoginReq(password="SuperSecret123", otp=generate_totp(secret)), req,
    ))
    assert login_ok["token"] == "SuperSecret123" and login_ok["mfa_used"] is True

    # 关闭 MFA 需要有效验证码
    with pytest.raises(HTTPException) as exc3:
        asyncio.run(console_compat.console_mfa_disable(console_compat.MfaCodeReq(code="000000"), None))
    assert exc3.value.status_code == 401
    off = asyncio.run(console_compat.console_mfa_disable(console_compat.MfaCodeReq(code=generate_totp(secret)), None))
    assert off == {"ok": True, "mfa_enabled": False}
    assert state["auth"].get("totp_enabled") is False and state["auth"].get("totp_secret") == ""
