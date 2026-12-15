"""首次初始化与认证闭环回归（不落真实共享库，纯函数/Mock 驱动）。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.api import console_compat


class _FakeSession:
    pass


@pytest.fixture(autouse=True)
def _clean_login_failures():
    console_compat._login_failures.clear()
    yield
    console_compat._login_failures.clear()


def test_auth_status_reflects_real_initialization(monkeypatch):
    monkeypatch.setattr(console_compat, "auth_enabled", lambda: False)
    assert __import__("asyncio").run(console_compat.console_auth_status())["initialized"] is False
    monkeypatch.setattr(console_compat, "auth_enabled", lambda: True)
    st = __import__("asyncio").run(console_compat.console_auth_status())
    assert st["initialized"] is True and "mfa_required" in st


def test_init_password_validates_and_persists(monkeypatch):
    calls: list[dict] = []

    async def fake_update_settings(session, patch):
        calls.append(patch)

    monkeypatch.setattr(console_compat, "auth_enabled", lambda: False)
    monkeypatch.setattr(console_compat, "update_settings", fake_update_settings)

    import asyncio

    # 过短口令拒绝
    with pytest.raises(HTTPException) as exc:
        asyncio.run(console_compat.console_auth_init({"password": "short"}, _FakeSession()))
    assert exc.value.status_code == 400 and calls == []

    res = asyncio.run(console_compat.console_auth_init({"password": "StrongPass123"}, _FakeSession()))
    assert res == {"token": "StrongPass123", "initialized": True}
    assert calls == [{"auth": {"full_token": "StrongPass123"}}]

    # 已初始化后再次 init 必须 409（防覆盖）
    monkeypatch.setattr(console_compat, "auth_enabled", lambda: True)
    with pytest.raises(HTTPException) as exc2:
        asyncio.run(console_compat.console_auth_init({"password": "AnotherPass123"}, _FakeSession()))
    assert exc2.value.status_code == 409


def test_login_rate_limit_and_change_password(monkeypatch):
    monkeypatch.setattr(console_compat, "auth_enabled", lambda: True)
    monkeypatch.setattr(console_compat, "configured_full_token", lambda: "SuperSecret123")
    monkeypatch.setattr(console_compat, "configured_read_token", lambda: "")
    monkeypatch.setattr(console_compat, "configured_observer_token", lambda: "")

    import asyncio

    req = SimpleNamespace(client=SimpleNamespace(host="203.0.113.9"))
    # 正确口令可登录
    ok = asyncio.run(console_compat.console_login(console_compat.LoginReq(password="SuperSecret123"), req))
    assert ok["token"] == "SuperSecret123"

    # 连续 5 次失败后第 6 次被限流 429
    for _ in range(console_compat._LOGIN_FAIL_MAX):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(console_compat.console_login(console_compat.LoginReq(password="wrong"), req))
        assert exc.value.status_code == 401
    with pytest.raises(HTTPException) as exc_limited:
        asyncio.run(console_compat.console_login(console_compat.LoginReq(password="SuperSecret123"), req))
    assert exc_limited.value.status_code == 429

    calls: list[dict] = []

    async def fake_update_settings(session, patch):
        calls.append(patch)

    monkeypatch.setattr(console_compat, "update_settings", fake_update_settings)
    # 新口令过短 400；合法则持久化
    with pytest.raises(HTTPException) as exc_short:
        asyncio.run(console_compat.console_change_pw(
            console_compat.ChangePwReq(old_password="SuperSecret123", new_password="123"), _FakeSession()
        ))
    assert exc_short.value.status_code == 400 and calls == []
    r = asyncio.run(console_compat.console_change_pw(
        console_compat.ChangePwReq(old_password="SuperSecret123", new_password="NewSecret456"), _FakeSession()
    ))
    assert r == {"ok": True}
    assert calls == [{"auth": {"full_token": "NewSecret456"}}]
