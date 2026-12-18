"""C54 自动登录增强回归：TOTP 绑定解析、表单/两步 OTP/JSON 自动登录与工具透传。"""
from __future__ import annotations

from types import SimpleNamespace
from urllib.parse import parse_qs

from app.agents import auth_bootstrap
from app.tools import auth_tools


def test_binding_parses_totp_and_merge_preserves_fields() -> None:
    b = auth_bootstrap.normalize_binding({
        "target": "https://app.example.edu.cn",
        "username": "alice",
        "password": "pw",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "totp_field": "otp_code",
    })
    assert b["totp_secret"] == "JBSWY3DPEHPK3PXP" and b["totp_field"] == "otp_code"
    assert "totp" in b["kinds"]

    m = auth_bootstrap.match_auth_to_target(
        "https://app.example.edu.cn/login",
        [{"target": "app.example.edu.cn", "username": "alice", "password": "pw",
          "raw": "user: alice\npass: pw\ntotp_secret: JBSWY3DPEHPK3PXP"}],
    )
    assert m.matched
    assert m.context["totp_secret"] == "JBSWY3DPEHPK3PXP"
    assert m.context["username"] == "alice" and m.context["password"] == "pw"


class _LoginExecutor:
    def __init__(self, *, html: str, accept_otp_key: str = "totp", two_step: bool = False) -> None:
        self.html = html
        self.accept_otp_key = accept_otp_key
        self.two_step = two_step
        self._session_cookies: dict[str, str] = {}
        self.posts: list[dict] = []
        self.logged_in = False

    def http_request(self, url, method="GET", headers=None, data=None, json_body=None, **kwargs):
        from urllib.parse import urlparse

        path = urlparse(str(url)).path or "/"
        origin = f"{urlparse(str(url)).scheme}://{urlparse(str(url)).netloc}"
        if method == "GET":
            if path == "/" and not self.logged_in:
                return {"ok": True, "status_code": 200, "body": self.html, "final_url": str(url)}
            if path == "/" and self.logged_in:
                return {"ok": True, "status_code": 200, "body": "<html>Welcome</html>", "final_url": origin + "/home"}
            return {"ok": True, "status_code": 200, "body": self.html, "final_url": str(url)}
        # POST
        if json_body is not None:
            otp = str(json_body.get(self.accept_otp_key) or "")
            self.posts.append({"json": dict(json_body), "url": str(url)})
            if otp == "123456":
                self.logged_in = True
                self._session_cookies["SESSIONID"] = "ok"
                return {"ok": True, "status_code": 200, "body": '{"ok": true}', "final_url": origin + "/home"}
            return {"ok": True, "status_code": 200, "body": '{"ok": false}', "final_url": str(url)}
        form = {k: v[0] for k, v in parse_qs(str(data or "")).items()}
        self.posts.append({"form": form, "url": str(url)})
        otp_val = form.get(self.accept_otp_key, "")
        if self.two_step and len(self.posts) == 1:
            return {"ok": True, "status_code": 200, "body": "请输入验证码", "final_url": str(url)}
        if otp_val == "123456":
            self.logged_in = True
            self._session_cookies["SESSIONID"] = "ok"
            return {"ok": True, "status_code": 302, "body": "", "final_url": origin + "/home"}
        return {"ok": True, "status_code": 200, "body": "登录失败：验证码错误", "final_url": str(url)}


def test_form_login_auto_fills_totp(monkeypatch) -> None:
    monkeypatch.setattr("app.vault.generate_totp", lambda secret, **kw: "123456")
    html = (
        '<form action="/login" method="post">'
        '<input name="username"><input name="password" type="password">'
        '<input name="totp"></form>'
    )
    ex = _LoginExecutor(html=html)
    res = auth_bootstrap.try_user_login(
        ex, "https://app.example.edu.cn", "alice", "pw",
        login_url="https://app.example.edu.cn/login", totp_secret="JBSWY3DPEHPK3PXP",
    )
    assert res["ok"] is True, res
    assert len(ex.posts) == 1
    form = ex.posts[0]["form"]
    assert form["username"] == "alice" and form["password"] == "pw" and form["totp"] == "123456"


def test_two_step_login_retries_with_otp(monkeypatch) -> None:
    monkeypatch.setattr("app.vault.generate_totp", lambda secret, **kw: "123456")
    html = '<form action="/login"><input name="username"><input name="password" type="password"></form>'
    ex = _LoginExecutor(html=html, two_step=True)
    res = auth_bootstrap.try_user_login(
        ex, "https://app.example.edu.cn", "alice", "pw",
        login_url="https://app.example.edu.cn/login", totp_secret="JBSWY3DPEHPK3PXP",
    )
    assert res["ok"] is True, res
    assert len(ex.posts) == 2
    assert ex.posts[1]["form"]["totp"] == "123456" and ex.posts[1]["form"]["otp"] == "123456"


def test_json_login_includes_totp(monkeypatch) -> None:
    monkeypatch.setattr("app.vault.generate_totp", lambda secret, **kw: "123456")
    ex = _LoginExecutor(html="<html>SPA root, no form</html>", accept_otp_key="mfa_code")
    res = auth_bootstrap.try_user_login(
        ex, "https://app.example.edu.cn", "alice", "pw",
        login_url="https://app.example.edu.cn/login", totp_secret="JBSWY3DPEHPK3PXP",
    )
    assert res["ok"] is True, res
    assert any(p.get("json", {}).get("mfa_code") == "123456" for p in ex.posts)


def test_login_session_tool_forwards_totp(monkeypatch) -> None:
    captured = {}

    def fake_login(executor, url, username, password, **kwargs):
        captured.update({"url": url, "username": username, "password": password, **kwargs})
        return {"ok": True, "reason": "ok"}

    monkeypatch.setattr("app.agents.auth_bootstrap.try_user_login", fake_login)
    ex = SimpleNamespace(
        _session_cookies={}, snapshot_session=lambda: {}, restore_session=lambda s: None,
    )
    res = auth_tools.login_session(ex, "https://a.edu.cn/login", "alice", "pw", totp_secret="JBSWY3DPEHPK3PXP")
    assert res["ok"] is True and captured["totp_secret"] == "JBSWY3DPEHPK3PXP"
