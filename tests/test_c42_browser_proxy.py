"""C42 浏览器记录代理接入回归：代理配置解析、fail-closed 与 Playwright 启动参数。"""
from __future__ import annotations

import sys
import types

from app.tools.browser_actions import BrowserSession, resolve_browser_proxy


class _FakeExec:
    def __init__(self, target: str = "example.edu.cn") -> None:
        self.target = target
        self._session_cookies: dict[str, str] = {}
        self.work_dir = "."
        self._eg: tuple[bool, dict[str, str], str] = (True, {}, "")

    def _subproc_egress_env(self):
        return self._eg


def test_resolve_browser_proxy_modes() -> None:
    ex = _FakeExec()
    assert resolve_browser_proxy(ex) == {}

    ex._eg = (True, {"HTTPS_PROXY": "http://127.0.0.1:9999"}, "")
    cfg = resolve_browser_proxy(ex)
    assert cfg["proxy"] == {"server": "http://127.0.0.1:9999"}
    assert cfg["ignore_https_errors"] is True

    ex._eg = (False, {}, "Egress Guard fail-closed：代理不可用")
    try:
        resolve_browser_proxy(ex)
        raise AssertionError("应当 fail-closed 抛出异常")
    except RuntimeError as exc:
        assert "fail-closed" in str(exc)

    class _NoMethod:
        pass

    assert resolve_browser_proxy(_NoMethod()) == {}


def test_browser_session_launches_with_proxy_and_ignore_https_errors(monkeypatch) -> None:
    captured: dict[str, object] = {}

    class _FakePage:
        def on(self, *args, **kwargs):
            return None

    class _FakeContext:
        def new_page(self):
            return _FakePage()

        def add_cookies(self, *args, **kwargs):
            return None

    class _FakeBrowser:
        def new_context(self, **kwargs):
            captured["context"] = kwargs
            return _FakeContext()

        def close(self):
            return None

    class _FakeChromium:
        def launch(self, **kwargs):
            captured["launch"] = kwargs
            return _FakeBrowser()

    class _FakePlaywright:
        chromium = _FakeChromium()

    class _FakeSyncPlaywright:
        def start(self):
            return _FakePlaywright()

    fake_sync = types.ModuleType("playwright.sync_api")
    fake_sync.sync_playwright = lambda: _FakeSyncPlaywright()
    fake_pkg = types.ModuleType("playwright")
    fake_pkg.sync_api = fake_sync
    monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync)

    ex = _FakeExec()
    ex._eg = (True, {"HTTPS_PROXY": "http://127.0.0.1:9999"}, "")
    sess = BrowserSession(ex)
    page = sess._ensure()
    assert page is not None
    launch = captured["launch"]
    ctx = captured["context"]
    assert launch["proxy"] == {"server": "http://127.0.0.1:9999"}
    assert launch["headless"] is True
    assert ctx["ignore_https_errors"] is True

    # 未启用代理时不附加 proxy 与忽略证书选项
    captured.clear()
    ex2 = _FakeExec()
    sess2 = BrowserSession(ex2)
    sess2._ensure()
    assert "proxy" not in captured["launch"]
    assert "ignore_https_errors" not in captured["context"]
