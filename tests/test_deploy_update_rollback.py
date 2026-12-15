"""部署更新链回归：两阶段标记、启动失败自动回滚、依赖安装失败回滚。"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.api import update


def _setup_marker(monkeypatch, tmp_path: Path) -> Path:
    marker = tmp_path / "update_pending.json"
    monkeypatch.setattr(update, "_marker_path", lambda: marker)
    return marker


def test_two_phase_marker_rolls_back_when_previous_boot_incomplete(monkeypatch, tmp_path):
    marker = _setup_marker(monkeypatch, tmp_path)
    calls: list[tuple] = []

    def fake_git(*args, timeout=30):
        calls.append(tuple(args))
        return 0, "", ""

    monkeypatch.setattr(update, "_git", fake_git)
    monkeypatch.setattr(update, "_is_git_deploy", lambda: True)

    # 上次更新写入 pending 标记
    update._write_marker({"state": "pending", "prev": "aaaa1111", "new": "bbbb2222"})
    # 第一次启动：pending -> booting，不回滚
    r1 = update.startup_update_guard()
    assert r1["action"] == "booting"
    assert update._read_marker()["state"] == "booting"
    assert calls == []

    # 模拟该次启动中途崩溃：下次启动仍为 booting -> 自动回滚到 prev
    r2 = update.startup_update_guard()
    assert r2["action"] == "rolled_back" and r2["ok"] is True
    assert ("reset", "--hard", "aaaa1111") in [c for c in calls if c]
    assert update._read_marker() is None


def test_confirm_healthy_clears_marker(monkeypatch, tmp_path):
    _setup_marker(monkeypatch, tmp_path)
    update._write_marker({"state": "pending", "prev": "aaaa", "new": "bbbb"})
    update.startup_update_guard()
    assert update._read_marker() is not None
    update.confirm_startup_healthy()
    assert update._read_marker() is None


def test_run_update_rolls_back_when_pip_fails(monkeypatch, tmp_path):
    _setup_marker(monkeypatch, tmp_path)
    calls: list[tuple] = []

    def fake_git(*args, timeout=30):
        calls.append(tuple(args))
        if args[:1] == ("status",):
            return 0, "", ""
        if args[:1] == ("diff",):
            return 0, "requirements.txt\n", ""
        if args[:1] == ("rev-parse",) and args[1] == "HEAD":
            return 0, "aaaa1111", ""
        if args[:1] == ("rev-parse",):
            return 0, "bbbb2222", ""
        return 0, "", ""

    monkeypatch.setattr(update, "_git", fake_git)
    monkeypatch.setattr(update, "_remote_default_branch", lambda: "master")
    monkeypatch.setattr(update, "_is_git_deploy", lambda: True)

    failing = SimpleNamespace(returncode=1, stdout="", stderr="pip boom")
    with patch.object(update.subprocess, "run", return_value=failing):
        res = update.run_update()

    assert res["ok"] is False
    assert res["rolled_back"] is True
    assert ("reset", "--hard", "aaaa1111") in calls
    assert update._read_marker() is None
    # 锁已释放（非重启路径）
    assert update._update_lock.acquire(blocking=False) is True
    update._update_lock.release()
