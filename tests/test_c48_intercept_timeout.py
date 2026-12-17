"""C48 审批队列超时收口与裁判反注入契约回归。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import fusion
from app.fusion import intercept


def _reset_db(monkeypatch, tmp_path):
    from app.db import session as session_mod

    monkeypatch.setattr(session_mod, "DB_PATH", str(tmp_path / "intercept_timeout.db"))
    intercept.clear_intercepts()


def test_timeout_defaults_and_settings(monkeypatch) -> None:
    monkeypatch.delenv("RIDDLE_INTERCEPT_TIMEOUT_SECONDS", raising=False)
    monkeypatch.delenv("RIDDLE_INTERCEPT_TIMEOUT_ACTION", raising=False)
    secs, action = intercept._timeout_settings()
    assert secs == 21600 and action == "deny"
    monkeypatch.setenv("RIDDLE_INTERCEPT_TIMEOUT_SECONDS", "0")
    monkeypatch.setenv("RIDDLE_INTERCEPT_TIMEOUT_ACTION", "weird")
    secs2, action2 = intercept._timeout_settings()
    assert secs2 == 1 and action2 == "deny"
    prompt = intercept._JUDGE_SYSTEM_PROMPT
    assert "提示注入" in prompt and "不得声称" in prompt and "不能证明归属" in prompt


def test_pending_intercept_expires_deny_by_default(monkeypatch, tmp_path) -> None:
    _reset_db(monkeypatch, tmp_path)
    monkeypatch.setenv("RIDDLE_INTERCEPT_TIMEOUT_SECONDS", "60")
    monkeypatch.delenv("RIDDLE_INTERCEPT_TIMEOUT_ACTION", raising=False)
    try:
        cmd = "nc -lvp 45671"
        res = intercept.evaluate_command(cmd, task_id="T-TO-DENY", record=True)
        assert res["action"] == "ask" and res.get("entry_id")
        eid = res["entry_id"]
        rows = intercept.list_intercepts(task_id="T-TO-DENY")
        assert rows and rows[0]["expires_at"]

        # 未到期不收口
        assert intercept.sweep_expired_intercepts(now=datetime.now(timezone.utc) + timedelta(seconds=10))["swept"] == 0

        future = datetime.now(timezone.utc) + timedelta(seconds=120)
        swept = intercept.sweep_expired_intercepts(now=future)
        assert swept["swept"] == 1 and swept["action"] == "deny" and eid in swept["item_ids"]

        row = intercept.list_intercepts(task_id="T-TO-DENY")[0]
        assert row["status"] == "denied" and "超时" in row["decision_note"]

        # 超时拒绝后同命令再评估直接被拒
        again = intercept.evaluate_command(cmd, task_id="T-TO-DENY")
        assert again["allowed"] is False and again["approval_status"] == "denied"
        assert "超时" in (again.get("reason") or "")

        # 模拟重启：清空内存后从 SQLite 回载仍保持超时拒绝决定
        monkeypatch.setattr(intercept, "_ENTRIES", [])
        monkeypatch.setattr(intercept, "_DECISIONS", {})
        monkeypatch.setattr(intercept, "_LOADED", False)
        reloaded = intercept.list_intercepts(task_id="T-TO-DENY")
        assert reloaded and reloaded[0]["status"] == "denied" and "超时" in reloaded[0]["decision_note"]
        after_reload = intercept.evaluate_command(cmd, task_id="T-TO-DENY")
        assert after_reload["allowed"] is False and after_reload["approval_status"] == "denied"
    finally:
        intercept.clear_intercepts()


def test_pending_intercept_timeout_allow_action(monkeypatch, tmp_path) -> None:
    _reset_db(monkeypatch, tmp_path)
    monkeypatch.setenv("RIDDLE_INTERCEPT_TIMEOUT_SECONDS", "30")
    monkeypatch.setenv("RIDDLE_INTERCEPT_TIMEOUT_ACTION", "allow")
    try:
        cmd = "nc -lvp 45672"
        res = intercept.evaluate_command(cmd, task_id="T-TO-ALLOW", record=True)
        assert res["action"] == "ask" and res.get("entry_id")
        eid = res["entry_id"]
        future = datetime.now(timezone.utc) + timedelta(seconds=60)
        swept = intercept.sweep_expired_intercepts(now=future)
        assert swept["swept"] == 1 and swept["action"] == "allow" and eid in swept["item_ids"]
        row = intercept.list_intercepts(task_id="T-TO-ALLOW")[0]
        assert row["status"] == "approved" and "到期放行" in row["decision_note"]
        again = intercept.evaluate_command(cmd, task_id="T-TO-ALLOW")
        assert again["allowed"] is True and again["approval_status"] == "approved"
    finally:
        monkeypatch.delenv("RIDDLE_INTERCEPT_TIMEOUT_ACTION", raising=False)
        intercept.clear_intercepts()


def test_intercept_sweep_api(monkeypatch, tmp_path) -> None:
    _reset_db(monkeypatch, tmp_path)
    try:
        res = intercept.evaluate_command("nc -lvp 45673", task_id="T-TO-API", record=True)
        assert res.get("entry_id")
        app = FastAPI()
        app.include_router(fusion.router)
        client = TestClient(app, raise_server_exceptions=False)
        r = client.post("/api/fusion/intercept/sweep")
        assert r.status_code == 200
        data = r.json()
        assert "swept" in data and "timeout_seconds" in data and data["action"] in ("allow", "deny")
    finally:
        intercept.clear_intercepts()
