"""C27 LLM 配额与调用台账回归。"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from app.llm import quota as llm_quota


def test_quota_enforcement_window_and_matching(monkeypatch, tmp_path):
    from app.db import session as session_mod

    monkeypatch.setattr(session_mod, "DB_PATH", str(tmp_path / "llm_q.db"))
    db = str(tmp_path / "llm_q.db")

    q1 = llm_quota.upsert_quota(provider="https://api.deepseek.com", model="deepseek-chat",
                                window_hours=24, max_calls=2, db_path=db)
    assert q1["ok"] is True and q1["quota"]["max_calls"] == 2
    q2 = llm_quota.upsert_quota(provider="*", model="*", window_hours=24, max_tokens=1000, db_path=db)
    assert q2["ok"] is True

    # 无关模型不受 provider 特定配额影响，但受全局 max_tokens 配额约束
    assert llm_quota.check_quota("https://api.other.com", "other-model", db_path=db)["allowed"] is True

    # provider 特定调用次数配额
    llm_quota.record_call("t1", "https://api.deepseek.com", "deepseek-chat", total_tokens=100, db_path=db)
    assert llm_quota.check_quota("https://api.deepseek.com", "deepseek-chat", db_path=db)["allowed"] is True
    llm_quota.record_call("t1", "https://api.deepseek.com", "deepseek-chat", total_tokens=100, db_path=db)
    denied = llm_quota.check_quota("https://api.deepseek.com", "deepseek-chat", db_path=db)
    assert denied["allowed"] is False and "调用次数" in denied["reason"]

    # 全局 token 配额：<=1000 可过，超限拒绝
    llm_quota.record_call("t2", "https://api.other.com", "other-model", total_tokens=900, db_path=db)
    global_denied = llm_quota.check_quota("https://api.other.com", "other-model", db_path=db)
    assert global_denied["allowed"] is False and "token" in global_denied["reason"]

    # 窗口外旧记录不计入
    conn = sqlite3.connect(db)
    try:
        old = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
        conn.execute("UPDATE llm_call_records SET created_at = ?", (old,))
        conn.commit()
    finally:
        conn.close()
    assert llm_quota.check_quota("https://api.deepseek.com", "deepseek-chat", db_path=db)["allowed"] is True

    recs = llm_quota.list_records(db_path=db, limit=10)
    assert len(recs) == 3 and recs[0]["task_id"] in ("t1", "t2")
    quotas = llm_quota.list_quotas(db_path=db)
    assert len(quotas) == 2
    assert llm_quota.delete_quota(q2["quota"]["id"], db_path=db) is True
    assert len(llm_quota.list_quotas(db_path=db)) == 1
