"""C44 LLM 通道档案级（profile）配额回归：匹配、计数过滤、旧库迁移与 API。"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import p2_infra
from app.llm import quota as llm_quota
from app.settings_service import _llm_config_from_provider


_OLD_SCHEMA = """
CREATE TABLE llm_call_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    ok INTEGER NOT NULL DEFAULT 1,
    status_code INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE llm_quotas (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL DEFAULT '*',
    model TEXT NOT NULL DEFAULT '*',
    window_hours REAL NOT NULL DEFAULT 24.0,
    max_tokens INTEGER NOT NULL DEFAULT 0,
    max_calls INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
"""


def test_provider_name_passthrough_to_llm_config() -> None:
    cfg = _llm_config_from_provider(
        {"base_url": "https://api.example.com", "api_key": "k", "model": "m1", "name": "备用通道 #1"},
        0.3,
    )
    assert cfg.name == "备用通道 #1"
    assert cfg.model == "m1"
    assert _llm_config_from_provider({"base_url": "u", "api_key": "k", "model": "m"}, 0.3).name == ""


def test_profile_quota_matching_and_records(tmp_path: Path) -> None:
    db = str(tmp_path / "profile_q.db")
    q = llm_quota.upsert_quota(
        profile="备用通道 #1", provider="*", model="*",
        window_hours=24, max_calls=1, db_path=db,
    )
    assert q["ok"] is True and q["quota"]["profile"] == "备用通道 #1"
    assert llm_quota.list_quotas(db_path=db)[0]["profile"] == "备用通道 #1"

    # 未达标前允许；其他通道不受该档案配额影响
    assert llm_quota.check_quota("https://api.a.com", "m1", profile="备用通道 #1", db_path=db)["allowed"] is True
    assert llm_quota.check_quota("https://api.a.com", "m1", profile="主通道 (Primary)", db_path=db)["allowed"] is True

    # 其他通道的调用不计入备用通道配额
    llm_quota.record_call("t1", "https://api.a.com", "m1", profile="主通道 (Primary)", total_tokens=50, db_path=db)
    assert llm_quota.check_quota("https://api.a.com", "m1", profile="备用通道 #1", db_path=db)["allowed"] is True
    assert llm_quota.check_quota("https://api.a.com", "m1", profile="主通道 (Primary)", db_path=db)["allowed"] is True

    # 备用通道记录一次后达到上限（大小写不敏感匹配档案名）
    llm_quota.record_call("t2", "https://api.a.com", "m1", profile="备用通道 #1", total_tokens=10, db_path=db)
    denied = llm_quota.check_quota("https://api.a.com", "m1", profile="备用通道 #1", db_path=db)
    assert denied["allowed"] is False
    assert "调用次数" in denied["reason"] and denied["profile"] == "备用通道 #1"
    assert llm_quota.check_quota("https://api.a.com", "m1", profile="备用通道 #1", db_path=db)["calls"] == 1
    assert llm_quota.check_quota("https://api.a.com", "m1", profile="主通道 (Primary)", db_path=db)["allowed"] is True

    recs = llm_quota.list_records(profile="备用通道 #1", db_path=db)
    assert len(recs) == 1 and recs[0]["task_id"] == "t2" and recs[0]["profile"] == "备用通道 #1"
    summary = llm_quota.quota_summary(provider="https://api.a.com", model="m1", profile="备用通道 #1", db_path=db)
    assert summary["allowed"] is False and summary["profile"] == "备用通道 #1"


def test_profile_quota_migrates_old_database(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(_OLD_SCHEMA)
    conn.commit()
    conn.close()

    res = llm_quota.upsert_quota(profile="旧库通道", window_hours=24, max_calls=2, db_path=str(db))
    assert res["ok"] is True and res["quota"]["profile"] == "旧库通道"
    assert llm_quota.record_call("t", "https://api.b.com", "m2", profile="旧库通道", total_tokens=5, db_path=str(db)) is True
    recs = llm_quota.list_records(profile="旧库通道", db_path=str(db))
    assert len(recs) == 1 and recs[0]["profile"] == "旧库通道"
    # 旧记录（profile 为空）仍计入无 profile 约束的全局配额
    g = llm_quota.upsert_quota(window_hours=24, max_tokens=100, db_path=str(db))
    assert g["ok"] is True
    assert llm_quota.check_quota("https://api.b.com", "m2", profile="其他通道", db_path=str(db))["allowed"] is True


def test_profile_quota_api(tmp_path: Path, monkeypatch) -> None:
    from app.db import session as session_mod

    db = str(tmp_path / "api_q.db")
    monkeypatch.setattr(session_mod, "DB_PATH", db)
    app = FastAPI()
    app.include_router(p2_infra.router)
    client = TestClient(app, raise_server_exceptions=False)

    r = client.post("/api/p2/llm/quotas", json={
        "profile": "备用通道 #1", "provider": "*", "model": "*",
        "window_hours": 24, "max_calls": 5, "max_tokens": 0,
    })
    assert r.status_code == 200 and r.json()["ok"] is True
    assert r.json()["quota"]["profile"] == "备用通道 #1"
    lst = client.get("/api/p2/llm/quotas")
    assert lst.status_code == 200 and lst.json()["items"][0]["profile"] == "备用通道 #1"

    llm_quota.record_call("t9", "https://api.c.com", "m3", profile="备用通道 #1", total_tokens=7, db_path=db)
    rec = client.get("/api/p2/llm/records", params={"profile": "备用通道 #1"})
    assert rec.status_code == 200 and rec.json()["count"] == 1
    assert rec.json()["items"][0]["profile"] == "备用通道 #1"
