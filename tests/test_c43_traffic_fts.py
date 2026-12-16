"""C43 实证流量库 FTS5 trigram 全文检索与触发器同步/兜底回归。"""
from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import fusion
from app.fusion import traffic_fts, traffic_ledger

_SCHEMA = """
CREATE TABLE fusion_traffic (
    id TEXT PRIMARY KEY,
    task_id TEXT,
    finding_id TEXT DEFAULT '',
    role TEXT,
    method TEXT,
    url TEXT,
    status_code INTEGER,
    request_head TEXT,
    response_head TEXT,
    body TEXT DEFAULT '',
    body_len INTEGER DEFAULT 0,
    body_sha256 TEXT,
    body_blob_sha TEXT DEFAULT '',
    notes TEXT,
    evidence_version INTEGER DEFAULT 1,
    created_at TEXT
);
"""


def _make_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.executescript(_SCHEMA)
    conn.commit()
    return conn


def test_fts_requires_existing_table_and_columns(tmp_path: Path) -> None:
    empty_db = tmp_path / "empty.db"
    sqlite3.connect(str(empty_db)).close()
    res = traffic_fts.ensure_fts(db_path=str(empty_db))
    assert res["ok"] is False and "fusion_traffic" in res["error"]

    bad_db = tmp_path / "bad.db"
    conn = sqlite3.connect(str(bad_db))
    conn.execute("CREATE TABLE fusion_traffic (id TEXT PRIMARY KEY, url TEXT)")
    conn.commit()
    conn.close()
    res2 = traffic_fts.ensure_fts(db_path=str(bad_db))
    assert res2["ok"] is False and "缺少列" in res2["error"]
    out = traffic_fts.search_traffic("abc", db_path=str(bad_db))
    assert out["ok"] is False and out["items"] == []


def test_fts_trigram_search_triggers_and_api(tmp_path: Path, monkeypatch) -> None:
    db = tmp_path / "traffic.db"
    conn = _make_db(db)
    try:
        conn.execute(
            "INSERT INTO fusion_traffic (id, task_id, finding_id, role, method, url, status_code,"
            " request_head, response_head, body, body_len, body_sha256, notes, created_at)"
            " VALUES (?, ?, '', 'proof', 'GET', ?, 200, ?, ?, ?, ?, ?, ?, ?)",
            (
                "r1", "task_a", "https://edu.example.cn/api/student",
                "GET /api/student HTTP/1.1", "HTTP/1.1 200 OK",
                "响应包含高校漏洞挖掘 secret_alpha 以及学号列表", 80, "sha1", "", "2026-12-16T01:00:00Z",
            ),
        )
        conn.execute(
            "INSERT INTO fusion_traffic (id, task_id, finding_id, role, method, url, status_code,"
            " request_head, response_head, body, body_len, body_sha256, notes, created_at)"
            " VALUES (?, ?, '', 'supporting', 'GET', ?, 200, ?, ?, ?, ?, ?, ?, ?)",
            (
                "r2", "task_b", "https://other.example.com/admin",
                "GET /admin HTTP/1.1", "HTTP/1.1 200 OK",
                "后台管理页面 admin_console marker_beta", 40, "sha2", "note_note", "2026-12-16T02:00:00Z",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    state = traffic_fts.ensure_fts(db_path=str(db))
    assert state["ok"] is True
    assert state["tokenizer"] in ("trigram", "unicode61")
    assert state["rebuilt"] is True
    again = traffic_fts.ensure_fts(db_path=str(db))
    assert again["ok"] is True and again["rebuilt"] is False

    out = traffic_fts.search_traffic("漏洞挖掘", db_path=str(db))
    assert out["ok"] is True and out["engine"] == "fts5_trigram"
    assert out["total"] == 1 and out["items"][0]["id"] == "r1"
    assert "[漏洞挖掘]" in out["items"][0]["snippet"]
    assert "secret_alpha" in out["items"][0]["body"]

    multi = traffic_fts.search_traffic("漏洞挖掘 secret_alpha", db_path=str(db))
    assert multi["total"] == 1 and multi["items"][0]["id"] == "r1"
    both = traffic_fts.search_traffic("admin marker_beta", task_id="task_b", db_path=str(db))
    assert both["total"] == 1 and both["items"][0]["id"] == "r2"
    assert traffic_fts.search_traffic("admin marker_beta", task_id="task_a", db_path=str(db))["total"] == 0

    # 短查询（<3 字符）走 LIKE 兜底
    short = traffic_fts.search_traffic("学号", db_path=str(db))
    assert short["ok"] is True and short["engine"] == "like_fallback"
    assert short["total"] == 1 and short["items"][0]["id"] == "r1"

    # 特殊字符不导致异常
    special = traffic_fts.search_traffic('sec"ret OR 1=1', db_path=str(db))
    assert special["ok"] is True

    # 新增/更新/删除触发器同步
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            "INSERT INTO fusion_traffic (id, task_id, role, method, url, status_code, request_head,"
            " response_head, body, notes, created_at) VALUES (?, ?, 'proof', 'POST', ?, 201, ?, ?, ?, '', ?)",
            ("r3", "task_c", "https://edu.example.cn/upload", "POST /upload", "HTTP/1.1 201 Created",
             "上传成功 uploaded_gamma_token", "2026-12-16T03:00:00Z"),
        )
        conn.commit()
    finally:
        conn.close()
    found3 = traffic_fts.search_traffic("uploaded_gamma_token", db_path=str(db))
    assert found3["total"] == 1 and found3["items"][0]["id"] == "r3"

    conn = sqlite3.connect(str(db))
    try:
        conn.execute("UPDATE fusion_traffic SET body = ? WHERE id = 'r3'", ("已修复 removed_gamma_token",))
        conn.commit()
    finally:
        conn.close()
    assert traffic_fts.search_traffic("uploaded_gamma_token", db_path=str(db))["total"] == 0
    assert traffic_fts.search_traffic("removed_gamma_token", db_path=str(db))["total"] == 1

    conn = sqlite3.connect(str(db))
    try:
        conn.execute("DELETE FROM fusion_traffic WHERE id = 'r3'")
        conn.commit()
    finally:
        conn.close()
    assert traffic_fts.search_traffic("removed_gamma_token", db_path=str(db))["total"] == 0

    empty = traffic_fts.search_traffic("   ", db_path=str(db))
    assert empty["engine"] == "empty" and empty["total"] == 0

    # API 路由不被 /traffic/{task_id} 抢占
    monkeypatch.setattr(traffic_ledger, "DB_PATH", str(db))
    app = FastAPI()
    app.include_router(fusion.router)
    client = TestClient(app, raise_server_exceptions=False)
    r = client.get("/api/fusion/traffic/search", params={"q": "漏洞挖掘"})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["total"] == 1 and body["items"][0]["id"] == "r1"


def test_fts_falls_back_to_like_when_virtual_table_broken(tmp_path: Path) -> None:
    db = tmp_path / "broken_fts.db"
    conn = _make_db(db)
    try:
        conn.execute(
            "INSERT INTO fusion_traffic (id, task_id, role, method, url, status_code, request_head,"
            " response_head, body, notes, created_at) VALUES (?, 't', 'proof', 'GET', ?, 200, ?, ?, ?, '', ?)",
            ("x1", "https://a.example.cn/x", "GET /x", "HTTP/1.1 200", "fallback_token_here", "2026-01-01T00:00:00Z"),
        )
        conn.execute("CREATE TABLE fusion_traffic_fts (junk TEXT)")
        conn.commit()
    finally:
        conn.close()
    out = traffic_fts.search_traffic("fallback_token_here", db_path=str(db))
    assert out["ok"] is True and out["engine"] == "like_fallback"
    assert out["total"] == 1 and out["items"][0]["id"] == "x1"
