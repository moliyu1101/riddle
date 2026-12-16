"""C38 内容寻址不可变证据 blob 存储回归。"""
from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

from app.fusion import evidence_store, traffic_ledger


def test_store_verify_read_idempotent_and_tamper(monkeypatch, tmp_path):
    monkeypatch.setenv("RIDDLE_EVIDENCE_DIR", str(tmp_path / "blobs"))
    r1 = evidence_store.store_blob("hello evidence")
    r2 = evidence_store.store_blob(b"hello evidence")
    assert r1["ok"] is True and r1["sha256"] == r2["sha256"] and r2["reused"] is True
    assert evidence_store.verify_blob(r1["sha256"]) is True
    assert evidence_store.read_blob(r1["sha256"]) == b"hello evidence"
    info = evidence_store.blob_info(r1["sha256"])
    assert info["exists"] is True and info["verified"] is True

    # 篡改落盘文件后校验失败
    p = Path(r1["path"])
    try:
        p.chmod(0o644)
    except OSError:
        pass
    p.write_bytes(b"tampered")
    assert evidence_store.verify_blob(r1["sha256"]) is False
    assert evidence_store.blob_info(r1["sha256"])["verified"] is False


def test_capture_sync_stores_blob_and_persist_column(monkeypatch, tmp_path):
    monkeypatch.setenv("RIDDLE_EVIDENCE_DIR", str(tmp_path / "blobs"))
    work = tmp_path / "work"
    work.mkdir()
    encoded = traffic_ledger.capture_sync(
        work,
        {"ok": True, "url": "https://a.example.com/x", "status_code": 200,
         "body": "FULL-BODY-CONTENT-12345", "raw_request": "GET /x HTTP/1.1"},
        "https://a.example.com/x", "GET", "a.example.com",
    )
    assert encoded.get("body_blob_sha")
    assert evidence_store.verify_blob(encoded["body_blob_sha"]) is True
    assert b"FULL-BODY-CONTENT" in evidence_store.read_blob(encoded["body_blob_sha"])

    # 全列 schema 下 persist 落库 body_blob_sha
    db_file = tmp_path / "t.db"
    from sqlalchemy import create_engine as sync_create_engine

    from app.db.models import Base

    eng = sync_create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(eng)
    eng.dispose()
    assert traffic_ledger.persist_traffic_row_sync("T1", encoded, db_path=db_file) is True
    conn = sqlite3.connect(str(db_file))
    try:
        row = conn.execute("SELECT body_blob_sha, body FROM fusion_traffic WHERE task_id='T1'").fetchone()
    finally:
        conn.close()
    assert row[0] == encoded["body_blob_sha"] and "FULL-BODY-CONTENT" in row[1]
