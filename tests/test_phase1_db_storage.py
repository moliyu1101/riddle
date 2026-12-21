"""Phase 1 tests: unified DB gateway, centralized v3 metadata, PostgreSQL URL resolution, Alembic 0004, and BlobStore."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from app.db import extra_models, gateway
from app.db.models import Base
from app.storage.blob_store import LocalBlobStore, S3BlobStore, get_blob_store


def test_resolve_database_url_sqlite_and_postgres(monkeypatch, tmp_path):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    url = gateway.resolve_database_url(tmp_path / "x.db")
    assert url.startswith("sqlite+aiosqlite:///")
    assert gateway.is_sqlite_url(url) is True

    monkeypatch.setenv("DATABASE_URL", "postgres://u:p@db.local:5432/riddle")
    pg_url = gateway.resolve_database_url()
    assert pg_url == "postgresql+asyncpg://u:p@db.local:5432/riddle"
    assert gateway.is_sqlite_url(pg_url) is False

    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db.local:5432/riddle")
    assert gateway.resolve_database_url() == "postgresql+asyncpg://u:p@db.local:5432/riddle"


def test_unified_gateway_applies_pragmas_and_row_factory(tmp_path):
    db = tmp_path / "gw.db"
    conn = gateway.get_sync_connection(db)
    try:
        busy = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        assert int(busy) >= 5000
        assert int(fk) == 1
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO t VALUES (1, 'ok')")
        row = conn.execute("SELECT id, name FROM t WHERE id = 1").fetchone()
        assert row["name"] == "ok"
        assert row[1] == "ok"
    finally:
        conn.close()


def test_ensure_schema_once_creates_all_consolidated_tables(tmp_path):
    gateway.reset_schema_cache()
    db = tmp_path / "unified.db"
    gateway.ensure_schema_once(db, force=True)
    with gateway.sync_connection(db) as conn:
        tables = {
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    expected = {
        "tasks", "targets", "findings", "reviews",
        "agent_profiles", "autopilot_effects", "benchmark_runs",
        "budget_policies", "budget_usage_ledger", "custom_tools",
        "intercept_pending", "mcp_servers", "oob_tokens", "oob_interactions",
        "proxy_nodes", "finding_regressions", "task_archives", "task_templates",
        "workflow_runs", "workflow_steps", "hypothesis_nodes",
        "rbac_principals", "audit_events",
    }
    assert expected <= tables
    # All tables registered on Base.metadata
    assert extra_models.workflow_runs.name in Base.metadata.tables


def test_local_blob_store_put_get_verify_delete(tmp_path):
    store = LocalBlobStore(tmp_path / "blobs")
    res1 = store.put(b"hello evidence")
    res2 = store.put(b"hello evidence")
    sha = res1["sha256"]
    assert res1["ok"] is True and res1["reused"] is False
    assert res2["reused"] is True
    assert store.exists(sha) is True
    assert store.get(sha) == b"hello evidence"
    assert store.verify(sha) is True
    assert store.info(sha)["verified"] is True
    assert store.delete(sha) is True
    assert store.exists(sha) is False
    assert store.get(sha) is None


def test_s3_blob_store_with_fake_client():
    bucket_data: dict[str, bytes] = {}

    class _FakeS3:
        def put_object(self, Bucket, Key, Body):
            bucket_data[f"{Bucket}/{Key}"] = Body

        def get_object(self, Bucket, Key):
            k = f"{Bucket}/{Key}"
            if k not in bucket_data:
                raise KeyError(k)
            return {"Body": SimpleNamespace(read=lambda: bucket_data[k])}

        def head_object(self, Bucket, Key):
            if f"{Bucket}/{Key}" not in bucket_data:
                raise KeyError(Key)

        def delete_object(self, Bucket, Key):
            bucket_data.pop(f"{Bucket}/{Key}", None)

    store = S3BlobStore("riddle-test", prefix="blobs", client=_FakeS3())
    meta = store.put("artifact-data")
    sha = meta["sha256"]
    assert meta["backend"] == "s3"
    assert store.exists(sha) is True
    assert store.verify(sha) is True
    assert store.get(sha) == b"artifact-data"
    assert store.delete(sha) is True
    assert store.exists(sha) is False


def test_get_blob_store_env_selection(monkeypatch, tmp_path):
    monkeypatch.setenv("RIDDLE_BLOB_BACKEND", "local")
    monkeypatch.setenv("RIDDLE_EVIDENCE_DIR", str(tmp_path / "ev"))
    assert isinstance(get_blob_store(), LocalBlobStore)

    monkeypatch.setenv("RIDDLE_BLOB_BACKEND", "s3")
    monkeypatch.delenv("RIDDLE_S3_BUCKET", raising=False)
    with pytest.raises(ValueError, match="RIDDLE_S3_BUCKET"):
        get_blob_store()
