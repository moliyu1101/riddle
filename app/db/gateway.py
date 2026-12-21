"""Unified database connection gateway for SQLite & PostgreSQL.

Ensures every synchronous module (previously calling raw ``sqlite3.connect``)
receives consistent SQLite PRAGMAs (WAL, busy_timeout, synchronous=NORMAL,
foreign_keys=ON) and automatically honors test ``db_path`` overrides.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

_SCHEMA_LOCK = threading.Lock()
_SCHEMA_INITIALIZED: set[str] = set()

SQLITE_SYNC_PRAGMAS = (
    "PRAGMA busy_timeout=5000;",
    "PRAGMA synchronous=NORMAL;",
    "PRAGMA foreign_keys=ON;",
    "PRAGMA temp_store=MEMORY;",
)


def default_sqlite_path() -> str:
    return os.environ.get(
        "DB_PATH",
        str(Path(__file__).resolve().parent.parent.parent / "data" / "riddle.db"),
    )


def resolve_database_url(db_path: str | Path | None = None) -> str:
    """Resolve async SQLAlchemy database URL.

    Honors explicit ``DATABASE_URL`` (supports ``postgresql+asyncpg://...``)
    when no local ``db_path`` override is supplied.
    """
    if db_path is not None:
        return f"sqlite+aiosqlite:///{Path(db_path)}"
    env_url = os.environ.get("DATABASE_URL", "").strip()
    if env_url:
        if env_url.startswith("postgres://"):
            return env_url.replace("postgres://", "postgresql+asyncpg://", 1)
        if env_url.startswith("postgresql://") and "+asyncpg" not in env_url:
            return env_url.replace("postgresql://", "postgresql+asyncpg://", 1)
        return env_url
    return f"sqlite+aiosqlite:///{default_sqlite_path()}"


def is_sqlite_url(url: str | None = None) -> bool:
    resolved = url if url is not None else resolve_database_url()
    return resolved.strip().lower().startswith("sqlite")


def resolve_sync_db_path(db_path: str | Path | None = None) -> str:
    if db_path is not None and str(db_path).strip():
        return str(db_path)
    try:
        from app.db import session as _session

        cur = str(getattr(_session, "DB_PATH", "") or "").strip()
        if cur:
            return cur
    except Exception:
        pass
    return default_sqlite_path()


def ensure_sqlite_pragmas(conn: sqlite3.Connection) -> None:
    for pragma in SQLITE_SYNC_PRAGMAS:
        try:
            conn.execute(pragma)
        except sqlite3.Error:
            pass


def get_sync_connection(
    db_path: str | Path | None = None,
    *,
    timeout: float = 8.0,
    row_factory: Any = sqlite3.Row,
    ensure_dir: bool = True,
) -> sqlite3.Connection:
    """Open a configured SQLite connection with unified PRAGMAs and row_factory."""
    target = resolve_sync_db_path(db_path)
    if ensure_dir and target and target != ":memory:":
        Path(target).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, timeout=timeout)
    if row_factory is not None:
        conn.row_factory = row_factory
    ensure_sqlite_pragmas(conn)
    return conn


@contextmanager
def sync_connection(
    db_path: str | Path | None = None,
    *,
    timeout: float = 8.0,
    commit: bool = False,
) -> Iterator[sqlite3.Connection]:
    """Context manager wrapping ``get_sync_connection`` with safe commit/close."""
    conn = get_sync_connection(db_path, timeout=timeout)
    try:
        yield conn
        if commit:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def ensure_schema_once(db_path: str | Path | None = None, *, force: bool = False) -> str:
    """Create all centralized ORM + extra tables on a SQLite DB file idempotently."""
    target = str(Path(resolve_sync_db_path(db_path)).resolve())
    if not force and target in _SCHEMA_INITIALIZED and Path(target).is_file():
        return target
    with _SCHEMA_LOCK:
        if not force and target in _SCHEMA_INITIALIZED and Path(target).is_file():
            return target
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        from sqlalchemy import create_engine

        from app.db import extra_models  # noqa: F401
        from app.db.models import Base

        sync_engine = create_engine(f"sqlite:///{target}")
        try:
            with sync_engine.begin() as conn:
                conn.exec_driver_sql("PRAGMA journal_mode=WAL;")
                Base.metadata.create_all(conn)
        finally:
            sync_engine.dispose()
        _SCHEMA_INITIALIZED.add(target)
    return target


def reset_schema_cache() -> None:
    with _SCHEMA_LOCK:
        _SCHEMA_INITIALIZED.clear()
