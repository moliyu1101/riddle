"""Alembic 迁移环境：DB URL 从 DB_PATH 环境变量解析（与 app/db/session.py 保持一致）。"""
from __future__ import annotations

import os
from logging.config import fileConfig
from pathlib import Path

from sqlalchemy import engine_from_config, pool

from alembic import context

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

_DEFAULT_DB = str(Path(__file__).resolve().parents[1] / "data" / "riddle.db")
DB_PATH = os.environ.get("DB_PATH", _DEFAULT_DB)
_ENV_DB_URL = os.environ.get("DATABASE_URL", "").strip()
if _ENV_DB_URL:
    _sync_url = (
        _ENV_DB_URL.replace("postgres://", "postgresql://", 1)
        .replace("+asyncpg", "")
        .replace("+aiosqlite", "")
    )
else:
    _sync_url = f"sqlite:///{DB_PATH}"
config.set_main_option("sqlalchemy.url", _sync_url)

# autogenerate 对齐 ORM（增量 revision 仍建议手写，SQLite 的 ALTER 受限）
from app.db import extra_models  # noqa: E402, F401
from app.db.models import Base  # noqa: E402

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=True,  # SQLite 改约束走 batch_alter（重建表）
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
