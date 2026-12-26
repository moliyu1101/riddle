"""异步数据库会话管理（SQLite + aiosqlite）。"""
from __future__ import annotations

import asyncio
import logging
import os
import re
from pathlib import Path
from typing import AsyncGenerator

from sqlalchemy import event, inspect
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db import extra_models  # noqa: F401  (registers consolidated v3 tables on Base.metadata)
from app.db.gateway import default_sqlite_path, is_sqlite_url, resolve_database_url
from app.db.models import Base

logger = logging.getLogger(__name__)

DB_PATH = default_sqlite_path()
DATABASE_URL = resolve_database_url()
IS_SQLITE = is_sqlite_url(DATABASE_URL)

if IS_SQLITE and DB_PATH != ":memory:":
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)

_engine_kwargs: dict = {
    "echo": False,
    "future": True,
    "pool_size": 8,
    "max_overflow": 12,
    "pool_timeout": 60,
}
engine = create_async_engine(DATABASE_URL, **_engine_kwargs)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

# 每条物理连接建立时统一设置 PRAGMA（init_db 的一次性 PRAGMA 只作用于建库那条连接，
# aiosqlite 连接池里后续每条新连接都需要重新设，否则 busy_timeout 默认为 0、
# 一遇写锁立刻 SQLITE_BUSY）。24x7 下 orchestrator 写事件 + N 个 heartbeat +
# API 读 + worker 落库高并发，这几项是缓解锁竞争性价比最高的优化。
_CONNECT_PRAGMAS = (
    "PRAGMA busy_timeout=15000;",          # 写锁最多等 15s 再报错，吸收瞬时竞争
    "PRAGMA synchronous=NORMAL;",         # WAL 下安全，显著降低写延迟
    "PRAGMA foreign_keys=ON;",
    "PRAGMA cache_size=-16000;",          # 约 16MB page cache；每条连接一份，不能再开 64MB
    "PRAGMA mmap_size=67108864;",         # 64MB mmap，避免把整库映射进 cgroup
    "PRAGMA temp_store=MEMORY;",          # ORDER BY/GROUP BY 临时表走内存
    "PRAGMA wal_autocheckpoint=1000;",
)


def _set_sqlite_pragma(dbapi_connection, _connection_record):
    cursor = dbapi_connection.cursor()
    try:
        for pragma in _CONNECT_PRAGMAS:
            cursor.execute(pragma)
    finally:
        cursor.close()


if IS_SQLITE:
    event.listen(engine.sync_engine, "connect", _set_sqlite_pragma)


# 轻量自动迁移：新增列时无需删库（demo 友好）
# (table, column, "TYPE DEFAULT ...")
_MIGRATIONS = [
    ("reviews", "user_status", "VARCHAR(20) DEFAULT 'pending'"),
    ("reviews", "user_severity", "VARCHAR(10)"),
    ("reviews", "user_notes", "TEXT DEFAULT ''"),
    ("reviews", "user_edits", "JSON DEFAULT '{}'"),
    ("reviews", "submitted", "BOOLEAN DEFAULT 0"),
    ("reviews", "user_reviewed_at", "DATETIME"),
    ("targets", "priority_score", "FLOAT DEFAULT 0"),
    ("targets", "priority_reason", "VARCHAR(300) DEFAULT ''"),
    ("reviews", "deepen_directive", "TEXT DEFAULT ''"),
    ("targets", "deepen_context", "JSON"),
    ("targets", "deepen_count", "INTEGER DEFAULT 0"),
    ("targets", "leaked_creds", "JSON"),
    ("targets", "dead_reason", "VARCHAR(300) DEFAULT ''"),
    ("targets", "last_error", "VARCHAR(500) DEFAULT ''"),
    ("targets", "school", "VARCHAR(200) DEFAULT ''"),
    ("findings", "owner", "VARCHAR(300) DEFAULT ''"),
    ("findings", "kill_chain", "JSON"),
    ("findings", "assistant_messages", "JSON DEFAULT '[]'"),
    ("findings", "llm_model", "VARCHAR(200) DEFAULT ''"),
    ("findings", "llm_base_url", "VARCHAR(300) DEFAULT ''"),
    ("findings", "poc_http", "TEXT DEFAULT ''"),
    ("killsweeps", "affected_table", "JSON DEFAULT '[]'"),
    ("killsweeps", "derived_findings", "JSON DEFAULT '[]'"),
    ("killsweeps", "progress", "JSON DEFAULT '{}'"),
    ("killsweeps", "fail_reason", "VARCHAR(30) DEFAULT ''"),
    ("system_settings", "engines", "JSON DEFAULT '{}'"),
    ("tasks", "engine", "VARCHAR(20) DEFAULT ''"),
    ("tasks", "auth_bindings", "JSON"),
    ("targets", "auth_context", "JSON"),
    ("targets", "auth_status", "JSON"),
    ("tasks", "deepen_cap", "INTEGER DEFAULT 2"),
    ("system_settings", "ui", "JSON DEFAULT '{}'"),
    ("system_settings", "auth", "JSON DEFAULT '{}'"),
    ("tasks", "guard_ops", "JSON DEFAULT '[]'"),
    ("asset_collect_jobs", "mode", "VARCHAR(20) DEFAULT 'manual'"),
    ("asset_collect_jobs", "prompt", "TEXT DEFAULT ''"),
    ("asset_collect_jobs", "ai_plan", "JSON DEFAULT '{}'"),
    ("asset_collect_jobs", "ai_trace", "JSON DEFAULT '[]'"),
    ("asset_collect_jobs", "ai_summary", "TEXT DEFAULT ''"),
    ("tasks", "track_mode", "VARCHAR(24) DEFAULT 'src_sweep'"),
    ("tasks", "program_profile", "JSON DEFAULT '{}'"),
    ("tasks", "planner_todo", "JSON DEFAULT '[]'"),
    ("fusion_traffic", "body", "TEXT DEFAULT ''"),
    ("fusion_traffic", "body_len", "INTEGER DEFAULT 0"),
    ("fusion_traffic", "evidence_version", "INTEGER DEFAULT 0"),
    ("fusion_traffic", "body_blob_sha", "VARCHAR(64) DEFAULT ''"),
    ("exploration_intents", "depends_on", "JSON DEFAULT '[]'"),
    ("tasks", "task_version", "INTEGER DEFAULT 1"),
    ("tasks", "request_id", "VARCHAR(64) DEFAULT ''"),
    ("chat_conversations", "task_id", "VARCHAR(64) DEFAULT ''"),
    ("chat_conversations", "purpose", "VARCHAR(32) DEFAULT 'general'"),
]

# 唯一索引：目标库(host)/漏洞库(dedup_key)的 DB 级查重兜底。
# 名字与 models.__table_args__ 保持一致；老库表已存在不会被 create_all 补，靠这里建。
_UNIQUE_INDEXES = [
    ("ux_targets_task_host",
     "CREATE UNIQUE INDEX IF NOT EXISTS ux_targets_task_host ON targets(task_id, host, source)"),
    ("ux_findings_dedup_global",
     "CREATE UNIQUE INDEX IF NOT EXISTS ux_findings_dedup_global ON findings(dedup_key) "
     "WHERE dedup_key <> ''"),
]

# 普通索引：跨 host 查重按归一化类型别名集合做 IN 预筛时走索引，避免全表扫。
# create_all 不会给已存在的老表补索引，这里显式建。
_SECONDARY_INDEXES = [
    ("ix_findings_vuln_type_status",
     "CREATE INDEX IF NOT EXISTS ix_findings_vuln_type_status ON findings(vuln_type, status)"),
    # 派发热点：_pop_queued 按 (task_id, status='queued') 过滤 + priority_score 排序。
    ("ix_targets_task_status_priority",
     "CREATE INDEX IF NOT EXISTS ix_targets_task_status_priority "
     "ON targets(task_id, status, priority_score)"),
    ("ix_targets_task_status_priority_created",
     "CREATE INDEX IF NOT EXISTS ix_targets_task_status_priority_created "
     "ON targets(task_id, status, priority_score, created_at)"),
    # 审核派发：_dispatch_reviews 按 (task_id, status='pending_review') 取。
    ("ix_findings_task_status",
     "CREATE INDEX IF NOT EXISTS ix_findings_task_status ON findings(task_id, status)"),
    ("ix_findings_task_status_created",
     "CREATE INDEX IF NOT EXISTS ix_findings_task_status_created ON findings(task_id, status, created_at)"),
    # findings 列表/详情排序：按 (task_id, created_at DESC)。
    ("ix_findings_task_created",
     "CREATE INDEX IF NOT EXISTS ix_findings_task_created ON findings(task_id, created_at)"),
    # 看板统计 + results/submit-list/review-queue/rejected 联表过滤的核心复合索引。
    ("ix_reviews_task_verdict_user",
     "CREATE INDEX IF NOT EXISTS ix_reviews_task_verdict_user "
     "ON reviews(task_id, verdict, user_status, submitted)"),
    ("ix_reviews_task_verdict_score",
     "CREATE INDEX IF NOT EXISTS ix_reviews_task_verdict_score "
     "ON reviews(task_id, verdict, score)"),
    ("ix_reviews_task_verdict_user_score",
     "CREATE INDEX IF NOT EXISTS ix_reviews_task_verdict_user_score "
     "ON reviews(task_id, verdict, user_status, score)"),
    ("ix_reviews_task_user_submitted_score",
     "CREATE INDEX IF NOT EXISTS ix_reviews_task_user_submitted_score "
     "ON reviews(task_id, user_status, submitted, score)"),
    ("ix_reviews_task_user_reviewed_score",
     "CREATE INDEX IF NOT EXISTS ix_reviews_task_user_reviewed_score "
     "ON reviews(task_id, user_status, user_reviewed_at, score)"),
    # 全局漏洞库 /api/vulns：跨任务按 (user_status='passed', submitted) 过滤。
    ("ix_reviews_user_status_submitted",
     "CREATE INDEX IF NOT EXISTS ix_reviews_user_status_submitted "
     "ON reviews(user_status, submitted)"),
    # 全局硬骨头库：按 (status IN dead/skipped) 过滤 + updated_at DESC 排序。
    ("ix_targets_status_updated",
     "CREATE INDEX IF NOT EXISTS ix_targets_status_updated ON targets(status, updated_at)"),
    # 看板 killsweep 计数 + 列表：按 (task_id, is_killsweep)。
    ("ix_killsweeps_task_iskillsweep",
     "CREATE INDEX IF NOT EXISTS ix_killsweeps_task_iskillsweep "
     "ON killsweeps(task_id, is_killsweep)"),
    ("ix_killsweeps_task_hit_rank",
     "CREATE INDEX IF NOT EXISTS ix_killsweeps_task_hit_rank "
     "ON killsweeps(task_id, is_killsweep, verified, asset_count, created_at)"),
    ("ix_killsweeps_origin_finding",
     "CREATE INDEX IF NOT EXISTS ix_killsweeps_origin_finding "
     "ON killsweeps(origin_finding_id)"),
    # 运行异常日志：按 level/agent 过滤 + ts DESC 排序。
    ("ix_task_events_level_ts",
     "CREATE INDEX IF NOT EXISTS ix_task_events_level_ts ON task_events(level, ts)"),
    # 看板历史回放：WHERE task_id=? ORDER BY id DESC LIMIT N。
    ("ix_task_events_task_id_id",
     "CREATE INDEX IF NOT EXISTS ix_task_events_task_id_id ON task_events(task_id, id)"),
    # 会话列表/详情加速：按 (task_id, agent, id) 与 (task_id, json_extract(payload,'$.target_id'), id) 直查。
    ("ix_task_events_task_agent_id",
     "CREATE INDEX IF NOT EXISTS ix_task_events_task_agent_id ON task_events(task_id, agent, id)"),
    ("ix_task_events_task_target_id",
     "CREATE INDEX IF NOT EXISTS ix_task_events_task_target_id ON task_events(task_id, json_extract(payload, '$.target_id'), id)"),
]

# 废弃的残留列：老 schema 里是 NOT NULL 无默认值，新代码不再写入会导致 INSERT 失败。
# SQLite 不支持 DROP COLUMN/ALTER COLUMN（旧版），用"给残留列补默认值"的方式重建表。
# (table, [废弃列名])
_DROP_COLUMNS = [
    ("reviews", ["user_decision"]),
]

# 需要改为可空的列：任务删除时过审漏洞孤立化保留（置空 task/target 外键脱离级联删除）。
# SQLite 不支持 ALTER COLUMN 改约束，用重建表的方式迁移（保留数据/索引/FK）。
# (table, [列名])
_NULLABLE_COLUMN_MIGRATIONS = [
    ("findings", ["task_id", "target_id"]),
    ("reviews", ["task_id"]),
]


async def init_db() -> None:
    async with engine.begin() as conn:
        if IS_SQLITE:
            await conn.exec_driver_sql("PRAGMA journal_mode=WAL;")
        await conn.run_sync(Base.metadata.create_all)
        if IS_SQLITE:
            await _auto_migrate(conn)
    if IS_SQLITE:
        # 列改可空需重建表，且 SQLite 的 DROP TABLE 在有子表外键引用时会失败
        await _migrate_nullable_columns()
        # 索引必须在表重建之后补建（重建会连带删除原表索引）
        async with engine.begin() as conn:
            await _ensure_unique_indexes(conn)
            await _ensure_secondary_indexes(conn)
    # alembic 对齐：历史迁移完成后 stamp 到基线；此后 schema 变更走 migrations/versions
    await asyncio.to_thread(_alembic_align)


def _alembic_align() -> None:
    """alembic 版本对齐（同步操作，由 init_db 在线程里跑）。"""
    from alembic import command
    from alembic.config import Config

    ini = Path(__file__).resolve().parents[2] / "alembic.ini"
    if not ini.exists():
        logger.warning("alembic.ini 不存在，跳过迁移对齐（异常部署形态）")
        return
    cfg = Config(str(ini))
    from sqlalchemy import create_engine

    sync_url = (
        f"sqlite:///{DB_PATH}"
        if IS_SQLITE
        else DATABASE_URL.replace("+asyncpg", "").replace("+aiosqlite", "")
    )
    sync_engine = create_engine(sync_url)
    try:
        has_version = inspect(sync_engine).has_table("alembic_version")
    finally:
        sync_engine.dispose()
    if has_version:
        try:
            command.upgrade(cfg, "head")
        except Exception as exc:
            logger.warning("alembic upgrade head 警告（表结构已由 create_all 保障）：%s", exc)
    else:
        try:
            command.stamp(cfg, "head")
        except Exception as exc:
            logger.warning("alembic stamp head 警告：%s", exc)


async def _ensure_unique_indexes(conn) -> None:
    """为老库补建唯一索引（查重 DB 级兜底）。
    若历史数据已有重复导致唯一索引建不上，降级为普通索引——保数据不丢，
    新数据仍由应用层 dedup 拦截。"""
    # targets 去重索引从「同任务 host 唯一」升级为「同任务 host+source 唯一」。
    # 单站协作需要同一真实 host 以不同 source(路线) 并行入队；普通 fofa/manual
    # 仍然 source 相同，继续由 DB 兜底去重。
    rows = await conn.exec_driver_sql(
        "SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='targets'"
    )
    target_indexes = {r[0]: (r[1] or "") for r in rows.fetchall()}
    target_unique_sql = target_indexes.get("ux_targets_task_host", "")
    target_shape = target_unique_sql.replace("\n", " ").lower()
    if target_unique_sql and "source" not in target_shape:
        try:
            await conn.exec_driver_sql("DROP INDEX IF EXISTS ux_targets_task_host")
        except Exception:
            pass

    # findings 去重索引从「(task_id, dedup_key)」升级为「(dedup_key) 全局唯一」。
    # 老库若已有旧索引，先删后建，确保跨任务查重真正由 DB 兜底。
    rows = await conn.exec_driver_sql(
        "SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='findings'"
    )
    indexes = {r[0]: (r[1] or "") for r in rows.fetchall()}
    old_sql = indexes.get("ux_findings_task_dedup", "")
    new_sql = indexes.get("ux_findings_dedup_global", "")
    wants_old_shape = "task_id, dedup_key" in old_sql.replace("\n", " ")
    wants_new_shape = "ON findings(dedup_key)" in new_sql.replace("\n", " ")
    if wants_old_shape or (new_sql and not wants_new_shape):
        try:
            await conn.exec_driver_sql("DROP INDEX IF EXISTS ux_findings_task_dedup")
        except Exception:
            pass
        try:
            await conn.exec_driver_sql("DROP INDEX IF EXISTS ux_findings_dedup_global")
        except Exception:
            pass

    for name, sql in _UNIQUE_INDEXES:
        try:
            await conn.exec_driver_sql(sql)
        except Exception:
            try:
                await conn.exec_driver_sql(sql.replace("UNIQUE INDEX", "INDEX"))
            except Exception:
                pass


async def _ensure_secondary_indexes(conn) -> None:
    """为老库补建普通查询索引（性能优化，失败不阻断启动）。"""
    for _name, sql in _SECONDARY_INDEXES:
        try:
            await conn.exec_driver_sql(sql)
        except Exception:
            pass


async def _auto_migrate(conn) -> None:
    for table, col, decl in _MIGRATIONS:
        rows = await conn.exec_driver_sql(f"PRAGMA table_info({table})")
        existing = {r[1] for r in rows.fetchall()}
        if col not in existing:
            await conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")

    # 清理废弃残留列（老 schema 的 NOT NULL 列会阻塞新代码 INSERT）
    for table, cols in _DROP_COLUMNS:
        rows = await conn.exec_driver_sql(f"PRAGMA table_info({table})")
        existing = {r[1] for r in rows.fetchall()}
        for col in cols:
            if col in existing:
                try:
                    await conn.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {col}")
                except Exception:
                    # 旧 SQLite 不支持 DROP COLUMN 时不阻断启动；线上镜像用新版 SQLite 会正常清理。
                    pass


async def _migrate_nullable_columns() -> None:
    """列改可空（任务删除时保留过审漏洞需要）。

    SQLite 的 DROP TABLE 在 foreign_keys=ON 且有子表外键引用时会失败
    （如 reviews 引用 findings.id），而 PRAGMA foreign_keys 在事务内是 no-op，
    因此用独立连接 + AUTOCOMMIT 关闭外键后重建表。
    """
    if not _NULLABLE_COLUMN_MIGRATIONS:
        return
    async with engine.connect() as conn:
        await conn.execution_options(isolation_level="AUTOCOMMIT")
        await conn.exec_driver_sql("PRAGMA foreign_keys=OFF;")
        try:
            for table, cols in _NULLABLE_COLUMN_MIGRATIONS:
                await _recreate_table_nullable(conn, table, cols)
        finally:
            await conn.exec_driver_sql("PRAGMA foreign_keys=ON;")


async def _recreate_table_nullable(conn, table: str, cols_to_null: list[str]) -> None:
    """SQLite 不支持 ALTER COLUMN 改约束；重建表让指定列可空（保留数据/索引/FK）。

    幂等：目标列已全部可空时跳过。重建后索引由 _ensure_unique_indexes /
    _ensure_secondary_indexes 统一补建。
    """
    row = (await conn.exec_driver_sql(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)
    )).fetchone()
    if not row or not row[0]:
        return
    info = (await conn.exec_driver_sql(f"PRAGMA table_info({table})")).fetchall()
    col_notnull = {r[1]: r[3] for r in info}
    if all(col_notnull.get(c, 0) == 0 for c in cols_to_null):
        return  # 已全部可空
    sql = row[0]
    for col in cols_to_null:
        # 去掉该列定义里的 NOT NULL（只匹配列定义行，不影响 FK/索引里的列名）
        sql = re.sub(
            rf'(["\[]?{re.escape(col)}["\]]?\s+[^,]+?)\s+NOT\s+NULL',
            r"\1", sql, flags=re.IGNORECASE,
        )
    new_sql = re.sub(
        r"(CREATE TABLE\s+)(\"?)" + re.escape(table) + r"(\"?)",
        rf"\1\2{table}__new\3", sql, count=1, flags=re.IGNORECASE,
    )
    col_names = ", ".join(f'"{c[1]}"' for c in info)
    await conn.exec_driver_sql(new_sql)
    await conn.exec_driver_sql(
        f'INSERT INTO "{table}__new" ({col_names}) SELECT {col_names} FROM "{table}"'
    )
    await conn.exec_driver_sql(f'DROP TABLE "{table}"')
    await conn.exec_driver_sql(f'ALTER TABLE "{table}__new" RENAME TO "{table}"')


async def checkpoint_and_dispose() -> None:
    """Flush SQLite WAL back into the main DB file and dispose the async engine."""
    if IS_SQLITE:
        try:
            async with engine.begin() as conn:
                await conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE);")
        except Exception as exc:
            logger.warning("SQLite WAL checkpoint 失败：%s", exc)
    try:
        await engine.dispose()
    except Exception:
        pass


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    async with SessionLocal() as session:
        yield session
