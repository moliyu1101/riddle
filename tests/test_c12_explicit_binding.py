"""C12 自动绑定显式化回归：同主机+路径相关才绑定，role 不再猜 proof。"""
from __future__ import annotations

import json

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.models import Base, Finding, FusionTraffic, Task
from app.fusion import auto_sync, traffic_ledger


@pytest.mark.asyncio
async def test_auto_bind_requires_path_relation_and_sets_supporting_role(tmp_path):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    Session = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    (tmp_path / traffic_ledger.JSONL_NAME).write_text(
        "\n".join([
            json.dumps({
                "method": "GET", "url": "https://portal.demo.edu.cn/api/admin/users",
                "status_code": 200, "request_head": "GET /api/admin/users HTTP/1.1",
                "response_head": "HTTP/1.1 200 OK", "body": '{"users":["admin"]}',
            }),
            json.dumps({
                "method": "GET", "url": "https://portal.demo.edu.cn/api/other/endpoint",
                "status_code": 200, "request_head": "GET /api/other/endpoint HTTP/1.1",
                "response_head": "HTTP/1.1 200 OK", "body": "unrelated",
            }),
        ]),
        encoding="utf-8",
    )
    try:
        async with Session() as session:
            t = Task(id="t_exp_1", name="显式绑定测试", src_type="edusrc", target_source="manual")
            f = Finding(
                id="f_exp_1", task_id="t_exp_1", target_id="tg-1",
                vuln_type="未授权访问", title="用户列表未授权", severity_claimed="高危",
                target_url="https://portal.demo.edu.cn/api/admin/users",
                raw_request="GET /api/admin/users HTTP/1.1", raw_response="HTTP/1.1 200 OK",
            )
            session.add_all([t, f])
            await session.commit()

            res = await auto_sync.auto_bind_traffic_for_finding(
                session, "t_exp_1", "f_exp_1", "https://portal.demo.edu.cn/api/admin/users",
                work_dir=str(tmp_path),
            )
            await session.commit()
            # 只有同路径的流量被自动绑定；同主机不同路径不猜绑
            assert res == {"imported": 1, "bound": 1}
            rows = (await session.execute(
                select(FusionTraffic).where(FusionTraffic.task_id == "t_exp_1")
            )).scalars().all()
            assert len(rows) == 1
            assert rows[0].url.endswith("/api/admin/users")
            assert rows[0].finding_id == "f_exp_1"
            # 自动绑定不再猜 proof，统一 supporting；角色由显式绑定指定
            assert rows[0].role == "supporting"
    finally:
        await engine.dispose()
