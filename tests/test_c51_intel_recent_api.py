"""C51 情报页后端字段对齐：/intel/recent EPSS 排序筛选与 /intel/match EPSS 透传。"""
from __future__ import annotations

import hashlib
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api import fusion
from app.db.models import Base, Intel
from app.db.session import get_session
from app.fusion import vulnintel


def _row(cve: str, cvss: float, kev: bool, epss: float, pct: float, products: list[str]) -> Intel:
    return Intel(
        kind=vulnintel.INTEL_KIND,
        match_key=(products[0] if products else "global")[:255],
        dedup_hash=hashlib.sha1(cve.encode("utf-8")).hexdigest(),
        payload={
            "cve_id": cve, "cvss": cvss, "kev": kev, "epss": epss, "epss_percentile": pct,
            "products": products, "version_ranges": [], "published": "",
        },
        summary=f"{cve} CVSS {cvss}",
        confidence="verified" if kev else "likely",
    )


@pytest.mark.asyncio
async def test_intel_recent_epss_sort_filter_and_match(tmp_path: Path) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'intel_api.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    async with Session() as s:
        s.add_all([
            _row("CVE-2026-4001", 7.5, False, 0.82, 0.97, ["nginx"]),
            _row("CVE-2026-4002", 9.8, False, 0.05, 0.30, ["nginx"]),
            _row("CVE-2026-4003", 5.0, True, 0.0, 0.0, ["nginx"]),
        ])
        await s.commit()

    app = FastAPI()
    app.include_router(fusion.router)

    async def _override_session():
        async with Session() as sess:
            yield sess

    app.dependency_overrides[get_session] = _override_session
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r = await client.get("/api/fusion/intel/recent", params={"sort": "risk"})
            assert r.status_code == 200
            body = r.json()
            assert body["sort"] == "risk" and body["total"] == 3
            items = body["items"]
            assert [x["cve_id"] for x in items] == ["CVE-2026-4003", "CVE-2026-4001", "CVE-2026-4002"]
            assert items[1]["epss"] == 0.82 and items[1]["epss_percentile"] == 0.97

            r_kev = await client.get("/api/fusion/intel/recent", params={"kev_only": "true"})
            assert [x["cve_id"] for x in r_kev.json()["items"]] == ["CVE-2026-4003"]

            r_epss = await client.get("/api/fusion/intel/recent", params={"min_epss": "0.5"})
            assert [x["cve_id"] for x in r_epss.json()["items"]] == ["CVE-2026-4001"]

            r_sort_epss = await client.get("/api/fusion/intel/recent", params={"sort": "epss"})
            assert r_sort_epss.json()["items"][0]["cve_id"] == "CVE-2026-4001"
            r_sort_cvss = await client.get("/api/fusion/intel/recent", params={"sort": "cvss"})
            assert r_sort_cvss.json()["items"][0]["cve_id"] == "CVE-2026-4002"

            m = await client.post("/api/fusion/intel/match", json={"technologies": ["nginx 1.0"]})
            assert m.status_code == 200
            hints = m.json()["hints"]
            assert hints[0]["cve_id"] == "CVE-2026-4003" and hints[0]["kev"] is True
            by_id = {h["cve_id"]: h for h in hints}
            assert by_id["CVE-2026-4001"]["epss"] == 0.82
            assert by_id["CVE-2026-4001"]["epss_percentile"] == 0.97
    finally:
        await engine.dispose()
