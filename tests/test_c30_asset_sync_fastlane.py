"""C30 回归：ScopeSentry 资产同步 + 30 分钟高危情报快通道单次同步。"""
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sqlalchemy import create_engine as sync_create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.models import Base
from app.fusion import config, vulnintel
from app.tools.asset_sync import sync_external_assets


def test_scopesentry_sync_writes_assets(tmp_path):
    seen_auth: list[str] = []

    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_GET(self):
            seen_auth.append(self.headers.get("Authorization") or "")
            body = json.dumps({"items": [
                {"host": "a.demo.edu.cn", "ip": "1.2.3.4", "title": "Portal", "status_code": 200},
                {"url": "http://b.demo.edu.cn:8080/x", "title": "Admin"},
                "c.demo.edu.cn",
            ]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    db_file = tmp_path / "assets_sync.db"
    eng = sync_create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(eng)
    eng.dispose()
    try:
        res = sync_external_assets(
            f"http://127.0.0.1:{port}", token="secret-tok", endpoint="/api/assets",
            db_path=str(db_file),
        )
        assert res["ok"] is True and res["fetched"] == 3 and res["normalized"] == 3
        assert seen_auth == ["Bearer secret-tok"]
        conn = sync_create_engine(f"sqlite:///{db_file}")
        with conn.connect() as c:
            cnt = c.execute(text("SELECT COUNT(*) FROM global_assets")).scalar()
        conn.dispose()
        assert cnt and int(cnt) >= 3
    finally:
        srv.shutdown()

    bad = sync_external_assets("ftp://bad")
    assert bad["ok"] is False


def test_fastlane_sync_once_stores_high_risk_intel(monkeypatch, tmp_path):
    db_file = tmp_path / "fastlane.db"

    async def _run():
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        Session = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
        from app.db import session as session_mod

        monkeypatch.setattr(session_mod, "SessionLocal", Session)

        def fake_fetcher(url, params, headers):
            if "cves/2.0" in url:
                return {"vulnerabilities": [{"cve": {
                    "id": "CVE-2026-9999",
                    "descriptions": [{"lang": "en", "value": "Critical RCE demo"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.9}}]},
                }}]}
            return {"vulnerabilities": []}

        cfg = config.FusionConfig(intel_sync_enabled=True, intel_lookback_days=7)
        res = await vulnintel.fastlane_sync_once(fetcher=fake_fetcher, cfg=cfg)
        await engine.dispose()
        return res

    res = asyncio.run(_run())
    assert res["ok"] is True and res["stored"] >= 1
    assert any(e.get("cve_id") == "CVE-2026-9999" for e in res.get("entries") or [])
