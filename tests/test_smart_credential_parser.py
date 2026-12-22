"""Tests for zero-form smart credential parser (Burp HTTP, cURL, fetch, natural language, and Swarm hot-injection)."""
from __future__ import annotations

import asyncio
from pathlib import Path

from app.agents.auth_bootstrap import parse_auth_batch, preview_auth_batch


def test_parse_burp_raw_http_with_custom_headers_and_login_body():
    raw = (
        "POST /api/v1/login HTTP/1.1\n"
        "Host: app.example.com\n"
        "Content-Type: application/json\n"
        "Cookie: JSESSIONID=abc123; theme=dark\n"
        "X-Token: tok_super_secret_999\n"
        "satoken: sa_xyz_888\n"
        "\n"
        '{"username":"admin","password":"Admin@123"}'
    )
    items = parse_auth_batch(raw)
    assert len(items) == 1
    b = items[0]
    assert b["source_format"] == "http_request"
    assert b["target"] == "app.example.com"
    assert b["role_name"] == "admin"
    assert b["cookies"]["JSESSIONID"] == "abc123"
    assert b["headers"]["X-Token"] == "tok_super_secret_999"
    assert b["headers"]["satoken"] == "sa_xyz_888"
    assert "Admin@123" not in b["masked_preview"]


def test_parse_raw_http_and_body_separated_by_blank_line():
    raw = (
        "GET /api/v1/me HTTP/1.1\n"
        "Host: portal.example.edu\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload123.sig456\n"
        "Cookie: sid=sess_001\n"
    )
    items = parse_auth_batch(raw)
    assert len(items) == 1
    b = items[0]
    assert b["source_format"] == "http_request"
    assert b["target"] == "portal.example.edu"
    assert b["headers"]["Authorization"].startswith("Bearer eyJ")
    assert b["cookies"]["sid"] == "sess_001"
    assert "eyJhbGciOiJIUzI1NiJ9.payload123.sig456" not in b["masked_preview"]


def test_parse_curl_bash_and_cmd():
    curl_bash = (
        "curl 'https://api.example.com/v2/orders' \\\n"
        "  -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.curlpayload.sig1' \\\n"
        "  -H 'X-Access-Token: access_secret_1234' \\\n"
        "  -b 'session=curl_sid_777'\n"
    )
    items = parse_auth_batch(curl_bash)
    assert len(items) == 1
    b = items[0]
    assert b["source_format"] == "curl"
    assert b["target"] == "api.example.com"
    assert b["cookies"]["session"] == "curl_sid_777"
    assert b["headers"]["X-Access-Token"] == "access_secret_1234"

    curl_cmd = (
        'curl ^"https://auth.example.com/login^" ^\n'
        '  -H ^"Content-Type: application/json^" ^\n'
        '  --data-raw ^"{\\"account\\":\\"alice\\",\\"password\\":\\"Pass!234\\"}^"'
    )
    items2 = parse_auth_batch(curl_cmd)
    assert len(items2) == 1
    assert items2[0]["source_format"] == "curl"
    assert items2[0]["username"] == "alice"
    assert items2[0]["password"] == "Pass!234"


def test_parse_fetch_snippet():
    fetch_code = (
        'fetch("https://app.example.com/api/profile", {\n'
        '  "headers": {\n'
        '    "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.fetchpay.sig9",\n'
        '    "x-csrf-token": "csrf_token_val_123",\n'
        '    "cookie": "uid=42; tok=abc"\n'
        '  },\n'
        '  "method": "GET"\n'
        '});'
    )
    items = parse_auth_batch(fetch_code)
    assert len(items) == 1
    b = items[0]
    assert b["source_format"] == "fetch"
    assert b["target"] == "app.example.com"
    assert b["cookies"]["uid"] == "42"
    assert b["headers"]["x-csrf-token"] == "csrf_token_val_123"


def test_parse_natural_language_multi_account():
    nl = (
        "管理员账号 admin，密码 Admin@123，登录地址 https://erp.example.com/login；"
        "普通用户A alice/Alice@999；"
        "用户B 的 cookie 是 sessionid=userb_sid_888"
    )
    prev = preview_auth_batch(nl)
    assert prev["parsed"] == 3
    roles = [b["role_name"] for b in prev["bindings"]]
    assert roles == ["admin", "user_a", "user_b"]
    assert prev["bindings"][0]["login_url"] == "https://erp.example.com/login"
    assert prev["bindings"][1]["username"] == "alice"
    assert prev["bindings"][2]["cookies"]["sessionid"] == "userb_sid_888"
    # Masked preview never exposes plaintext password
    assert "Admin@123" not in prev["bindings"][0]["masked_preview"]
    assert "Alice@999" not in prev["bindings"][1]["masked_preview"]


def test_import_smart_endpoint_syncs_vault_and_swarm(tmp_path: Path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.api import tasks as tasks_api
    from app.db.models import Base, Task
    from app.db.session import get_session
    from app.evidence_graph.graph import EvidenceGraph

    db = tmp_path / "smart_cred.db"

    async def _run():
        eng = create_async_engine(f"sqlite+aiosqlite:///{db}")
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(eng, expire_on_commit=False)
        async with maker() as s:
            s.add(Task(id="t_smart_1", name="smart", src_type="enterprise", status="created", auth_bindings=[]))
            await s.commit()

        app = FastAPI()
        app.include_router(tasks_api.router)

        async def _override_session():
            async with maker() as s:
                yield s

        # Use the exact dependency callable captured by tasks_api router (immune to module reloads in full suite)
        for route in tasks_api.router.routes:
            dependant = getattr(route, "dependant", None)
            if dependant is None:
                continue
            for dep in getattr(dependant, "dependencies", []):
                if getattr(dep.call, "__name__", "") == "get_session":
                    app.dependency_overrides[dep.call] = _override_session
        app.dependency_overrides[get_session] = _override_session

        # Ensure CapabilityUnlocker uses the temp DB
        from app.db import session as db_session

        monkeypatch.setattr(db_session, "DB_PATH", str(db))

        client = TestClient(app)
        resp = client.post(
            "/api/tasks/t_smart_1/credentials/import-smart",
            json={
                "text": (
                    "管理员 admin 密码 Admin@123 登录 https://target.test/login\n\n"
                    "GET /api/me HTTP/1.1\nHost: target.test\nCookie: sid=userb_999\n"
                )
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["ok"] is True and data["imported"] == 2
        snap = EvidenceGraph(db_path=db).snapshot("t_smart_1")
        assert len(snap["capabilities"]) >= 2
        await eng.dispose()

    asyncio.run(_run())
