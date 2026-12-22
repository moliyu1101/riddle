"""Regression tests for:
1. Plaintext session bindings preserved alongside encrypted vault sync
2. Per-step full HTTP Request/Response preview + server-rendered Burp Suite Repeater Light-Theme PNG + pure-stdlib DOCX/HTML/MD export
3. 60+ component fingerprints (IIS / Tomcat / Serv-U etc.) + EOL warning ("EOL 平台 ≠ 无新洞")
4. Parallel local KB + online NVD/GHSA vuln lookup auto-enrichment & SwarmBee auto-trigger deduplication
"""
from __future__ import annotations

import io
import json
import sqlite3
import zipfile
from pathlib import Path
from types import SimpleNamespace

from app.agents.component_fingerprints import COMPONENT_FINGERPRINTS, detect_component_signals
from app.fusion.vuln_lookup_engine import lookup_component_vulns
from app.report_export import build_docx_bytes, build_report_html, build_report_markdown
from app.reporting.repeater_renderer import (
    find_chrome_headless_shell,
    format_http_packet_preview,
    render_repeater_html,
    render_repeater_png,
)
from app.swarm.bee import SwarmBee
from app.swarm.frontier import SwarmFrontier
from app.tools.atomic_primitives import build_atomic_primitive_registry


def _sample_finding():
    return SimpleNamespace(
        id="f_rep_test_1",
        task_id="t_rep_1",
        target_id="tg_rep_1",
        title="IIS / Tomcat 越权与敏感接口暴露",
        vuln_type="idor",
        severity_claimed="高危",
        target_url="https://demo.example.com/api/orders/1002",
        owner="示例单位",
        description="水平越权读取他人订单记录。",
        affected_scope="全站订单接口",
        steps=[
            {
                "desc": "使用普通用户会话请求他人订单 1002",
                "poc": "curl -s 'https://demo.example.com/api/orders/1002'",
                "raw_request": "GET /api/orders/1002 HTTP/1.1\nHost: demo.example.com\nCookie: sid=alice_session\n\n",
                "raw_response": 'HTTP/1.1 200 OK\nServer: Microsoft-IIS/7.5\nContent-Type: application/json\n\n{"order_id":1002,"owner":"bob"}',
            }
        ],
        poc="curl -s 'https://demo.example.com/api/orders/1002'",
        poc_http="GET /api/orders/1002 HTTP/1.1\nHost: demo.example.com\nCookie: sid=alice_session\n\n",
        raw_request="GET /api/orders/1002 HTTP/1.1\nHost: demo.example.com\nCookie: sid=alice_session\n\n",
        raw_response='HTTP/1.1 200 OK\nServer: Microsoft-IIS/7.5\nContent-Type: application/json\n\n{"order_id":1002,"owner":"bob"}',
        evidence={"notes": "verified"},
        kill_chain=[],
        created_at=None,
        llm_model="test-model",
    )


def _sample_review():
    return SimpleNamespace(
        verdict="accepted",
        confidence="confirmed",
        severity_final="高危",
        score=8.5,
        in_scope=True,
        reproduced=True,
        reviewer_notes="已独立复现",
        user_status="passed",
        user_severity=None,
        user_notes="",
        user_edits={},
    )


def test_repeater_http_preview_html_and_png_rendering(tmp_path: Path):
    req = "GET /api/orders/1002 HTTP/1.1\nHost: demo.example.com\nCookie: sid=plain_session_ok"
    resp = 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n' + ("A" * 5000)
    prev = format_http_packet_preview(req, resp, max_body_chars=300)
    assert prev["status_code"] == 200
    assert prev["response"]["body_truncated"] is True
    assert "plain_session_ok" in prev["request"]["raw_preview"]

    html_doc = render_repeater_html(req, resp, title="Step 1", target_url="https://demo.example.com", step_index=1)
    assert "Burp Suite Repeater" in html_doc
    assert "#ff6633" in html_doc.lower()
    assert "Light Theme" in html_doc

    exe = find_chrome_headless_shell()
    if exe:
        out_png = tmp_path / "rep_step1.png"
        png = render_repeater_png(req, resp, output_path=out_png, title="Step 1", step_index=1)
        assert png is not None and png[:8] == b"\x89PNG\r\n\x1a\n"
        assert out_png.is_file() and out_png.stat().st_size > 5000


def test_stdlib_docx_html_md_export_embeds_step_packets_and_repeater_png():
    f = _sample_finding()
    r = _sample_review()

    doc_bytes = build_docx_bytes(f, r, "enterprise")
    zf = zipfile.ZipFile(io.BytesIO(doc_bytes))
    names = zf.namelist()
    doc_xml = zf.read("word/document.xml").decode("utf-8")
    assert "GET /api/orders/1002 HTTP/1.1" in doc_xml
    assert "Microsoft-IIS/7.5" in doc_xml
    if find_chrome_headless_shell():
        assert "word/media/repeater_step_1.png" in names

    html = build_report_html(f, r, "enterprise")
    assert "HTTP 请求数据包" in html and "HTTP 响应数据包" in html
    if find_chrome_headless_shell():
        assert "data:image/png;base64," in html

    md = build_report_markdown(f, r, "enterprise")
    assert "完整 HTTP 请求数据包" in md and "完整 HTTP 响应数据包" in md


def test_sixty_plus_fingerprints_and_eol_detection():
    assert len(COMPONENT_FINGERPRINTS) >= 60
    sigs = detect_component_signals(
        "Welcome to Apache Tomcat/8.5.32 and Serv-U/15.1.6",
        headers={"Server": "Microsoft-IIS/7.5"},
        url="https://legacy.example.com/",
    )
    by_id = {s["id"]: s for s in sigs}
    assert "srv_iis" in by_id and by_id["srv_iis"]["version"] == "7.5" and by_id["srv_iis"]["is_eol"] is True
    assert "srv_tomcat" in by_id and by_id["srv_tomcat"]["version"] == "8.5.32" and by_id["srv_tomcat"]["is_eol"] is True
    assert "srv_serv_u" in by_id and by_id["srv_serv_u"]["version"] == "15.1.6" and by_id["srv_serv_u"]["is_eol"] is True
    assert all("EOL 平台 ≠ 无新洞" in by_id[k]["eol_warning"] for k in ("srv_iis", "srv_tomcat", "srv_serv_u"))


def test_parallel_local_and_online_vuln_lookup_enriches_local_db(tmp_path: Path):
    db = tmp_path / "vuln_kb_parallel.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        """
        CREATE TABLE intel (
            id TEXT PRIMARY KEY, kind TEXT, match_key TEXT, dedup_hash TEXT,
            payload TEXT, summary TEXT, source_host TEXT, source_task_id TEXT,
            confidence TEXT, hit_count INTEGER, first_seen TEXT, last_seen TEXT
        )
        """
    )
    conn.commit()
    conn.close()

    def _mock_fetcher(url: str, params: dict, headers: dict) -> dict:
        if "nvd.nist.gov" in url:
            return {
                "totalResults": 142,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-88881",
                            "published": "2026-11-01T00:00:00.000",
                            "descriptions": [{"lang": "en", "value": "Latest Tomcat path validation flaw"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                            "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-88881"}],
                        }
                    }
                ],
            }
        return {
            "items": [
                {
                    "cve_id": "CVE-2026-88882",
                    "summary": "Recent GHSA Tomcat advisory",
                    "cvss": {"score": 8.6},
                    "published_at": "2026-11-10T00:00:00Z",
                    "html_url": "https://github.com/advisories/GHSA-xxxx-yyyy",
                }
            ]
        }

    sigs = detect_component_signals("Apache Tomcat/8.5.32")
    res = lookup_component_vulns(sigs, online=True, fetcher=_mock_fetcher, db_path=db, use_cache=False)
    assert res["total_cve_count"] >= 142
    ids = {d["cve_id"] for d in res["latest_disclosures"]}
    assert "CVE-2026-88881" in ids and "CVE-2026-88882" in ids
    assert res["enriched_local_count"] >= 2
    assert "EOL 平台 ≠ 无新洞" in res["injected_directive"]
    assert "CVE-2026-88881" in res["injected_directive"]

    # Confirm online hits were persisted into local intel table
    conn = sqlite3.connect(str(db))
    stored = {r[0] for r in conn.execute("SELECT match_key FROM intel WHERE kind = 'cve_feed'").fetchall()}
    conn.close()
    assert "CVE-2026-88881" in stored and "CVE-2026-88882" in stored


def test_swarm_bee_auto_triggers_vuln_intel_once_per_component(tmp_path: Path):
    db = tmp_path / "bee_vuln_trigger.db"
    captured_msgs: list[list[dict]] = []

    class _FakeLLM:
        def __init__(self):
            self.step = 0

        def chat(self, messages, tools):
            captured_msgs.append(json.loads(json.dumps(messages)))
            self.step += 1
            if self.step == 1:
                return {
                    "content": "",
                    "tool_calls": [
                        {"id": "tc1", "function": {"name": "http_client", "arguments": '{"url":"https://t.test/"}'}},
                        {"id": "tc2", "function": {"name": "http_client", "arguments": '{"url":"https://t.test/2"}'}},
                    ],
                    "usage": {"total_tokens": 50},
                }
            return {"content": '{"status":"done","summary":"ok","facts":[],"candidates":[]}', "usage": {"total_tokens": 40}}

    class _FakeExecutor:
        def http_request(self, url, **kwargs):
            return {"ok": True, "url": url, "status_code": 200, "response_headers": {"Server": "Microsoft-IIS/7.5"}, "body": "IIS"}

    reg = build_atomic_primitive_registry(with_firewall=False, db_path=db)
    tk = SwarmFrontier(db_path=db).enqueue_ticket(task_id="t_vi", kind="explore", target_url="https://t.test/", title="vi")
    bee = SwarmBee(_FakeLLM(), reg, task_id="t_vi", executor=_FakeExecutor(), db_path=db)
    res = bee.run(tk)
    assert res.status == "done"

    tool_msgs = [m for m in captured_msgs[-1] if m.get("role") == "tool"]
    assert len(tool_msgs) == 2
    first_payload = json.loads(tool_msgs[0]["content"])
    second_payload = json.loads(tool_msgs[1]["content"])
    assert "vuln_intel_trigger" in first_payload
    assert "EOL 平台 ≠ 无新洞" in first_payload["vuln_intel_trigger"]["directive"]
    # Deduplicated: same Microsoft-IIS/7.5 doesn't re-trigger on second call in same Bee
    assert "vuln_intel_trigger" not in second_payload
