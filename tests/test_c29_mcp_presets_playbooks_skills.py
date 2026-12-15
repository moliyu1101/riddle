"""C29 回归：MCP 预设 13 / 启动健康巡检冷却 / Playbook 16 路由 / 技能包 16+。"""
from __future__ import annotations

from app.agents import playbook_router as pr
from app.fusion import skill_packages
from app.tools import mcp_client


def test_mcp_presets_13_and_health_check_cooldown(monkeypatch):
    assert len(mcp_client.MCP_PRESETS) == 13
    ids = {p["id"] for p in mcp_client.MCP_PRESETS}
    assert {"quake", "censys", "zoomeye"} <= ids

    mcp_client.clear_mcp_cooldown()
    calls: list[str] = []

    monkeypatch.setattr(mcp_client, "list_mcp_servers", lambda enabled_only=True, db_path=None: [
        {"id": "s_ok"}, {"id": "s_bad"},
    ])

    def fake_probe(server_id, db_path=None):
        calls.append(server_id)
        if server_id == "s_bad":
            return {"ok": False, "error": "connect timeout"}
        return {"ok": True, "latency_ms": 12}

    monkeypatch.setattr(mcp_client, "probe_and_sync_mcp_server", fake_probe)
    res = mcp_client.check_all_mcp_healths()
    assert res["checked"] == 2
    assert mcp_client.mcp_in_cooldown("s_bad") is True
    assert mcp_client.mcp_in_cooldown("s_ok") is False
    # 冷却期内不重拨
    res2 = mcp_client.check_all_mcp_healths()
    assert calls.count("s_bad") == 1 and calls.count("s_ok") == 2
    assert any(x.get("skipped") == "cooldown" for x in res2["results"])
    mcp_client.clear_mcp_cooldown()


def test_playbook_routes_expanded_to_16_and_new_routes_hit():
    assert len(pr._ROUTES) == 16
    cases = [
        ("https://x.example.com/wxapi/user", "小程序 wxapkg 云函数", "wxapi openid 云存储", "miniprogram_backend"),
        ("https://x.example.com/api", "Android app 下载", "apk frida 硬编码 secret", "apk_mobile_backend"),
        ("https://k8s.example.com:6443/version", "kubelet etcd", "/api/v1/namespaces", "cloud_k8s_cluster"),
        ("ldap://dc.example.com", "域控 kerberos", "active directory winrm", "active_directory_domain"),
        ("https://ai.example.com/chat", "大模型对话", "ollama prompt injection llm", "ai_llm_app"),
        ("http://cam.example.com/cgi-bin", "摄像头固件", "firmware binwalk mqtt router", "firmware_iot_device"),
    ]
    for url, title, body, expected in cases:
        plan = pr.route_target(url=url, title=title, body=body, src_type="edusrc")
        assert plan.route_id == expected, (expected, plan.route_id, plan.label)


def test_skill_packages_expanded():
    items = skill_packages.list_skill_packages().get("items") or []
    names = {x["name"] for x in items}
    for n in ("java-middleware-hunting", "cloud-ide-audit", "osint-recon", "cve-reproduction"):
        assert n in names
    assert len(items) >= 16
