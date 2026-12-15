"""多文件技能包（Skill Packages IDE）、Agent 四维装配（含回滚与装配链透视）及外接连接器集成测试。"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

from app.fusion.agent_assembly import (
    apply_agent_prompt_assembly,
    create_custom_agent,
    delete_custom_agent,
    filter_and_override_tools_for_agent,
    inspect_agent_assembly_chain,
    list_agent_profiles,
    rollback_agent_prompt_version,
    update_agent_profile,
)
from app.fusion.skill_packages import (
    create_skill_directory,
    create_skill_package,
    delete_skill_path,
    export_skill_package_zip,
    import_skill_package_zip,
    list_skill_packages,
    read_skill_file,
    write_skill_file,
)
from app.tools.custom_tools import (
    list_unified_tool_catalog,
    save_builtin_tool_override,
    test_run_custom_tool as run_custom_tool_live,
    upsert_custom_tool,
)
from app.tools.mcp_client import (
    create_mcp_server,
    list_mcp_presets,
    list_mcp_servers,
    toggle_mcp_server,
)
from app.tools.oob_verifier import (
    generate_oob_token,
    get_oob_relay_settings,
    save_oob_relay_settings,
)
from app.tools.proxy_pool import parse_subscription_or_lines


def test_skill_package_tree_zip_roundtrip_and_telemetry(tmp_path: Path) -> None:
    skills_dir = tmp_path / "skills_pkg"
    db_file = tmp_path / "hub.db"

    overview = list_skill_packages(skills_dir=skills_dir, db_path=db_file)
    assert len(overview["items"]) >= 6
    assert any(s["name"] == "web-api-hunting" and s["has_references"] and s["has_scripts"] for s in overview["items"])

    created = create_skill_package(
        name="graphql-batch-audit",
        title="GraphQL 内省与批量查询测试",
        description="针对 GraphQL 端点的内省泄露与别名批量重放验证",
        tags=["graphql", "api"],
        skills_dir=skills_dir,
    )
    assert created["name"] == "graphql-batch-audit"

    create_skill_directory("graphql-batch-audit", "references/advanced", skills_dir=skills_dir)
    write_skill_file(
        "graphql-batch-audit",
        "references/advanced/introspection.md",
        "# GraphQL Introspection Check\nquery { __schema { types { name } } }\n",
        skills_dir=skills_dir,
    )

    hit_res = read_skill_file(
        "graphql-batch-audit",
        "references/advanced/introspection.md",
        record_telemetry=True,
        agent_key="worker",
        task_id="tk_1",
        skills_dir=skills_dir,
        db_path=db_file,
    )
    assert hit_res["ok"] is True
    assert "__schema" in hit_res["content"]

    miss_res = read_skill_file(
        "nonexistent-skill-xyz",
        "SKILL.md",
        record_telemetry=True,
        agent_key="worker",
        skills_dir=skills_dir,
        db_path=db_file,
    )
    assert miss_res["ok"] is False

    overview2 = list_skill_packages(skills_dir=skills_dir, db_path=db_file)
    gq = next(s for s in overview2["items"] if s["name"] == "graphql-batch-audit")
    assert gq["calls"] == 1
    assert any(m["skill_name"] == "nonexistent-skill-xyz" for m in overview2["missing"])

    # Export .zip -> delete -> re-import .zip roundtrip
    raw_zip = export_skill_package_zip("graphql-batch-audit", skills_dir=skills_dir)
    delete_skill_path("graphql-batch-audit", "", skills_dir=skills_dir)
    assert not (skills_dir / "graphql-batch-audit").exists()

    imp = import_skill_package_zip(raw_zip, skills_dir=skills_dir)
    assert imp["ok"] is True
    assert "graphql-batch-audit" in imp["imported"]

    # Root-level SKILL.md zip compatibility (community Skill zip format)
    root_zip_buf = io.BytesIO()
    with zipfile.ZipFile(root_zip_buf, "w") as zf:
        zf.writestr("SKILL.md", "---\nname: jwt-none-check\ntitle: JWT 审计\n---\n# JWT\n")
        zf.writestr("scripts/helper.py", "print('ok')\n")
    imp2 = import_skill_package_zip(root_zip_buf.getvalue(), filename_hint="jwt-none-check.zip", skills_dir=skills_dir)
    assert imp2["imported"] == ["jwt-none-check"]


def test_agent_4d_assembly_versions_rollback_and_gate_flow_chain(tmp_path: Path) -> None:
    skills_dir = tmp_path / "skills_pkg"
    db_file = tmp_path / "assembly.db"

    agents = list_agent_profiles(db_path=db_file)
    assert any(a["key"] == "worker" and a["builtin"] is True for a in agents)

    # Custom prompt edit v1 -> v2 -> rollback to v1
    u1 = update_agent_profile(
        "worker",
        {
            "prompt_mode": "append",
            "custom_prompt": "优先检查 /api/v2 微服务网关鉴权一致性。",
            "reasoning_effort": "high",
            "bound_skills": ["web-api-hunting"],
            "disabled_tools": ["analyze_javascript"],
        },
        db_path=db_file,
    )
    assert u1["reasoning_effort"] == "high"
    assert len(u1["versions"]) == 1
    v1_id = u1["versions"][0]["id"]

    u2 = update_agent_profile(
        "worker",
        {
            "prompt_mode": "prepend",
            "custom_prompt": "第二版临时覆盖指令。",
        },
        db_path=db_file,
    )
    assert len(u2["versions"]) == 2
    assert u2["prompt_mode"] == "prepend"

    rolled = rollback_agent_prompt_version("worker", v1_id, db_path=db_file)
    assert rolled["prompt_mode"] == "append"
    assert "微服务网关" in rolled["custom_prompt"]

    assembled = apply_agent_prompt_assembly("worker", "BASE_KERNEL_PROMPT", skills_dir=skills_dir, db_path=db_file)
    assert "BASE_KERNEL_PROMPT" in assembled
    assert "微服务网关" in assembled
    assert "web-api-hunting" in assembled
    assert "firmware-device-audit" not in assembled  # 未勾选的技能包不进入提示词

    chain = inspect_agent_assembly_chain("worker", skills_dir=skills_dir, db_path=db_file)
    assert chain["llm_resolution"]["reasoning_effort"] == "high"
    assert len(chain["segments"]) == 4
    assert any(s["name"] == "web-api-hunting" for s in chain["active_skills"])
    assert "analyze_javascript" in chain["excluded"]["tools"]

    # Create & delete custom Agent
    custom_ag = create_custom_agent(
        {
            "key": "burp_api_hunter",
            "name": "Burp 联动 API 审计员",
            "custom_prompt": "你是专职 API 越权分析智能体。",
            "reasoning_effort": "medium",
            "bound_skills": ["web-api-hunting"],
        },
        db_path=db_file,
    )
    assert custom_ag["builtin"] is False
    assert delete_custom_agent("burp_api_hunter", db_path=db_file) is True


def test_external_connectors_mcp_sse_python_tool_live_run_clash_and_oob_relay(tmp_path: Path) -> None:
    db_file = tmp_path / "connectors.db"

    # 1. MCP Presets + SSE + ENV + Toggle
    presets = list_mcp_presets()
    assert len(presets) >= 10
    assert any(p["transport"] == "sse" for p in presets)

    mcp_res = create_mcp_server(
        name="burp-local",
        transport="sse",
        endpoint="http://127.0.0.1:9876/sse",
        env={"BURP_TOKEN": "secret123"},
        db_path=db_file,
    )
    assert mcp_res["ok"] is True
    sid = mcp_res["server"]["id"]
    assert mcp_res["server"]["env_keys"] == ["BURP_TOKEN"]
    toggled = toggle_mcp_server(sid, db_path=db_file)
    assert toggled["server"]["enabled"] is False
    assert len(list_mcp_servers(enabled_only=True, db_path=db_file)) == 0

    # 2. Custom Python Script Tool + Draft & Saved Live Test Runner + Builtin Tool Override
    draft_run = run_custom_tool_live(
        exec_kind="python_script",
        template_spec={"script": "print('SIG=' + str(args.get('token', ''))[::-1])"},
        arguments={"token": "abcdef"},
        db_path=db_file,
    )
    assert draft_run["ok"] is True
    assert "SIG=fedcba" in draft_run["output"]

    saved_ct = upsert_custom_tool(
        {
            "name": "reverse_sig",
            "description": "计算自定义逆序签名测试工具",
            "exec_kind": "python_script",
            "template_spec": {"script": "print('OK:' + str(args.get('val', '')))"},
        },
        db_path=db_file,
    )
    assert saved_ct["llm_tool_name"] == "custom_reverse_sig"
    saved_run = run_custom_tool_live(tool_id_or_name="custom_reverse_sig", arguments={"val": "99"}, db_path=db_file)
    assert saved_run["ok"] is True
    assert "OK:99" in saved_run["output"]

    save_builtin_tool_override(
        "diff_http_responses",
        custom_description="定制化越权差分说明",
        param_defaults={"role_a": "admin_role"},
        db_path=db_file,
    )
    catalog = list_unified_tool_catalog(db_path=db_file)
    diff_item = next(x for x in catalog if x["name"] == "diff_http_responses")
    assert diff_item["has_override"] is True
    assert diff_item["description"] == "定制化越权差分说明"

    filtered = filter_and_override_tools_for_agent(
        "worker",
        [
            {
                "type": "function",
                "function": {
                    "name": "diff_http_responses",
                    "description": "orig",
                    "parameters": {"type": "object", "properties": {"role_a": {"type": "string"}}},
                },
            }
        ],
        db_path=db_file,
    )
    assert filtered[0]["function"]["description"] == "定制化越权差分说明"
    assert filtered[0]["function"]["parameters"]["properties"]["role_a"]["default"] == "admin_role"

    # 3. Clash YAML Proxies Parsing
    clash_yaml = """
proxies:
  - {name: "HK-Socks-01", type: socks5, server: 198.51.100.10, port: 1080, username: u1, password: p1}
  - {name: "SG-HTTP-02", type: http, server: 203.0.113.20, port: 8080, tls: true}
"""
    parsed_px = parse_subscription_or_lines(clash_yaml)
    assert ("socks5://u1:p1@198.51.100.10:1080", "HK-Socks-01") in parsed_px
    assert ("https://203.0.113.20:8080", "SG-HTTP-02") in parsed_px

    # 4. Public OOB Relay URL Switching
    save_oob_relay_settings(
        {"mode": "public_url", "public_base_url": "https://oob-relay.corp.local:8443"},
        db_path=db_file,
    )
    oob_cfg = get_oob_relay_settings(db_path=db_file)
    assert oob_cfg["effective_base_url"] == "https://oob-relay.corp.local:8443"
    tok = generate_oob_token(task_id="tk_oob", db_path=db_file)
    assert tok["callback_url"].startswith("https://oob-relay.corp.local:8443/oob/oob_")
