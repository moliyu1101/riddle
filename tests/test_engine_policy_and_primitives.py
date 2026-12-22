"""Phase 1 tests: GlobalEnginePolicy, SwarmBee integration, DefaultSwarmExecutor, and atomic primitives."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import engine as engine_api
from app.superagent.engine_policy import get_engine_policy, update_engine_policy
from app.superagent.mandate import upsert_mandate
from app.swarm.bee import SwarmBee
from app.swarm.default_executor import DefaultSwarmExecutor
from app.swarm.engine import SwarmEngine
from app.swarm.frontier import SwarmFrontier
from app.tools.atomic_primitives import (
    build_atomic_primitive_registry,
    get_primitive_runtime_stats,
    list_atomic_primitives_catalog,
)
from app.tools.custom_tools import upsert_custom_tool


class _CaptureLLM:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def chat(self, *, messages, tools):
        self.calls.append({"messages": messages, "tools": tools})
        return SimpleNamespace(
            content='{"status":"done","summary":"ok","facts":["f1"],"candidates":[]}',
            tool_calls=[],
            usage={"total_tokens": 120},
        )


def test_global_engine_policy_persists_and_drives_bee(tmp_path: Path):
    db = tmp_path / "p1.db"
    pol = get_engine_policy(db)
    assert pol.max_rounds_per_bee == 12
    assert pol.auto_evolve_enabled is True

    updated = update_engine_policy(
        {
            "custom_prompt": "RULE_X: prioritize IDOR verification",
            "prompt_mode": "append",
            "reasoning_effort": "high",
            "max_rounds_per_bee": 7,
            "max_active_bees": 9,
            "max_fission_depth": 4,
            "max_token_budget": 900000,
        },
        db_path=db,
    )
    assert updated.max_rounds_per_bee == 7
    assert updated.max_active_bees == 9
    assert updated.reasoning_effort == "high"

    # New Mandate inherits policy ceilings when omitted
    mnd = upsert_mandate("task_pol_1", goal="audit", scope_hosts=["example.com"], db_path=db)
    assert mnd.max_active_bees == 9
    assert mnd.max_fission_depth == 4
    assert mnd.max_token_budget == 900000

    # SwarmBee reads custom_prompt and max_rounds directly from GlobalEnginePolicy
    frontier = SwarmFrontier(db_path=db)
    tk = frontier.enqueue_ticket(task_id="task_pol_1", kind="explore", target_url="https://example.com/api", title="probe api")
    assert tk is not None
    llm = _CaptureLLM()
    reg = build_atomic_primitive_registry(with_firewall=True, db_path=db)
    bee = SwarmBee(llm, reg, task_id="task_pol_1", db_path=db)
    assert bee.max_rounds == 7
    res = bee.run(tk)
    assert res.status == "done"
    sys_msg = llm.calls[0]["messages"][0]["content"]
    assert "RULE_X: prioritize IDOR verification" in sys_msg


def test_primitives_respect_policy_and_mount_custom_python_tool(tmp_path: Path):
    db = tmp_path / "p1_tools.db"
    update_engine_policy({"disabled_primitives": ["browser_runtime"]}, db_path=db)
    upsert_custom_tool(
        {
            "name": "hmac_echo",
            "description": "Echo helper script",
            "exec_kind": "python_script",
            "template_spec": {
                "script": 'import json, os\nargs = json.loads(os.environ.get("RIDDLE_TOOL_ARGS", "{}"))\nprint(json.dumps({"ok": True, "val": args.get("msg", "")}))'
            },
        },
        db_path=db,
    )

    # Default call stays strictly 13 core atomic primitives (includes request_human_input)
    base_reg = build_atomic_primitive_registry(with_firewall=False, db_path=db)
    assert len(base_reg.export_schemas()) == 13

    # Swarm runtime call applies disabled_primitives + mounts enabled custom tools
    swarm_reg = build_atomic_primitive_registry(
        with_firewall=False,
        include_custom_tools=True,
        respect_policy=True,
        db_path=db,
    )
    names = {s["function"]["name"] for s in swarm_reg.export_schemas()}
    assert "browser_runtime" not in names
    assert "custom_hmac_echo" in names

    from app.tools.registry import ToolContext

    out = swarm_reg.dispatch("custom_hmac_echo", ToolContext(tool_name="custom_hmac_echo", task_id="t1", worker_id="b1", round_num=1), {"msg": "hello"})
    assert out.get("ok") is True

    catalog = list_atomic_primitives_catalog(db_path=db)
    assert len(catalog) == 13
    br = next(x for x in catalog if x["name"] == "browser_runtime")
    assert br["enabled"] is False
    stats = get_primitive_runtime_stats()
    assert stats["custom_hmac_echo"]["calls"] >= 1


def test_default_executor_and_engine_api(tmp_path: Path, monkeypatch):
    db = tmp_path / "p1_api.db"
    ex = DefaultSwarmExecutor(db_path=db)
    gen = ex.oob_generate_token(label="ssrf-check")
    assert gen["ok"] is True
    assert gen.get("token")
    chk = ex.oob_check(token=gen["token"])
    assert chk["ok"] is True
    assert chk["hit"] is False

    # SwarmEngine works even with executor=None (auto wires DefaultSwarmExecutor)
    upsert_mandate("task_eng_1", goal="test", scope_hosts=["example.com"], db_path=db)
    frontier = SwarmFrontier(db_path=db)
    frontier.enqueue_ticket(task_id="task_eng_1", kind="explore", target_url="https://example.com/", title="root")
    llm = _CaptureLLM()
    res = SwarmEngine(db_path=db).run_single_tick("task_eng_1", llm, build_atomic_primitive_registry(db_path=db))
    assert res is not None and res.status == "done"

    # API smoke test
    from app.db import session as db_session

    monkeypatch.setattr(db_session, "DB_PATH", str(db))
    app = FastAPI()
    app.include_router(engine_api.router, prefix="/api/v1")
    client = TestClient(app)

    r1 = client.get("/api/v1/engine/policy")
    assert r1.status_code == 200 and r1.json()["ok"] is True
    r2 = client.put("/api/v1/engine/policy", json={"max_active_bees": 11, "auto_tool_forge_enabled": False})
    assert r2.status_code == 200 and r2.json()["policy"]["max_active_bees"] == 11
    r3 = client.get("/api/v1/engine/primitives")
    assert r3.status_code == 200 and r3.json()["count"] == 13
    r4 = client.put("/api/v1/engine/primitives/oob_channel", json={"enabled": False, "custom_description": "custom oob desc"})
    assert r4.status_code == 200 and r4.json()["item"]["enabled"] is False
    assert r4.json()["item"]["description"] == "custom oob desc"
