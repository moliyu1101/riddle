"""C39 专项技能包扩展（技能库 16→22）与审批复核上下文/台账轨迹回归。"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api import fusion
from app.fusion import intercept, skill_packages

ROOT = Path(__file__).resolve().parents[1]
NEW_SKILLS = (
    "blackgray-hunting",
    "payment-security",
    "business-fraud-testing",
    "rea-binary-reversing",
    "src-acceptance",
    "threat-modeling",
)


def test_new_specialty_skill_packages_parse_and_have_references():
    items = skill_packages.list_skill_packages().get("items") or []
    by_name = {x["name"]: x for x in items}
    assert len(items) >= 22
    for name in NEW_SKILLS:
        assert name in by_name, f"缺少技能包 {name}"
        item = by_name[name]
        assert item["builtin"] is True and item["has_references"] is True
        text = (ROOT / "skills_packages" / name / "SKILL.md").read_text(encoding="utf-8")
        meta = skill_packages.parse_skill_frontmatter(text, name)
        assert meta["title"] and meta["description"] and meta["tags"]
        refs = list((ROOT / "skills_packages" / name / "references").glob("*.md"))
        assert refs, f"{name} 缺少 references 手册"


def test_intercept_review_context_and_trace():
    intercept.clear_intercepts()
    r1 = intercept.evaluate_command("nc -lvp 45670", task_id="T-REVIEW", record=True)
    r2 = intercept.evaluate_command("hydra -l admin -P pass.txt ssh", task_id="T-REVIEW", record=True)
    assert r1.get("entry_id") and r2.get("entry_id")
    intercept.decide_intercept(r2["entry_id"], "deny", "禁止爆破")

    ctx = intercept.build_review_context(r1["entry_id"])
    assert ctx is not None
    assert ctx["item"]["id"] == r1["entry_id"]
    assert ctx["task_summary"]["prior_denied"] == 1
    assert ctx["judge_context"]["tool"] == ctx["item"]["tool"]
    assert ctx["related"] and ctx["related"][0]["id"] == r2["entry_id"]
    assert ctx["recommendation"]
    assert intercept.build_review_context("not-exists") is None

    trace = intercept.build_intercept_trace(task_id="T-REVIEW")
    assert trace["total"] == 2
    assert trace["counts"].get("denied") == 1 and trace["counts"].get("pending") == 1
    assert [x["created_at"] for x in trace["timeline"]] == sorted(x["created_at"] for x in trace["timeline"])

    app = FastAPI()
    app.include_router(fusion.router)
    client = TestClient(app, raise_server_exceptions=False)
    rv = client.get(f"/api/fusion/intercept/review/{r1['entry_id']}")
    assert rv.status_code == 200 and rv.json()["item"]["id"] == r1["entry_id"]
    assert client.get("/api/fusion/intercept/review/missing-id").status_code == 404
    tr = client.get("/api/fusion/intercept/trace", params={"task_id": "T-REVIEW"})
    assert tr.status_code == 200 and tr.json()["total"] == 2
    intercept.clear_intercepts()
