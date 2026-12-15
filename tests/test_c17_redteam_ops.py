"""C17 红队运营技能与工具链体检扩展回归。"""
from __future__ import annotations

from pathlib import Path

from app.fusion import skill_packages
from app.tools.toolchain_doctor import run_toolchain_doctor

ROOT = Path(__file__).resolve().parents[1]


def test_toolchain_doctor_includes_redteam_entries():
    doc = run_toolchain_doctor(force_refresh=True)
    by_id = {x["id"]: x for x in doc["items"]}
    for rid in ("socat", "chisel", "netexec", "evil_winrm", "certipy", "kerbrute", "slither", "cast", "aircrack"):
        assert rid in by_id, f"缺少红队工具体检项 {rid}"
    for pid in ("py_pymysql", "py_psycopg2", "py_pymongo", "py_redis", "py_ldap3", "py_paramiko", "py_impacket"):
        assert pid in by_id, f"缺少红队 Python 库体检项 {pid}"
    assert doc["total"] >= 50


def test_redteam_ops_skill_package_parse():
    listed = skill_packages.list_skill_packages().get("items") or []
    by_name = {x["name"]: x for x in listed}
    assert "redteam-ops" in by_name
    item = by_name["redteam-ops"]
    assert item["builtin"] is True and item["has_references"] is True
    meta = skill_packages.parse_skill_frontmatter(
        (ROOT / "skills_packages" / "redteam-ops" / "SKILL.md").read_text(encoding="utf-8"), "redteam-ops"
    )
    assert "红队" in meta["title"] and meta["tags"]
    assert (ROOT / "skills_packages" / "redteam-ops" / "references" / "linux-privesc-checklist.md").is_file()
