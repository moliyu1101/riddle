"""C24 宿主工具安装器回归：confirm 门控、安装计划、pip 安装成功/失败与手动提示。"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from app.tools import tool_installer as ti


def test_confirm_gate_and_plan(monkeypatch):
    denied = ti.install_tool("anything", confirm=False)
    assert denied["ok"] is False and denied.get("approval_required") is True

    fake_report = {"items": [
        {"id": "py_httpx", "name": "httpx", "installed": True},
        {"id": "py_pymysql", "name": "pymysql", "installed": False},
        {"id": "chisel", "name": "chisel", "installed": False},
    ]}
    monkeypatch.setattr("app.tools.toolchain_doctor.run_toolchain_doctor", lambda force_refresh=True: fake_report)

    installed_plan = ti.install_plan("py_httpx")
    assert installed_plan["ok"] is True and installed_plan["installed"] is True and installed_plan["method"] == "none"

    pip_plan = ti.install_plan("py_pymysql")
    assert pip_plan["method"] == "pip" and pip_plan["package"] == "pymysql"

    manual_plan = ti.install_plan("chisel")
    assert manual_plan["method"] == "manual" and manual_plan["hint"]

    manual_res = ti.install_tool("chisel", confirm=True)
    assert manual_res["ok"] is False and manual_res.get("manual") is True

    unknown = ti.install_plan("no_such_item")
    assert unknown["ok"] is False


def test_pip_install_success_and_failure(monkeypatch):
    state = {"installed": False}

    def fake_report(force_refresh=True):
        return {"items": [{"id": "py_fake", "name": "fake", "installed": state["installed"]}]}

    monkeypatch.setattr("app.tools.toolchain_doctor.run_toolchain_doctor", fake_report)
    monkeypatch.setitem(ti._PIP_PACKAGES, "py_fake", "fake-pkg")

    captured: dict = {}

    def fake_run(cmd, capture_output=True, text=True, timeout=240):
        captured["cmd"] = cmd
        state["installed"] = True
        return SimpleNamespace(returncode=0, stdout="Successfully installed fake-pkg", stderr="")

    with patch.object(ti.subprocess, "run", fake_run):
        res = ti.install_tool("py_fake", confirm=True)
    assert res["ok"] is True and res["installed"] is True and res["method"] == "pip"
    assert "fake-pkg" in captured["cmd"] and "pip" in captured["cmd"]

    # 失败路径：rc!=0 且体检仍未安装 → ok False
    state["installed"] = False
    with patch.object(
        ti.subprocess, "run",
        lambda cmd, **kw: SimpleNamespace(returncode=1, stdout="", stderr="ERROR: boom"),
    ):
        bad = ti.install_tool("py_fake", confirm=True)
    assert bad["ok"] is False and bad["returncode"] == 1
    assert "boom" in bad.get("output_tail", "")
