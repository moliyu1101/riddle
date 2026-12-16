"""C34 执行面工具回归：poc_scaffold / save_script+run_script / http_probe 别名。"""
from __future__ import annotations

import tempfile

from app.tools.executor import ToolExecutor
from app.tools.poc_scaffold import KINDS, build_poc_scaffold


def test_poc_scaffold_all_kinds():
    assert set(KINDS) == {"sqli", "ssti", "lfi", "ssrf", "idor", "jwt", "upload", "cmdi", "race"}
    for k in KINDS:
        r = build_poc_scaffold(k, "https://x.example.com/api?id=1", param="id")
        assert r["ok"] is True and len(r["templates"]) >= 1, k
        assert all(t.get("curl") for t in r["templates"])
    ssti = build_poc_scaffold("ssti", "https://x.example.com/?q=1", param="q")
    assert any("%7B%7B7" in t["curl"] or "{{7*7}}" in t["curl"] for t in ssti["templates"])
    assert build_poc_scaffold("nope", "https://x")["ok"] is False
    assert build_poc_scaffold("sqli", "ftp://bad")["ok"] is False


def test_save_script_and_run_script_roundtrip(tmp_path):
    ex = ToolExecutor("example.com", work_dir=str(tmp_path))
    bad = ex.save_script("../evil.py", "print(1)")
    assert bad["ok"] is False
    saved = ex.save_script("probe.py", "import sys\nprint('script-ok', sys.argv[1] if len(sys.argv) > 1 else '')\n")
    assert saved["ok"] is True and saved["name"] == "probe.py"

    res = ex.run_script("probe.py", "arg42")
    assert res.get("ok") is True
    assert "script-ok arg42" in str(res.get("output") or "")
    assert res.get("script") == "probe.py"

    missing = ex.run_script("no_such.py")
    assert missing.get("ok") is False
