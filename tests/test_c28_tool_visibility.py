"""C28 工具可见性裁剪（BM25 + deferred + search_tools）回归。"""
from __future__ import annotations

from app.agents import tool_visibility as tv


def _tool(name: str, desc: str) -> dict:
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {"type": "object", "properties": {"target": {"type": "string"}}}}}


def test_tokenize_mixed_cjk_ascii():
    toks = tv.tokenize("SQL注入 sqli_probe 反序列化")
    assert "sqli_probe" in toks and "sql" in toks
    assert "注" in toks and "注入" in toks and "反序列化" in "".join(toks)


def test_split_tools_keeps_core_and_ranks_relevant(monkeypatch):
    monkeypatch.delenv("RIDDLE_TOOL_VISIBILITY_LIMIT", raising=False)
    tools = [
        _tool("http_request", "发送 HTTP 请求"),
        _tool("run_shell", "执行 shell 命令"),
        _tool("submit_finding", "提交漏洞"),
        _tool("finish", "结束任务"),
        _tool("update_notes", "更新笔记"),
        _tool("update_cognition", "更新认知卡"),
        _tool("upsert_assets", "写入资产双图"),
        _tool("record_fact", "记录事实"),
        _tool("read_skill", "读取技能"),
        _tool("sqli_probe", "SQL 注入探测注入点布尔报错"),
        _tool("k8s_audit_tool", "Kubernetes 集群只读审计"),
        _tool("apk_decode_tool", "Android APK 逆向解码"),
        _tool("jwt_tool", "JWT 令牌测试"),
        _tool("upload_tool", "文件上传漏洞测试"),
        _tool("xss_tool", "XSS 反射测试"),
    ]
    res = tv.split_tools(tools, query_text="目标存在 SQL 注入，请验证 sql 注入", limit=11)
    assert res["enabled"] is True
    names = [tv._name(t) for t in res["visible"]]
    # 核心工具保留且注入 SQL 相关工具被选中
    assert {"http_request", "run_shell", "submit_finding", "finish", "sqli_probe"} <= set(names)
    assert "search_tools" in names
    assert len(res["visible"]) <= 11
    assert any(d["name"] == "k8s_audit_tool" for d in res["deferred"])
    # unlocked 工具强制可见
    res2 = tv.split_tools(tools, query_text="SQL 注入", unlocked={"jwt_tool"}, limit=11)
    assert "jwt_tool" in [tv._name(t) for t in res2["visible"]]


def test_disabled_by_default_returns_all(monkeypatch):
    monkeypatch.setenv("RIDDLE_TOOL_VISIBILITY_LIMIT", "0")
    tools = [_tool(f"t{i}", "desc") for i in range(10)]
    assert tv.apply_tool_visibility(tools, query_text="x") == tools
    # 开启后生效
    monkeypatch.setenv("RIDDLE_TOOL_VISIBILITY_LIMIT", "3")
    vis = tv.apply_tool_visibility(tools, query_text="t5")
    assert len(vis) >= 3 and len(vis) < 10


def test_search_tools_bm25_ranking():
    tools = [_tool("sqli_probe", "检测 SQL 注入"), _tool("k8s_audit", "Kubernetes 集群审计"), _tool("xss_tool", "跨站脚本测试")]
    res = tv.search_tools(tools, "SQL 注入")
    assert res["ok"] is True and res["matched"][0]["name"] == "sqli_probe"
    assert tv.search_tools(tools, "")["ok"] is False
