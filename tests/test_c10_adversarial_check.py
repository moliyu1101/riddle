"""C10 对抗式自检回归：变体生成（参数顺序/UA/匿名身份）与一致性判定。"""
from __future__ import annotations

from app.agents.adversarial_check import build_variants, run_adversarial_checks


def test_build_variants_param_order_ua_identity():
    poc = "curl 'https://x.example.com/api?a=1&b=2' -H 'Cookie: sid=abc' -A 'curl/8.0'"
    variants = build_variants(poc)
    by_label = {v["label"]: v for v in variants}
    assert {"param_order", "client_ua", "identity_anon"} <= set(by_label)

    assert "b=2&a=1" in by_label["param_order"]["command"]
    assert "Riddle-Adversarial-Check/1.0" in by_label["client_ua"]["command"]
    assert "curl/8.0" not in by_label["client_ua"]["command"]
    assert "Cookie" not in by_label["identity_anon"]["command"]
    assert "https://x.example.com/api" in by_label["identity_anon"]["command"]


def test_run_adversarial_checks_consistent_and_divergent():
    poc = "curl 'https://x.example.com/api?a=1&b=2' -H 'Cookie: sid=abc'"

    # 所有变体都仍返回 RCE 回显 → 一致
    res = run_adversarial_checks(poc, lambda cmd: "uid=0(root) gid=0(root) groups=0(root)", vuln_type="RCE 命令执行", description="命令执行")
    assert res["checked"] >= 2
    assert res["verdict"] == "consistent"
    assert res["divergent"] == 0

    # 换 UA 的变体返回空 → 明确分歧
    def runner(cmd: str) -> str:
        if "Riddle-Adversarial-Check" in cmd:
            return ""
        return "uid=0(root) gid=0(root) groups=0(root)"

    res2 = run_adversarial_checks(poc, runner, vuln_type="RCE 命令执行", description="命令执行")
    assert res2["verdict"] == "divergent"
    assert res2["divergent"] >= 1
    assert "对抗式自检" in res2["summary"]

    # 空 PoC → 跳过
    res3 = run_adversarial_checks("", lambda cmd: "")
    assert res3["verdict"] == "skipped" and res3["checked"] == 0
