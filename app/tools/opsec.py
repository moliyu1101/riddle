"""OPSEC 痕迹治理：子进程凭据剥离、统一 UA 身份、收尾清理清单。

- 子进程（run_shell / 后台 job）默认不再继承宿主密钥类环境变量（RIDDLE_*、各类 API Key/Token/Cookie 等）；
- HTTP 请求缺省注入统一 UA（可由 Program Profile `opsec_ua` 或 `RIDDLE_OPSEC_UA` 覆写）；
- 提供收尾清理清单，便于红队任务结束前核对监听/作业/临时文件/账号的清理。
"""
from __future__ import annotations

import os
import re
from typing import Any

_SENSITIVE_RE = re.compile(
    r"(?:RIDDLE_|FUSION_|OPENAI|ANTHROPIC|DEEPSEEK|LLM_|AWS_|AZURE_|GOOGLE_|GCP_|GCLOUD|"
    r"GITHUB_TOKEN|GH_TOKEN|NVD_API_KEY|API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|"
    r"COOKIE|CREDENTIAL|PRIVATE_KEY)",
    re.I,
)
_SAFE_KEYS = frozenset({
    "PATH", "HOME", "USER", "USERNAME", "USERPROFILE", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TERM",
    "TMP", "TEMP", "TMPDIR", "WINDIR", "SYSTEMROOT", "COMSPEC", "PATHEXT", "OS", "PWD", "OLDPWD",
    "PLAYWRIGHT_BROWSERS_PATH", "WORKER_WORK_ROOT", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHONPATH",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
})
_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
_UA_INJECTED = False


def is_sensitive_key(key: str) -> bool:
    k = str(key or "")
    up = k.upper()
    if up in _SAFE_KEYS:
        return False
    return bool(_SENSITIVE_RE.search(k))


def _proxy_has_creds(val: str) -> bool:
    return "@" in (val or "")


def sanitized_subprocess_env(profile: dict[str, Any] | None = None, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """构造剥离凭据后的子进程环境变量（保留系统可运行必需变量与无凭据代理）。"""
    prof = profile if isinstance(profile, dict) else {}
    source = dict(base_env if base_env is not None else os.environ)
    out: dict[str, str] = {}
    for k, v in source.items():
        if is_sensitive_key(k):
            continue
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy") and _proxy_has_creds(str(v)):
            continue
        out[k] = str(v)
    extra = prof.get("opsec_env") if isinstance(prof.get("opsec_env"), dict) else {}
    for k, v in (extra or {}).items():
        kk = str(k)
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", kk) and not is_sensitive_key(kk):
            out[kk] = str(v)[:400]
    return out


def resolve_default_ua(profile: dict[str, Any] | None = None) -> str:
    prof = profile if isinstance(profile, dict) else {}
    ua = str(prof.get("opsec_ua") or os.environ.get("RIDDLE_OPSEC_UA") or "").strip()
    return ua[:300] or _DEFAULT_UA


def ensure_ua_header(headers: dict[str, str] | None, profile: dict[str, Any] | None = None) -> dict[str, str]:
    """若调用方未显式携带 User-Agent，则注入任务统一 UA（不覆盖显式 UA）。"""
    out = dict(headers or {})
    if not any(str(k).lower() == "user-agent" for k in out):
        out["User-Agent"] = resolve_default_ua(profile)
    return out


def opsec_policy(profile: dict[str, Any] | None = None) -> dict[str, Any]:
    """返回当前 OPSEC 策略摘要（用于设置页/API 展示，不回显任何敏感值）。"""
    prof = profile if isinstance(profile, dict) else {}
    stripped = sorted(k for k in os.environ if is_sensitive_key(k))
    return {
        "ua": resolve_default_ua(prof),
        "strip_env": True,
        "stripped_env_count": len(stripped),
        "stripped_env_keys": stripped[:40],
        "proxy_with_credentials_dropped": True,
        "cleanup_checklist": [
            "停止所有回连监听与 OOB/SSH 隧道（/api/p4/c2/listener/status 确认无 online 会话）",
            "停止后台 job 与子进程（job_status / job_stop）",
            "删除工作区临时脚本、上传样本与临时文件",
            "撤销测试创建的账号、密钥、计划任务或持久化项",
            "在报告附录记录清理命令与清理后的验证输出",
        ],
    }


def cleanup_checklist(*, task_id: str = "", work_dir: str = "") -> dict[str, Any]:
    """生成任务收尾清理清单（含工作区临时文件计数提示）。"""
    from pathlib import Path

    temp_files: list[str] = []
    if work_dir:
        try:
            root = Path(work_dir)
            if root.is_dir():
                for p in list(root.rglob("*"))[:2000]:
                    if p.is_file() and p.suffix.lower() in (".tmp", ".temp", ".bak", ".py", ".sh", ".bat", ".ps1"):
                        temp_files.append(p.name)
                        if len(temp_files) >= 30:
                            break
        except Exception:
            temp_files = []
    return {
        "task_id": task_id,
        "work_dir": work_dir,
        "candidate_temp_files": temp_files,
        "checklist": opsec_policy()["cleanup_checklist"],
    }
