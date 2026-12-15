"""宿主工具安装器：白名单安装计划 + confirm 门控（pip / apt-get / brew）。

- 仅支持白名单内的工具/驱动；未知工具只返回手工安装提示；
- 安装属于系统环境变更，必须显式 ``confirm=True``；
- 安装后自动重新体检，返回最终 installed 状态与输出摘要。
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from typing import Any

_PIP_PACKAGES: dict[str, str] = {
    "py_pymysql": "pymysql",
    "py_psycopg2": "psycopg2-binary",
    "py_pymongo": "pymongo",
    "py_redis": "redis",
    "py_ldap3": "ldap3",
    "py_paramiko": "paramiko",
    "py_impacket": "impacket",
    "py_pwn": "pwntools",
    "py_docx": "python-docx",
    "py_playwright": "playwright",
}

_APT_PACKAGES: dict[str, str] = {
    "nmap": "nmap",
    "ffuf": "ffuf",
    "feroxbuster": "feroxbuster",
    "subfinder": "subfinder",
    "whatweb": "whatweb",
    "socat": "socat",
    "hydra": "hydra",
    "hashcat": "hashcat",
    "aircrack": "aircrack-ng",
    "snmpwalk": "snmp",
    "binwalk": "binwalk",
    "adb": "adb",
    "proxychains": "proxychains4",
    "jq": "jq",
}

_BREW_PACKAGES: dict[str, str] = {
    "nmap": "nmap",
    "ffuf": "ffuf",
    "feroxbuster": "feroxbuster",
    "subfinder": "subfinder",
    "whatweb": "whatweb",
    "socat": "socat",
    "hydra": "hydra",
    "hashcat": "hashcat",
    "aircrack": "aircrack-ng",
    "snmpwalk": "net-snmp",
    "binwalk": "binwalk",
    "proxychains": "proxychains-ng",
    "jq": "jq",
}

_MANUAL_HINTS: dict[str, str] = {
    "chisel": "下载官方 release 二进制至 PATH：https://github.com/jpillora/chisel/releases",
    "netexec": "pipx install netexec 或 pip install netexec",
    "certipy": "pip install certipy-ad",
    "evil_winrm": "gem install evil-winrm",
    "kerbrute": "下载官方 release 二进制：https://github.com/ropnop/kerbrute/releases",
    "bloodhound": "pip install bloodhound",
    "slither": "pip install slither-analyzer",
    "cast": "curl -L https://foundry.paradigm.xyz | bash && foundryup",
    "jadx": "下载 jadx release 或 brew install jadx",
    "apktool": "下载 apktool wrapper 或 brew install apktool",
    "frida": "pip install frida-tools",
    "rg": "apt-get install ripgrep 或 brew install ripgrep",
    "mysql_cli": "apt-get install default-mysql-client",
    "psql_cli": "apt-get install postgresql-client",
    "redis_cli": "apt-get install redis-tools",
}


def _os_kind() -> str:
    sysname = platform.system().lower()
    if sysname == "darwin":
        return "mac"
    if sysname.startswith("win"):
        return "windows"
    return "linux"


def _find_item(item_id: str, report: dict[str, Any] | None) -> dict[str, Any]:
    if report is None:
        from app.tools.toolchain_doctor import run_toolchain_doctor

        report = run_toolchain_doctor(force_refresh=True)
    for it in report.get("items") or []:
        if str(it.get("id") or "") == item_id:
            return it
    return {}


def install_plan(item_id: str, report: dict[str, Any] | None = None) -> dict[str, Any]:
    """返回某体检项的安装方案（不执行任何命令）。"""
    iid = str(item_id or "").strip()
    item = _find_item(iid, report)
    if not item:
        return {"ok": False, "item_id": iid, "error": f"未知体检项：{iid}"}
    if item.get("installed"):
        return {"ok": True, "item_id": iid, "installed": True, "method": "none", "hint": "已安装"}
    name = str(item.get("name") or iid)
    if iid in _PIP_PACKAGES:
        pkg = _PIP_PACKAGES[iid]
        return {
            "ok": True, "item_id": iid, "installed": False, "method": "pip", "package": pkg,
            "command": [sys.executable, "-m", "pip", "install", pkg],
            "hint": f"pip install {pkg}",
        }
    kind = _os_kind()
    if kind == "linux" and iid in _APT_PACKAGES:
        pkg = _APT_PACKAGES[iid]
        return {"ok": True, "item_id": iid, "installed": False, "method": "apt", "package": pkg,
                "command": ["apt-get", "install", "-y", pkg], "hint": f"sudo apt-get install -y {pkg}"}
    if kind == "mac" and iid in _BREW_PACKAGES:
        pkg = _BREW_PACKAGES[iid]
        return {"ok": True, "item_id": iid, "installed": False, "method": "brew", "package": pkg,
                "command": ["brew", "install", pkg], "hint": f"brew install {pkg}"}
    hint = _MANUAL_HINTS.get(iid, f"请参考 {name} 官方文档手动安装")
    return {"ok": True, "item_id": iid, "installed": False, "method": "manual", "hint": hint}


def install_tool(item_id: str, *, confirm: bool = False, timeout: int = 240) -> dict[str, Any]:
    """按白名单计划安装工具（需 confirm=True）；返回安装结果与最终体检状态。"""
    if not confirm:
        return {
            "ok": False,
            "approval_required": True,
            "error": "安装宿主工具会修改系统环境，必须显式 confirm=true 确认后执行",
        }
    plan = install_plan(item_id)
    if not plan.get("ok"):
        return {"ok": False, "error": plan.get("error") or "无效工具项"}
    if plan.get("installed"):
        return {"ok": True, "item_id": item_id, "already_installed": True}

    method = plan.get("method")
    if method == "manual":
        return {"ok": False, "item_id": item_id, "manual": True, "hint": plan.get("hint"), "error": "无自动安装方案，请按提示手动安装"}

    pkg = str(plan.get("package") or "")
    if method == "pip":
        idx = os.environ.get("RIDDLE_PIP_INDEX_URL", "https://pypi.tuna.tsinghua.edu.cn/simple").strip()
        cmd = [sys.executable, "-m", "pip", "install", "--quiet"]
        if idx:
            cmd += ["-i", idx]
        cmd.append(pkg)
    elif method == "apt":
        if _os_kind() != "linux" or not shutil.which("apt-get"):
            return {"ok": False, "item_id": item_id, "manual": True, "hint": "当前系统无 apt-get，请手动安装 " + pkg}
        try:
            is_root = os.geteuid() == 0  # type: ignore[attr-defined]
        except Exception:
            is_root = False
        if not is_root:
            return {"ok": False, "item_id": item_id, "manual": True, "hint": f"需要 root 权限：sudo apt-get install -y {pkg}"}
        cmd = ["apt-get", "install", "-y", pkg]
    elif method == "brew":
        if not shutil.which("brew"):
            return {"ok": False, "item_id": item_id, "manual": True, "hint": f"未找到 brew，请手动安装 {pkg}"}
        cmd = ["brew", "install", pkg]
    else:
        return {"ok": False, "item_id": item_id, "error": f"不支持的安装方式：{method}"}

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(30, int(timeout)))
        rc = int(proc.returncode)
        tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-800:]
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "item_id": item_id, "method": method, "package": pkg, "error": f"安装命令执行失败: {exc}"}

    report2 = None
    try:
        from app.tools.toolchain_doctor import run_toolchain_doctor

        report2 = run_toolchain_doctor(force_refresh=True)
    except Exception:
        report2 = None
    item_now = _find_item(item_id, report2) if report2 is not None else {}
    installed_now = bool(item_now.get("installed"))
    return {
        "ok": rc == 0 and (installed_now or report2 is None),
        "item_id": item_id, "method": method, "package": pkg,
        "returncode": rc, "installed": installed_now,
        "output_tail": tail,
    }
