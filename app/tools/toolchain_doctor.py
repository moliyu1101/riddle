"""宿主安全评估工具链与运行环境体检引擎（Toolchain Doctor）。

零副作用检测当前宿主机已安装的命令行工具、数据库诊断客户端、前端/移动端解包组件与 Python 核心运行库，
返回真实可执行文件路径、版本号摘要与分类就绪率，供控制台直观查看宿主机能力完备度。
"""
from __future__ import annotations

import importlib.metadata
import importlib.util
import shutil
import subprocess
import time
from typing import Any

_CACHE_TTL = 60.0
_LAST_REPORT: tuple[float, dict[str, Any]] | None = None

# (id, display_name, category, binaries_to_try, version_flag, purpose)
_CLI_CHECKS: tuple[tuple[str, str, str, tuple[str, ...], str, str], ...] = (
    ("curl", "curl", "HTTP 与协议交互", ("curl.exe", "curl"), "--version", "原始 HTTP 请求构造与复现命令验证"),
    ("httpx_cli", "httpx (PD)", "HTTP 与协议交互", ("httpx",), "-version", "批量存活探测与技术栈指纹识别"),
    ("nuclei", "nuclei", "HTTP 与协议交互", ("nuclei",), "-version", "基于 YAML 模板的已知 CVE 定向核验"),
    ("ffuf", "ffuf", "资产与路径测绘", ("ffuf",), "-V", "高并发 Web 路径与参数枚举"),
    ("feroxbuster", "feroxbuster", "资产与路径测绘", ("feroxbuster",), "--version", "递归目录发现"),
    ("subfinder", "subfinder", "资产与路径测绘", ("subfinder",), "-version", "被动子域名收集"),
    ("nmap", "nmap", "资产与路径测绘", ("nmap",), "--version", "授权端口与服务指纹识别"),
    ("dig", "dig / nslookup", "资产与路径测绘", ("dig", "nslookup"), "-v", "DNS 记录解析与区域配置核查"),
    ("whatweb", "whatweb", "HTTP 与协议交互", ("whatweb",), "--version", "Web CMS 与中间件识别"),
    ("sqlmap", "sqlmap", "专项安全核验", ("sqlmap",), "--version", "受控注入参数验证辅助"),
    ("node", "Node.js", "前端与移动包审计", ("node",), "--version", "前端 AST、SourceMap 与加签脚本运行"),
    ("npm", "npm", "前端与移动包审计", ("npm",), "--version", "前端生态依赖分析"),
    ("jadx", "jadx", "前端与移动包审计", ("jadx",), "--version", "Android APK 反编译与接口提取"),
    ("apktool", "apktool", "前端与移动包审计", ("apktool",), "-version", "移动端资源与清单解包"),
    ("git", "git", "基础与源码审计", ("git",), "--version", "源码仓库挂载与版本差异对比"),
    ("rg", "ripgrep (rg)", "基础与源码审计", ("rg",), "--version", "高速白盒源码汇点检索"),
    ("redis_cli", "redis-cli", "中间件诊断客户端", ("redis-cli",), "--version", "Redis 鉴权配置核验"),
    ("mysql_cli", "mysql", "中间件诊断客户端", ("mysql",), "--version", "MySQL 协议连通核验"),
    ("psql_cli", "psql", "中间件诊断客户端", ("psql",), "--version", "PostgreSQL 协议连通核验"),
    ("socat", "socat", "红队与后渗透", ("socat",), "-V", "端口转发与隧道中继"),
    ("chisel", "chisel", "红队与后渗透", ("chisel",), "--version", "HTTP 隧道与 SOCKS 代理"),
    ("proxychains", "proxychains", "红队与后渗透", ("proxychains4", "proxychains", "proxychains-ng"), "--version", "经代理链执行工具"),
    ("hydra", "hydra", "红队与后渗透", ("hydra",), "--version", "授权口令强度核验"),
    ("hashcat", "hashcat", "红队与后渗透", ("hashcat",), "--version", "离线哈希强度核验"),
    ("netexec", "netexec (nxc)", "红队与后渗透", ("nxc", "netexec"), "--version", "SMB/LDAP/WinRM 域内枚举"),
    ("evil_winrm", "evil-winrm", "红队与后渗透", ("evil-winrm",), "--version", "WinRM 远程会话"),
    ("certipy", "certipy", "红队与后渗透", ("certipy", "certipy-ad"), "--version", "ADCS 证书服务枚举"),
    ("kerbrute", "kerbrute", "红队与后渗透", ("kerbrute",), "version", "Kerberos 用户枚举"),
    ("bloodhound", "bloodhound-python", "红队与后渗透", ("bloodhound-python",), "--version", "域内 ACL 关系采集"),
    ("aircrack", "aircrack-ng", "红队与后渗透", ("aircrack-ng",), "--help", "授权无线安全评估"),
    ("snmpwalk", "snmpwalk", "红队与后渗透", ("snmpwalk",), "--version", "SNMP 只读信息枚举"),
    ("mosquitto_sub", "mosquitto_sub", "红队与后渗透", ("mosquitto_sub",), "--help", "MQTT 只读主题订阅核验"),
    ("binwalk", "binwalk", "红队与后渗透", ("binwalk",), "--help", "固件镜像提取与识别"),
    ("adb", "adb", "红队与后渗透", ("adb",), "version", "Android 设备调试桥"),
    ("frida", "frida", "红队与后渗透", ("frida",), "--version", "移动端动态插桩"),
    ("slither", "slither", "红队与后渗透", ("slither",), "--version", "智能合约静态分析"),
    ("cast", "cast (foundry)", "红队与后渗透", ("cast",), "--version", "链上只读查询与解码"),
)

_PY_CHECKS: tuple[tuple[str, str, str], ...] = (
    ("httpx", "httpx (Python)", "原生持久连接池、多角色会话与代理轮换引擎"),
    ("playwright", "playwright", "无头浏览器 DOM 渲染、CAS/SSO 登录与截图取证"),
    ("docx", "python-docx", "企业级公文 Word 交付报告生成"),
    ("sqlalchemy", "SQLAlchemy", "双图资产真值库与探索意图状态机持久化"),
    ("cryptography", "cryptography", "TLS 证书解析与加密凭据处理"),
    ("pymysql", "pymysql（可选）", "MySQL 认证态只读枚举客户端"),
    ("psycopg2", "psycopg2（可选）", "PostgreSQL 认证态只读枚举客户端"),
    ("pymongo", "pymongo（可选）", "MongoDB 认证态只读枚举客户端"),
    ("redis", "redis（可选）", "Redis 认证态 INFO/SCAN/GET 枚举"),
    ("ldap3", "ldap3（可选）", "LDAP 绑定与目录对象抽样"),
    ("paramiko", "paramiko（可选）", "SSH 登录与命令执行"),
    ("impacket", "impacket（可选）", "AD/Kerberos/SMB 协议工具库"),
    ("pwn", "pwntools（可选）", "二进制利用脚本辅助"),
)


def _probe_version(bin_path: str, flag: str) -> str:
    if not flag or bin_path.lower().endswith("nslookup.exe"):
        return "installed"
    try:
        proc = subprocess.run(
            [bin_path, flag],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.5,
            check=False,
        )
        first_line = next((ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()), "")
        return first_line[:90] or "installed"
    except Exception:
        return "installed"


def run_toolchain_doctor(*, force_refresh: bool = False) -> dict[str, Any]:
    """执行宿主机工具链与运行库健康体检。"""
    global _LAST_REPORT
    now = time.monotonic()
    if not force_refresh and _LAST_REPORT is not None and (now - _LAST_REPORT[0]) < _CACHE_TTL:
        return _LAST_REPORT[1]

    items: list[dict[str, Any]] = []
    by_category: dict[str, dict[str, int]] = {}

    for item_id, name, category, candidates, ver_flag, purpose in _CLI_CHECKS:
        resolved = ""
        for cand in candidates:
            found = shutil.which(cand)
            if found:
                resolved = found
                break
        installed = bool(resolved)
        ver = _probe_version(resolved, ver_flag) if installed else ""
        items.append({
            "id": item_id,
            "name": name,
            "kind": "cli",
            "category": category,
            "installed": installed,
            "path": resolved,
            "version": ver,
            "purpose": purpose,
        })
        cat_stat = by_category.setdefault(category, {"total": 0, "installed": 0})
        cat_stat["total"] += 1
        if installed:
            cat_stat["installed"] += 1

    py_cat = "Python 核心引擎库"
    for mod_name, disp_name, purpose in _PY_CHECKS:
        spec = importlib.util.find_spec(mod_name)
        installed = spec is not None
        ver = ""
        if installed:
            pkg_lookup = "python-docx" if mod_name == "docx" else mod_name
            try:
                ver = importlib.metadata.version(pkg_lookup)
            except Exception:
                ver = "installed"
        items.append({
            "id": f"py_{mod_name}",
            "name": disp_name,
            "kind": "python_pkg",
            "category": py_cat,
            "installed": installed,
            "path": getattr(spec, "origin", "") or "" if spec else "",
            "version": ver,
            "purpose": purpose,
        })
        cat_stat = by_category.setdefault(py_cat, {"total": 0, "installed": 0})
        cat_stat["total"] += 1
        if installed:
            cat_stat["installed"] += 1

    installed_total = sum(1 for x in items if x["installed"])
    report = {
        "ok": True,
        "total": len(items),
        "installed_count": installed_total,
        "missing_count": len(items) - installed_total,
        "readiness_ratio": round(installed_total / max(1, len(items)), 4),
        "categories": [
            {"category": k, "installed": v["installed"], "total": v["total"]}
            for k, v in by_category.items()
        ],
        "items": items,
    }
    _LAST_REPORT = (now, report)
    return report
