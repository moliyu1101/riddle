"""Pure-stdlib Burp Suite Repeater (Light Theme) Server-Side Renderer & Packet Enricher.

Zero third-party dependencies. Uses only Python stdlib (html, hashlib, json, os,
pathlib, re, shutil, subprocess, tempfile, urllib.parse) and invokes the bundled/local
``chrome-headless-shell`` binary to render crisp PNG screenshots of each verification
step's complete HTTP Request/Response pair.
"""
from __future__ import annotations

import hashlib
import html as _html
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_DEFAULT_BODY_PREVIEW = 4000
_STATUS_LINE_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", re.I)
_REQ_LINE_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)\s+(\S+)\s+(HTTP/\d(?:\.\d)?)$", re.I)
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)


def split_http_message(raw: str, *, max_body_chars: int = _DEFAULT_BODY_PREVIEW) -> dict[str, Any]:
    """Split a raw HTTP request or response into start line, headers, and body preview."""
    text = str(raw or "").replace("\r\n", "\n")
    if not text.strip():
        return {
            "start_line": "",
            "headers": [],
            "body_preview": "",
            "body_len": 0,
            "body_truncated": False,
            "status_code": 0,
            "raw_preview": "",
        }
    if "\n\n" in text:
        head_part, body_part = text.split("\n\n", 1)
    else:
        head_part, body_part = text, ""

    lines = head_part.split("\n")
    start_line = lines[0].strip() if lines else ""
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
        elif ln.strip():
            headers.append(("", ln.strip()))

    status_code = 0
    m = _STATUS_LINE_RE.match(start_line)
    if m:
        status_code = int(m.group(1))

    body_len = len(body_part.encode("utf-8", errors="ignore"))
    truncated = len(body_part) > max_body_chars
    body_preview = body_part[:max_body_chars]
    if truncated:
        body_preview += f"\n\n... [正文共 {body_len} 字节，已截断预览前 {max_body_chars} 字符]"

    raw_preview = head_part + ("\n\n" + body_preview if body_part else "")
    return {
        "start_line": start_line,
        "headers": headers,
        "body_preview": body_preview,
        "body_len": body_len,
        "body_truncated": truncated,
        "status_code": status_code,
        "raw_preview": raw_preview,
    }


def format_http_packet_preview(
    raw_request: str,
    raw_response: str,
    *,
    max_body_chars: int = _DEFAULT_BODY_PREVIEW,
) -> dict[str, Any]:
    """Return structured preview data for one HTTP Request/Response verification step."""
    req = split_http_message(raw_request, max_body_chars=max_body_chars)
    resp = split_http_message(raw_response, max_body_chars=max_body_chars)
    return {
        "request": req,
        "response": resp,
        "status_code": resp["status_code"],
        "response_bytes": resp["body_len"],
        "has_request": bool(str(raw_request or "").strip()),
        "has_response": bool(str(raw_response or "").strip()),
    }


def _highlight_http_lines_html(raw: str, *, is_response: bool = False, max_body_chars: int = _DEFAULT_BODY_PREVIEW) -> str:
    """Render syntax-highlighted Burp Suite Light-Theme HTML lines with gutter numbers."""
    parsed = split_http_message(raw, max_body_chars=max_body_chars)
    if not parsed["start_line"] and not parsed["body_preview"]:
        return '<div class="ln"><span class="gn">1</span><span class="tx muted">（无数据包记录）</span></div>'

    out: list[str] = []
    line_no = 1

    # Start line
    sl = parsed["start_line"]
    if is_response:
        m = _STATUS_LINE_RE.match(sl)
        if m:
            code = int(m.group(1))
            cls = "st-2xx" if 200 <= code < 300 else "st-3xx" if 300 <= code < 400 else "st-4xx" if 400 <= code < 500 else "st-5xx"
            sl_html = f'<span class="{cls}">{_html.escape(sl)}</span>'
        else:
            sl_html = f'<span class="req-line">{_html.escape(sl)}</span>'
    else:
        rm = _REQ_LINE_RE.match(sl)
        if rm:
            sl_html = (
                f'<span class="method">{_html.escape(rm.group(1))}</span> '
                f'<span class="path">{_html.escape(rm.group(2))}</span> '
                f'<span class="proto">{_html.escape(rm.group(3))}</span>'
            )
        else:
            sl_html = f'<span class="req-line">{_html.escape(sl)}</span>'
    out.append(f'<div class="ln"><span class="gn">{line_no}</span><span class="tx">{sl_html}</span></div>')
    line_no += 1

    # Headers
    for k, v in parsed["headers"]:
        if k:
            row_html = f'<span class="hk">{_html.escape(k)}</span><span class="punct">: </span><span class="hv">{_html.escape(v)}</span>'
        else:
            row_html = _html.escape(v)
        out.append(f'<div class="ln"><span class="gn">{line_no}</span><span class="tx">{row_html}</span></div>')
        line_no += 1

    # Blank line + body preview
    if parsed["body_preview"]:
        out.append(f'<div class="ln"><span class="gn">{line_no}</span><span class="tx"></span></div>')
        line_no += 1
        body_lines = parsed["body_preview"].split("\n")
        max_lines = 120
        for bl in body_lines[:max_lines]:
            esc_bl = _html.escape(bl)
            if bl.lstrip().startswith('{"') or bl.lstrip().startswith('"'):
                esc_bl = re.sub(
                    r'(&quot;[^&]+&quot;)(\s*:)',
                    r'<span class="jk">\1</span>\2',
                    esc_bl,
                )
            out.append(f'<div class="ln"><span class="gn">{line_no}</span><span class="tx body-tx">{esc_bl}</span></div>')
            line_no += 1
        if len(body_lines) > max_lines:
            out.append(
                f'<div class="ln"><span class="gn">…</span><span class="tx muted">... 其余 {len(body_lines) - max_lines} 行已省略 ...</span></div>'
            )

    return "".join(out)


def _extract_target_label(target_url: str, raw_request: str) -> str:
    if target_url:
        try:
            u = urlparse(target_url if "://" in target_url else f"https://{target_url}")
            if u.hostname:
                port = u.port or (443 if u.scheme == "https" else 80)
                return f"{u.scheme.upper()}://{u.hostname}:{port}"
        except Exception:
            pass
    for line in str(raw_request or "").splitlines():
        if line.lower().startswith("host:"):
            return line.split(":", 1)[1].strip()
    return "Target"


def render_repeater_html(
    raw_request: str,
    raw_response: str,
    *,
    title: str = "",
    target_url: str = "",
    status_code: int = 0,
    elapsed_ms: int = 0,
    step_index: int = 1,
    max_body_chars: int = _DEFAULT_BODY_PREVIEW,
) -> str:
    """Render a crisp Burp Suite Repeater Light-Theme HTML document (zero external assets)."""
    preview = format_http_packet_preview(raw_request, raw_response, max_body_chars=max_body_chars)
    eff_status = int(status_code or preview["status_code"] or 0)
    resp_bytes = int(preview["response_bytes"] or 0)
    target_lbl = _extract_target_label(target_url, raw_request)
    req_lines_html = _highlight_http_lines_html(raw_request, is_response=False, max_body_chars=max_body_chars)
    resp_lines_html = _highlight_http_lines_html(raw_response, is_response=True, max_body_chars=max_body_chars)
    tab_title = _html.escape(f"{step_index}. {title[:36]}" if title else f"{step_index}")
    status_badge_cls = (
        "sb-2xx" if 200 <= eff_status < 300 else "sb-3xx" if 300 <= eff_status < 400 else "sb-4xx" if eff_status >= 400 else "sb-0"
    )
    status_text = f"{eff_status}" if eff_status else "—"
    elapsed_text = f"{elapsed_ms} millis" if elapsed_ms > 0 else "server-captured"

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>Burp Suite Repeater · Step {step_index}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
    background: #eceef1;
    color: #1f2328;
    font-size: 12px;
    padding: 0;
  }}
  .window {{
    display: flex;
    flex-direction: column;
    min-height: 100vh;
    background: #f5f6f8;
    border: 1px solid #d0d7de;
  }}
  .topbar {{
    display: flex;
    align-items: center;
    gap: 8px;
    background: #eceef1;
    border-bottom: 1px solid #cfd5dc;
    padding: 6px 12px;
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 6px;
    font-weight: 700;
    color: #32373d;
    font-size: 12px;
    margin-right: 8px;
  }}
  .brand-dot {{
    width: 10px;
    height: 10px;
    border-radius: 2px;
    background: #ff6633;
    display: inline-block;
  }}
  .tab {{
    padding: 4px 10px;
    border-radius: 4px 4px 0 0;
    font-size: 11px;
    color: #57606a;
    background: #e2e5ea;
    border: 1px solid #cfd5dc;
    border-bottom: none;
  }}
  .tab.active {{
    background: #ffffff;
    color: #1f2328;
    font-weight: 600;
    border-top: 2px solid #ff6633;
  }}
  .toolbar {{
    display: flex;
    align-items: center;
    gap: 8px;
    background: #f6f7f9;
    border-bottom: 1px solid #d6dbe0;
    padding: 6px 12px;
  }}
  .btn-send {{
    background: #ff6633;
    color: #ffffff;
    font-weight: 600;
    font-size: 11px;
    padding: 4px 14px;
    border-radius: 3px;
    border: 1px solid #e05525;
  }}
  .btn-ghost {{
    background: #ffffff;
    color: #424a53;
    font-size: 11px;
    padding: 3px 9px;
    border-radius: 3px;
    border: 1px solid #cfd5dc;
  }}
  .target-pill {{
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 6px;
    background: #ffffff;
    border: 1px solid #cfd5dc;
    border-radius: 3px;
    padding: 3px 10px;
    font-family: "Consolas", "JetBrains Mono", "Cascadia Code", monospace;
    font-size: 11px;
    color: #24292f;
  }}
  .panes {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
    padding: 6px;
    flex: 1;
    min-height: 0;
  }}
  .pane {{
    display: flex;
    flex-direction: column;
    background: #ffffff;
    border: 1px solid #cfd5dc;
    border-radius: 3px;
    overflow: hidden;
  }}
  .pane-head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: #f3f4f6;
    border-bottom: 1px solid #d6dbe0;
    padding: 5px 10px;
    font-size: 11px;
    font-weight: 600;
    color: #24292f;
  }}
  .subtabs {{
    display: flex;
    gap: 4px;
    font-weight: 500;
    font-size: 10px;
  }}
  .subtab {{
    padding: 2px 7px;
    border-radius: 2px;
    color: #57606a;
  }}
  .subtab.on {{
    background: #ffffff;
    color: #ff6633;
    border: 1px solid #d6dbe0;
    font-weight: 600;
  }}
  .code-area {{
    flex: 1;
    overflow: hidden;
    background: #ffffff;
    font-family: "Consolas", "JetBrains Mono", "Cascadia Code", "Courier New", monospace;
    font-size: 11.5px;
    line-height: 1.55;
    padding: 4px 0;
  }}
  .ln {{
    display: flex;
    align-items: flex-start;
    padding-right: 10px;
    white-space: pre-wrap;
    word-break: break-all;
  }}
  .ln:hover {{ background: #fff7f3; }}
  .gn {{
    width: 34px;
    min-width: 34px;
    padding-right: 8px;
    text-align: right;
    color: #8c959f;
    background: #f8fafc;
    border-right: 1px solid #eaeef2;
    user-select: none;
    margin-right: 8px;
    font-size: 10.5px;
  }}
  .tx {{ flex: 1; color: #24292f; }}
  .method {{ color: #c4410c; font-weight: 700; }}
  .path {{ color: #0969da; font-weight: 600; }}
  .proto {{ color: #57606a; }}
  .req-line {{ color: #0969da; font-weight: 600; }}
  .hk {{ color: #0550ae; font-weight: 600; }}
  .hv {{ color: #24292f; }}
  .punct {{ color: #6e7781; }}
  .jk {{ color: #8250df; }}
  .body-tx {{ color: #1f2328; }}
  .muted {{ color: #8c959f; font-style: italic; }}
  .st-2xx {{ color: #1a7f37; font-weight: 700; }}
  .st-3xx {{ color: #9a6700; font-weight: 700; }}
  .st-4xx {{ color: #cf222e; font-weight: 700; }}
  .st-5xx {{ color: #a40e26; font-weight: 700; }}
  .statusbar {{
    display: flex;
    align-items: center;
    gap: 14px;
    background: #eceef1;
    border-top: 1px solid #cfd5dc;
    padding: 4px 12px;
    font-size: 11px;
    color: #57606a;
  }}
  .sb-badge {{
    padding: 1px 6px;
    border-radius: 3px;
    font-weight: 700;
    font-family: "Consolas", monospace;
    font-size: 10.5px;
  }}
  .sb-2xx {{ background: #dafbe1; color: #1a7f37; }}
  .sb-3xx {{ background: #fff8c5; color: #9a6700; }}
  .sb-4xx {{ background: #ffebe9; color: #cf222e; }}
  .sb-0 {{ background: #e2e5ea; color: #57606a; }}
  .sb-right {{ margin-left: auto; color: #6e7781; font-size: 10.5px; }}
</style>
</head>
<body>
<div class="window">
  <div class="topbar">
    <div class="brand"><span class="brand-dot"></span>Burp Suite Repeater</div>
    <div class="tab active">{tab_title}</div>
    <div class="tab">Riddle Evidence Capture</div>
  </div>
  <div class="toolbar">
    <span class="btn-send">Send</span>
    <span class="btn-ghost">Cancel</span>
    <span class="btn-ghost">&lt;</span>
    <span class="btn-ghost">&gt;</span>
    <span class="target-pill">Target: {_html.escape(target_lbl)}</span>
  </div>
  <div class="panes">
    <div class="pane">
      <div class="pane-head">
        <span>Request</span>
        <div class="subtabs"><span class="subtab">Pretty</span><span class="subtab on">Raw</span><span class="subtab">Hex</span></div>
      </div>
      <div class="code-area">{req_lines_html}</div>
    </div>
    <div class="pane">
      <div class="pane-head">
        <span>Response</span>
        <div class="subtabs"><span class="subtab">Pretty</span><span class="subtab on">Raw</span><span class="subtab">Render</span></div>
      </div>
      <div class="code-area">{resp_lines_html}</div>
    </div>
  </div>
  <div class="statusbar">
    <span>HTTP Status: <span class="sb-badge {status_badge_cls}">{status_text}</span></span>
    <span>Bytes: <strong>{resp_bytes}</strong></span>
    <span>Time: <strong>{elapsed_text}</strong></span>
    <span class="sb-right">Light Theme · Rendered server-side via chrome-headless-shell</span>
  </div>
</div>
</body>
</html>"""


def find_chrome_headless_shell() -> str | None:
    """Locate bundled or locally installed ``chrome-headless-shell`` binary (stdlib only)."""
    env_bin = os.environ.get("RIDDLE_CHROME_HEADLESS_SHELL", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin

    repo_root = Path(__file__).resolve().parents[2]
    search_roots: list[Path] = []
    playwright_roots: list[Path] = []

    pw_env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if pw_env:
        pw_path = Path(pw_env)
        search_roots.append(pw_path)
        playwright_roots.append(pw_path)
    opt_pw = Path("/opt/ms-playwright")
    if opt_pw not in search_roots:
        search_roots.append(opt_pw)
        playwright_roots.append(opt_pw)

    search_roots.extend([
        repo_root / "bin",
        repo_root / "vendor",
    ])
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        p = Path(local_app) / "ms-playwright"
        search_roots.append(p)
        playwright_roots.append(p)
    home = Path.home()
    for p in (home / ".cache" / "ms-playwright", home / "Library" / "Caches" / "ms-playwright"):
        search_roots.append(p)
        playwright_roots.append(p)

    candidates: list[Path] = []
    for root in search_roots:
        if not root.exists():
            continue
        for pat in ("**/chrome-headless-shell.exe", "**/chrome-headless-shell"):
            try:
                candidates.extend(p for p in root.glob(pat) if p.is_file())
            except Exception:
                continue

    if not candidates:
        for root in playwright_roots:
            if not root.exists():
                continue
            for pat in ("**/chrome.exe", "**/chrome"):
                try:
                    candidates.extend(p for p in root.glob(pat) if p.is_file())
                except Exception:
                    continue

    if candidates:
        # Prefer highest version directory (e.g. chromium_headless_shell-1234 over 1208)
        candidates.sort(key=lambda p: str(p), reverse=True)
        return str(candidates[0])

    for name in ("chrome-headless-shell", "chrome-headless-shell.exe", "chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


_LAST_RENDER_ERROR = ""


def render_repeater_png(
    raw_request: str,
    raw_response: str,
    *,
    output_path: Path | None = None,
    width: int = 1380,
    height: int = 780,
    timeout: float = 35.0,
    **html_kwargs: Any,
) -> bytes | None:
    """Render a Burp Suite Repeater Light-Theme PNG screenshot via ``chrome-headless-shell`` or Chrome/Chromium."""
    global _LAST_RENDER_ERROR
    _LAST_RENDER_ERROR = ""
    exe = find_chrome_headless_shell()
    if not exe:
        _LAST_RENDER_ERROR = "no_chrome_binary"
        return None
    html_doc = render_repeater_html(raw_request, raw_response, **html_kwargs)
    is_shell = "headless-shell" in Path(exe).name.lower() or "headless_shell" in Path(exe).name.lower()
    flag_attempts = ["--headless", "--headless=new"] if is_shell else ["--headless=new", "--headless"]
    with tempfile.TemporaryDirectory(prefix="riddle_rep_") as tmpdir:
        html_file = Path(tmpdir) / "repeater.html"
        png_file = Path(tmpdir) / "repeater.png"
        profile_dir = Path(tmpdir) / "chrome_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        html_file.write_text(html_doc, encoding="utf-8")
        html_uri = html_file.resolve().as_uri()
        for hl_flag in flag_attempts:
            if png_file.exists():
                try:
                    png_file.unlink()
                except Exception:
                    pass
            cmd = [
                exe,
                hl_flag,
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-crash-reporter",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-default-apps",
                "--mute-audio",
                f"--user-data-dir={profile_dir}",
                "--hide-scrollbars",
                f"--window-size={int(width)},{int(height)}",
                f"--screenshot={png_file}",
                html_uri,
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=float(timeout),
                    check=False,
                )
                if png_file.is_file():
                    data = png_file.read_bytes()
                    if len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n":
                        if output_path is not None:
                            output_path.parent.mkdir(parents=True, exist_ok=True)
                            output_path.write_bytes(data)
                        return data
                err_txt = (proc.stderr or b"").decode("utf-8", errors="ignore").strip()[:500]
                _LAST_RENDER_ERROR = f"rc={proc.returncode} flag={hl_flag} stderr={err_txt}"
            except Exception as exc:
                _LAST_RENDER_ERROR = f"flag={hl_flag} exc={type(exc).__name__}: {exc}"
        return None


def _load_trail_http_entries(work_dir: Path | None) -> list[dict[str, Any]]:
    if work_dir is None:
        return []
    trail_file = Path(work_dir) / "evidence_trail.jsonl"
    if not trail_file.is_file():
        return []
    entries: list[dict[str, Any]] = []
    try:
        for line in trail_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if isinstance(rec, dict) and rec.get("kind") == "http_request":
                entries.append(rec)
    except Exception:
        return []
    return entries


def _build_raw_response_from_trail(rec: dict[str, Any]) -> str:
    status = rec.get("status")
    lines = [f"HTTP/1.1 {status}" if status else "HTTP/1.1 200"]
    raw_hdrs = rec.get("response_headers")
    hdrs: dict[str, Any] = {}
    if isinstance(raw_hdrs, dict):
        hdrs = raw_hdrs
    elif isinstance(raw_hdrs, str) and raw_hdrs.strip():
        try:
            parsed = json.loads(raw_hdrs)
            if isinstance(parsed, dict):
                hdrs = parsed
        except Exception:
            pass
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    body = str(rec.get("body") or "")
    return "\n".join(lines) + ("\n\n" + body if body else "")


def enrich_steps_with_http_and_screenshots(
    finding: Any,
    steps: list[dict[str, Any]],
    *,
    work_dir: Path | None = None,
    render_png: bool = True,
    max_body_chars: int = _DEFAULT_BODY_PREVIEW,
) -> list[dict[str, Any]]:
    """Attach full HTTP request/response previews & server-rendered Repeater PNGs to every step."""
    trail_entries = _load_trail_http_entries(work_dir)
    f_raw_req = str(getattr(finding, "raw_request", None) or getattr(finding, "poc_http", None) or (finding.get("raw_request") if isinstance(finding, dict) else "") or "")
    f_raw_resp = str(getattr(finding, "raw_response", None) or (finding.get("raw_response") if isinstance(finding, dict) else "") or "")
    f_target = str(getattr(finding, "target_url", None) or (finding.get("target_url") if isinstance(finding, dict) else "") or "")
    f_id = str(getattr(finding, "id", None) or (finding.get("id") if isinstance(finding, dict) else "") or "")

    out: list[dict[str, Any]] = []
    for idx, st in enumerate(steps or [], 1):
        row = dict(st) if isinstance(st, dict) else {"desc": str(st), "poc": "", "poc_http": ""}
        req_text = str(row.get("raw_request") or row.get("poc_http") or "").strip()
        resp_text = str(row.get("raw_response") or "").strip()

        # Try matching evidence_trail.jsonl by URL mentioned in step desc/poc
        if (not req_text or not resp_text) and trail_entries:
            hint_blob = f"{row.get('desc', '')} {row.get('poc', '')} {row.get('poc_http', '')}"
            urls = _URL_RE.findall(hint_blob)
            matched: dict[str, Any] | None = None
            for u in urls:
                for rec in trail_entries:
                    if u in str(rec.get("url") or ""):
                        matched = rec
                        break
                if matched:
                    break
            if matched is None and idx - 1 < len(trail_entries):
                matched = trail_entries[idx - 1]
            if matched is not None:
                if not req_text:
                    req_text = str(matched.get("request") or "").strip()
                if not resp_text:
                    resp_text = _build_raw_response_from_trail(matched).strip()

        # Fallback to finding-level raw request/response
        if not req_text:
            req_text = f_raw_req.strip()
        if not resp_text:
            resp_text = f_raw_resp.strip()

        preview = format_http_packet_preview(req_text, resp_text, max_body_chars=max_body_chars)
        row["raw_request"] = req_text
        row["raw_response"] = resp_text
        row["http_status"] = int(row.get("http_status") or preview["status_code"] or 0)
        row["http_preview"] = preview

        png_bytes: bytes | None = None
        shot_ref = str(row.get("repeater_screenshot_ref") or "").strip()
        if req_text or resp_text:
            digest = hashlib.sha256(f"{req_text}|{resp_text}".encode("utf-8", errors="ignore")).hexdigest()[:8]
            rel_ref = shot_ref or f"evidence/screenshots/repeater_step_{idx}_{digest}.png"
            target_file = (Path(work_dir) / rel_ref) if work_dir is not None else None
            if target_file is not None and target_file.is_file():
                try:
                    cached = target_file.read_bytes()
                    if len(cached) >= 24 and cached[:8] == b"\x89PNG\r\n\x1a\n":
                        png_bytes = cached
                        shot_ref = rel_ref
                except Exception:
                    pass
            if png_bytes is None and render_png:
                png_bytes = render_repeater_png(
                    req_text,
                    resp_text,
                    output_path=target_file,
                    title=str(row.get("desc") or "")[:40],
                    target_url=f_target,
                    status_code=row["http_status"],
                    step_index=idx,
                    max_body_chars=max_body_chars,
                )
                if png_bytes is not None and target_file is not None:
                    shot_ref = rel_ref
        row["repeater_screenshot_ref"] = shot_ref
        if f_id:
            row["repeater_screenshot_url"] = f"/api/findings/{f_id}/steps/{idx}/repeater?format=png"
            row["repeater_html_url"] = f"/api/findings/{f_id}/steps/{idx}/repeater?format=html"
        if png_bytes is not None:
            row["_repeater_png_bytes"] = png_bytes
        out.append(row)
    return out
