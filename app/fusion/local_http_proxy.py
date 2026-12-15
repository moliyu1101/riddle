"""子进程本地透明 HTTP 记录代理（Subprocess Traffic Recording Proxy）。

解决问题：
当智能体通过 `run_shell` 或异步后台作业调用 `curl / python / 扫描器` 发送 HTTP 请求时，
通过向子进程注入 `HTTP_PROXY=http://127.0.0.1:<port>`，使外部二进制发出的 HTTP 流量自动经过本代理：
1. 强制执行 `assert_safe_outbound_url`（阻断 SSRF 内网探测）与任务级 `Program Profile` 合规护栏；
2. 逐包捕获完整请求头、响应状态码、响应体摘要与耗时，实时落库至 `FusionTraffic` 实证流量库；
3. 自动运行 `scan_passive_sensitive` 被动检测手机号、身份证、云 AK/SK、私钥泄露。
"""
from __future__ import annotations

import logging
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

import httpx

from app.fusion.traffic_ledger import encode_exchange, persist_traffic_row_sync
from app.tools.netguard import assert_safe_outbound_url
from app.tools.program_profile import enforce_http_profile

logger = logging.getLogger("riddle.subproc_proxy")

_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
})


class SubprocessRecordingProxy:
    """按需启动的本地线程级 HTTP 抓包与合规守卫转发代理（仅监听 127.0.0.1）。"""

    def __init__(
        self,
        *,
        task_id: str = "",
        program_profile: dict[str, Any] | None = None,
        db_path: str | None = None,
        allow_loopback_for_test: bool = False,
    ) -> None:
        self.task_id = task_id
        self.program_profile = dict(program_profile or {})
        self.db_path = db_path
        self.allow_loopback_for_test = allow_loopback_for_test
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.proxy_url: str = ""
        self.captured_count: int = 0
        self.passive_alerts: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def start(self) -> str:
        if self._httpd is not None:
            return self.proxy_url

        outer = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _handle_forward(self) -> None:
                t0 = time.perf_counter()
                target_url = self.path
                if not target_url.startswith(("http://", "https://")):
                    host_hdr = (self.headers.get("Host") or "").strip()
                    if not host_hdr:
                        self._reply_error(400, "Missing target URL or Host header")
                        return
                    target_url = f"http://{host_hdr}{target_url if target_url.startswith('/') else '/' + target_url}"

                # 1. SSRF 守卫与 Program Profile 硬护栏校验
                try:
                    if not outer.allow_loopback_for_test:
                        target_url = assert_safe_outbound_url(target_url)
                except Exception as exc:
                    self._reply_error(403, f"Subprocess Proxy NetGuard Blocked: {exc}")
                    return

                allowed, block_reason, extra_hdrs = enforce_http_profile(
                    outer.program_profile,
                    task_id=outer.task_id,
                    method=self.command,
                    url=target_url,
                )
                if not allowed:
                    self._reply_error(429 if "限速" in block_reason else 403, block_reason)
                    return

                content_len = int(self.headers.get("Content-Length") or 0)
                req_body = self.rfile.read(min(content_len, 2 * 1024 * 1024)) if content_len > 0 else b""

                fwd_headers: dict[str, str] = {}
                for k, v in self.headers.items():
                    if k.lower() not in _HOP_BY_HOP_HEADERS and k.lower() != "host":
                        fwd_headers[k] = v
                fwd_headers.update(extra_hdrs)

                try:
                    with httpx.Client(timeout=18.0, follow_redirects=False, verify=False) as client:
                        upstream = client.request(
                            self.command,
                            target_url,
                            headers=fwd_headers,
                            content=req_body if req_body else None,
                        )
                except Exception as exc:
                    self._reply_error(502, f"Upstream request failed: {exc}")
                    return

                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                resp_bytes = upstream.content or b""
                resp_text = resp_bytes[:64_000].decode("utf-8", errors="replace")

                # 2. 被动敏感扫描 + 实证流量库实时落盘
                parsed_u = urlparse(target_url)
                raw_req_head = (
                    f"{self.command} {parsed_u.path or '/'} HTTP/1.1\r\n"
                    + "\r\n".join(f"{k}: {v}" for k, v in fwd_headers.items())
                    + ("\r\n\r\n" + req_body[:2000].decode("utf-8", errors="replace") if req_body else "")
                )
                raw_resp_head = (
                    f"HTTP/1.1 {upstream.status_code}\r\n"
                    + "\r\n".join(f"{k}: {v}" for k, v in upstream.headers.items())
                )
                encoded = encode_exchange(
                    {
                        "ok": 200 <= upstream.status_code < 400,
                        "status_code": upstream.status_code,
                        "url": target_url,
                        "raw_request": raw_req_head,
                        "raw_response": raw_resp_head,
                        "response_headers": dict(upstream.headers),
                        "body": resp_text[:8000],
                    },
                    target_url,
                    self.command,
                    parsed_u.hostname or "",
                )
                alerts = encoded.get("passive_alerts") or []
                try:
                    persist_traffic_row_sync(outer.task_id or "subprocess", encoded, db_path=outer.db_path)
                except Exception:
                    logger.debug("persist subprocess traffic skipped", exc_info=True)

                with outer._lock:
                    outer.captured_count += 1
                    for al in alerts:
                        if len(outer.passive_alerts) < 30:
                            outer.passive_alerts.append(al)

                # 3. 回传上游响应给子进程
                self.send_response(upstream.status_code)
                for hk, hv in upstream.headers.items():
                    if hk.lower() not in _HOP_BY_HOP_HEADERS and hk.lower() != "content-length":
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                if self.command != "HEAD" and resp_bytes:
                    self.wfile.write(resp_bytes)

            def _reply_error(self, code: int, msg: str) -> None:
                data = msg.encode("utf-8", errors="replace")
                self.send_response(code)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = _handle_forward
            do_POST = _handle_forward
            do_PUT = _handle_forward
            do_DELETE = _handle_forward
            do_PATCH = _handle_forward
            do_HEAD = _handle_forward
            do_OPTIONS = _handle_forward

            def do_CONNECT(self) -> None:  # noqa: N802 - HTTPS tunnel host-level guard
                host_port = (self.path or "").strip()
                host = host_port.split(":", 1)[0]
                try:
                    port = int(host_port.rsplit(":", 1)[1]) if ":" in host_port else 443
                except ValueError:
                    port = 443
                probe_url = f"https://{host}:{port}/"
                try:
                    if not outer.allow_loopback_for_test:
                        assert_safe_outbound_url(probe_url)
                except Exception as exc:
                    self._reply_error(403, f"Subprocess Proxy NetGuard Blocked: {exc}")
                    return
                allowed, block_reason, _ = enforce_http_profile(
                    outer.program_profile, task_id=outer.task_id, method="GET", url=probe_url,
                )
                if not allowed:
                    self._reply_error(403, block_reason)
                    return
                try:
                    upstream = socket.create_connection((host, port), timeout=10.0)
                except Exception as exc:
                    self._reply_error(502, f"Upstream CONNECT failed: {exc}")
                    return
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()
                client = self.connection

                def _pipe(src: socket.socket, dst: socket.socket) -> None:
                    try:
                        while True:
                            data = src.recv(8192)
                            if not data:
                                break
                            dst.sendall(data)
                    except Exception:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except Exception:
                            pass

                t1 = threading.Thread(target=_pipe, args=(client, upstream), daemon=True)
                t2 = threading.Thread(target=_pipe, args=(upstream, client), daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
                try:
                    upstream.close()
                except Exception:
                    pass
                with outer._lock:
                    outer.captured_count += 1

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
        port = self._httpd.server_address[1]
        self.proxy_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True, name="riddle-subproc-proxy")
        self._thread.start()
        return self.proxy_url

    def env_overrides(self) -> dict[str, str]:
        url = self.start()
        return {
            "HTTP_PROXY": url,
            "http_proxy": url,
            "HTTPS_PROXY": url,
            "https_proxy": url,
            "ALL_PROXY": url,
            "all_proxy": url,
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }

    def close(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
