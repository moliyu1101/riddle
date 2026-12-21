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
import os
import socket
import ssl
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


def _split_authority(authority: str) -> tuple[str, int]:
    a = str(authority or "").strip()
    if a.startswith("["):
        end = a.find("]")
        host = a[1:end] if end > 0 else a
        rest = a[end + 1 :] if end > 0 else ""
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
        return host, port
    if ":" in a:
        h, p = a.rsplit(":", 1)
        if p.isdigit():
            return h, int(p)
    return a, 443


def _format_host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _parse_head(raw_head: bytes) -> tuple[str, list[tuple[str, str]]]:
    text = raw_head.decode("latin-1", errors="replace")
    lines = text.split("\r\n")
    first = lines[0].strip() if lines else ""
    headers: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if not ln.strip():
            break
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return first, headers


def _header_value(headers: list[tuple[str, str]], name: str) -> str:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return ""


def _simple_http_response(code: int, body_text: str) -> bytes:
    body = body_text.encode("utf-8", errors="replace")
    reasons = {200: "OK", 403: "Forbidden", 502: "Bad Gateway", 504: "Gateway Timeout"}
    reason = reasons.get(code, "Error")
    head = (
        f"HTTP/1.1 {code} {reason}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    )
    return head.encode("latin-1") + body


class _SocketReader:
    """TLS 套接字上的轻量缓冲读取器，用于 HTTPS 明文级请求/响应解析。"""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = b""

    def _fill(self) -> bool:
        chunk = self.sock.recv(16384)
        if not chunk:
            return False
        self.buf += chunk
        return True

    def read_until(self, marker: bytes, limit: int = 65536) -> bytes | None:
        while marker not in self.buf:
            if len(self.buf) > limit:
                return None
            if not self._fill():
                return None
        idx = self.buf.index(marker) + len(marker)
        out = self.buf[:idx]
        self.buf = self.buf[idx:]
        return out

    def read_exact(self, n: int) -> bytes:
        n = max(0, int(n))
        while len(self.buf) < n:
            if not self._fill():
                break
        out = self.buf[:n]
        self.buf = self.buf[n:]
        return out

    def read_to_eof(self, limit: int = 16 * 1024 * 1024) -> bytes:
        while len(self.buf) < limit and self._fill():
            pass
        out = self.buf[:limit]
        self.buf = b""
        return out


def _read_chunked_body(reader: _SocketReader, limit: int = 8 * 1024 * 1024) -> bytes:
    body = bytearray()
    while len(body) < limit:
        line = reader.read_until(b"\r\n", limit=4096)
        if not line:
            break
        size_s = line.strip().split(b";", 1)[0]
        try:
            size = int(size_s, 16)
        except ValueError:
            break
        if size <= 0:
            for _ in range(64):
                tr = reader.read_until(b"\r\n", limit=8192)
                if not tr or tr == b"\r\n":
                    break
            break
        data = reader.read_exact(size)
        body.extend(data[: max(0, limit - len(body))])
        reader.read_exact(2)
        if len(data) < size:
            break
    return bytes(body)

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
        mitm_https: bool | None = None,
        tls_dir: str | None = None,
        identity_broker: Any = None,
    ) -> None:
        self.task_id = task_id
        self.program_profile = dict(program_profile or {})
        self.db_path = db_path
        self.allow_loopback_for_test = allow_loopback_for_test
        if identity_broker is None:
            from app.sandbox.identity_broker import IdentityBroker

            identity_broker = IdentityBroker(task_id=task_id, db_path=db_path)
        self.identity_broker = identity_broker
        if mitm_https is None:
            env = str(os.environ.get("RIDDLE_SUBPROXY_MITM", "1")).strip().lower()
            mitm_https = env not in ("0", "false", "off", "no")
        self.mitm_https = bool(mitm_https)
        self.tls_dir = tls_dir
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.proxy_url: str = ""
        self.captured_count: int = 0
        self.mitm_captured: int = 0
        self.passive_alerts: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def _tls_context(self, host: str) -> ssl.SSLContext:
        from app.fusion import tlsmgr

        return tlsmgr.tls_context_for_host(host, base=self.tls_dir)

    def _record_exchange(
        self,
        *,
        method: str,
        url: str,
        target_host: str,
        raw_request: str,
        status_code: int,
        raw_response: str,
        response_headers: dict[str, str],
        body_text: str,
    ) -> None:
        try:
            encoded = encode_exchange(
                {
                    "ok": 200 <= status_code < 400,
                    "status_code": status_code,
                    "url": url,
                    "raw_request": raw_request,
                    "raw_response": raw_response,
                    "response_headers": response_headers,
                    "body": body_text,
                },
                url,
                method,
                target_host,
            )
            alerts = encoded.get("passive_alerts") or []
        except Exception:
            logger.debug("encode subprocess traffic failed", exc_info=True)
            return
        try:
            persist_traffic_row_sync(self.task_id or "subprocess", encoded, db_path=self.db_path)
        except Exception:
            logger.debug("persist subprocess traffic skipped", exc_info=True)
        with self._lock:
            self.captured_count += 1
            self.mitm_captured += 1
            for al in alerts:
                if len(self.passive_alerts) < 30:
                    self.passive_alerts.append(al)

    def _relay_https_exchange(
        self, tls_client: ssl.SSLSocket, upstream: ssl.SSLSocket, host: str, port: int
    ) -> None:
        reader = _SocketReader(tls_client)
        try:
            head_raw = reader.read_until(b"\r\n\r\n", limit=65536)
        except Exception:
            return
        if not head_raw:
            return
        first_line, req_headers = _parse_head(head_raw[:-4])
        parts = first_line.split(" ")
        if len(parts) < 2:
            return
        method = parts[0].upper()
        target = parts[1]
        if not target.startswith("/"):
            try:
                sp = urlparse(target)
                target = (sp.path or "/") + (("?" + sp.query) if sp.query else "")
            except Exception:
                target = "/"

        req_body = b""
        if "chunked" in _header_value(req_headers, "transfer-encoding").lower():
            req_body = _read_chunked_body(reader)
        else:
            try:
                cl = int(_header_value(req_headers, "content-length") or "0")
            except ValueError:
                cl = 0
            if cl > 0:
                req_body = reader.read_exact(min(cl, 8 * 1024 * 1024))

        origin = f"https://{_format_host_for_url(host)}" + ("" if port == 443 else f":{port}")
        url = origin + target

        allowed, block_reason, extra_hdrs = enforce_http_profile(
            self.program_profile,
            task_id=self.task_id,
            method=method,
            url=url,
        )
        if not allowed:
            try:
                tls_client.sendall(_simple_http_response(403, block_reason))
            except Exception:
                pass
            return

        fwd_headers: list[tuple[str, str]] = []
        has_host = False
        for k, v in req_headers:
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl in ("content-length", "proxy-connection", "accept-encoding"):
                continue
            if kl == "host":
                has_host = True
            fwd_headers.append((k, v))
        if not has_host:
            fwd_headers.insert(0, ("Host", host if port == 443 else f"{host}:{port}"))
        for k, v in (extra_hdrs or {}).items():
            fwd_headers.append((k, str(v)))
        broker_ok, fwd_headers, broker_meta = self.identity_broker.inject_headers(url, fwd_headers)
        if not broker_ok:
            try:
                tls_client.sendall(_simple_http_response(403, str(broker_meta.get("error") or "IdentityBroker blocked")))
            except Exception:
                pass
            return
        fwd_headers.append(("Content-Length", str(len(req_body))))
        fwd_headers.append(("Connection", "close"))

        req_line = f"{method} {target} HTTP/1.1"
        fwd_head_text = req_line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in fwd_headers) + "\r\n\r\n"
        raw_req_capture = fwd_head_text + req_body[:2000].decode("utf-8", errors="replace")
        try:
            upstream.sendall(fwd_head_text.encode("latin-1", errors="replace") + req_body)
        except Exception as exc:
            try:
                tls_client.sendall(_simple_http_response(502, f"Upstream send failed: {exc}"))
            except Exception:
                pass
            return

        up_reader = _SocketReader(upstream)
        try:
            resp_head_raw = up_reader.read_until(b"\r\n\r\n", limit=65536)
        except Exception:
            resp_head_raw = None
        if not resp_head_raw:
            try:
                tls_client.sendall(_simple_http_response(502, "Upstream response empty"))
            except Exception:
                pass
            return
        resp_first, resp_headers = _parse_head(resp_head_raw[:-4])
        try:
            status_code = int(resp_first.split(" ")[1])
        except Exception:
            status_code = 502

        rte = _header_value(resp_headers, "transfer-encoding").lower()
        no_body = method == "HEAD" or status_code in (204, 304) or 100 <= status_code < 200
        if no_body:
            resp_body = b""
        elif "chunked" in rte:
            resp_body = _read_chunked_body(up_reader, limit=16 * 1024 * 1024)
        else:
            try:
                rcl = int(_header_value(resp_headers, "content-length") or "-1")
            except ValueError:
                rcl = -1
            if rcl >= 0:
                resp_body = up_reader.read_exact(min(rcl, 16 * 1024 * 1024))
            else:
                resp_body = up_reader.read_to_eof(limit=16 * 1024 * 1024)

        out_headers: list[tuple[str, str]] = []
        for k, v in resp_headers:
            kl = k.lower()
            if kl in _HOP_BY_HOP_HEADERS or kl in ("content-length", "proxy-connection"):
                continue
            out_headers.append((k, v))
        out_headers.append(("Content-Length", str(len(resp_body))))
        out_headers.append(("Connection", "close"))
        resp_bytes = (
            resp_first + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in out_headers) + "\r\n\r\n"
        ).encode("latin-1", errors="replace") + resp_body

        resp_headers_dict: dict[str, str] = {}
        for k, v in resp_headers:
            if k in resp_headers_dict:
                resp_headers_dict[k] = resp_headers_dict[k] + "; " + v
            else:
                resp_headers_dict[k] = v
        raw_resp_capture = resp_first + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in resp_headers)
        self._record_exchange(
            method=method,
            url=url,
            target_host=host,
            raw_request=raw_req_capture,
            status_code=status_code,
            raw_response=raw_resp_capture,
            response_headers=resp_headers_dict,
            body_text=resp_body[:64000].decode("utf-8", errors="replace")[:8000],
        )
        try:
            tls_client.sendall(resp_bytes)
        except Exception:
            pass

    def _serve_https_mitm(
        self, raw_sock: socket.socket, server_ctx: ssl.SSLContext, host: str, port: int
    ) -> None:
        try:
            raw_sock.settimeout(15.0)
        except Exception:
            pass
        tls_client: ssl.SSLSocket | None = None
        try:
            tls_client = server_ctx.wrap_socket(raw_sock, server_side=True)
            tls_client.settimeout(15.0)
        except Exception as exc:
            logger.debug("MITM client TLS handshake failed for %s: %s", host, exc)
            try:
                if tls_client is not None:
                    tls_client.close()
            except Exception:
                pass
            return
        upstream: ssl.SSLSocket | None = None
        try:
            try:
                raw_up = socket.create_connection((host, port), timeout=10.0)
                up_ctx = ssl.create_default_context()
                up_ctx.check_hostname = False
                up_ctx.verify_mode = ssl.CERT_NONE
                try:
                    up_ctx.set_alpn_protocols(["http/1.1"])
                except Exception:
                    pass
                upstream = up_ctx.wrap_socket(raw_up, server_hostname=host)
                upstream.settimeout(15.0)
            except Exception as exc:
                logger.debug("MITM upstream TLS connect failed for %s:%s: %s", host, port, exc)
                try:
                    tls_client.sendall(_simple_http_response(502, f"Upstream TLS failed: {exc}"))
                except Exception:
                    pass
                return
            self._relay_https_exchange(tls_client, upstream, host, port)
        finally:
            for s in (upstream, tls_client):
                try:
                    if s is not None:
                        s.close()
                except Exception:
                    pass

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
                broker_ok, broker_pairs, broker_meta = outer.identity_broker.inject_headers(target_url, fwd_headers)
                if not broker_ok:
                    self._reply_error(403, str(broker_meta.get("error") or "IdentityBroker blocked"))
                    return
                fwd_headers = dict(broker_pairs)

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
                if broker_meta.get("credential_id"):
                    try:
                        outer.identity_broker.record_response_status(str(broker_meta["credential_id"]), int(upstream.status_code))
                    except Exception:
                        pass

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
                host, port = _split_authority(host_port)
                probe_url = f"https://{_format_host_for_url(host)}" + ("" if port == 443 else f":{port}") + "/"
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
                if outer.mitm_https:
                    mitm_ctx = None
                    try:
                        mitm_ctx = outer._tls_context(host)
                    except Exception:
                        logger.warning("MITM 证书不可用，回退 CONNECT 隧道：%s", host, exc_info=True)
                    if mitm_ctx is not None:
                        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        self.wfile.flush()
                        self.close_connection = True
                        outer._serve_https_mitm(self.connection, mitm_ctx, host, port)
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
        env = {
            "HTTP_PROXY": url,
            "http_proxy": url,
            "HTTPS_PROXY": url,
            "https_proxy": url,
            "ALL_PROXY": url,
            "all_proxy": url,
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
        }
        if self.mitm_https:
            try:
                from app.fusion import tlsmgr

                env.update(tlsmgr.ca_env_overrides(base=self.tls_dir))
            except Exception:
                logger.warning("MITM CA 环境变量初始化失败，HTTPS 将回退为 CONNECT 隧道", exc_info=True)
        return env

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
