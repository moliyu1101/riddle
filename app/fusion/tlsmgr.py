"""本地 TLS 证书管理器：MITM CA、按主机签发叶证书与自签服务证书。

- CA 落盘到 ``RIDDLE_TLS_DIR`` 或数据库同级 ``tls/`` 目录，幂等复用、支持轮换；
- 子进程记录代理对 CONNECT 主机按需签发带 SAN 的叶证书（缓存 SSLContext），
  并把 CA 证书注入子进程信任环境，实现 HTTPS 明文级抓包与留痕；
- 可生成自签服务证书文件，供反向代理或内置 HTTPS 启动参数直接使用。
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import ssl
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_LOCK = threading.RLock()
_LEAF_CACHE: dict[str, dict[str, Any]] = {}
_CTX_CACHE: dict[str, ssl.SSLContext] = {}


def default_tls_dir() -> Path:
    env = str(os.environ.get("RIDDLE_TLS_DIR", "") or "").strip()
    if env:
        return Path(env)
    try:
        from app.db import session as _session

        dbp = str(getattr(_session, "DB_PATH", "") or "")
        if dbp:
            return Path(dbp).resolve().parent / "tls"
    except Exception:
        pass
    return Path.cwd() / "data" / "tls"


def _resolve_base(base: str | Path | None = None) -> Path:
    p = Path(base) if base else default_tls_dir()
    p.mkdir(parents=True, exist_ok=True)
    return p


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _write_atomic(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_tls_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def _pem_cert(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key: Any) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _spki_der(public_key: Any) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _cert_dto(cert: x509.Certificate) -> dict[str, Any]:
    try:
        is_ca = bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except Exception:
        is_ca = False
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "not_before": _iso(cert.not_valid_before_utc.replace(tzinfo=timezone.utc)
                           if cert.not_valid_before_utc.tzinfo is None else cert.not_valid_before_utc),
        "not_after": _iso(cert.not_valid_after_utc.replace(tzinfo=timezone.utc)
                          if cert.not_valid_after_utc.tzinfo is None else cert.not_valid_after_utc),
        "fingerprint_sha256": _fingerprint(cert),
        "is_ca": is_ca,
    }


def _normalize_host(hostname: str) -> str:
    host = str(hostname or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    host = host.rstrip(".")
    return host[:253]


def _san_for_host(host: str) -> x509.SubjectAlternativeName:
    try:
        ip = ipaddress.ip_address(host)
        return x509.SubjectAlternativeName([x509.IPAddress(ip)])
    except ValueError:
        return x509.SubjectAlternativeName([x509.DNSName(host)])


def _name_for_host(host: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64] or "localhost")])


def _load_files(cert_path: Path, key_path: Path) -> tuple[x509.Certificate, Any]:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    return cert, key


def ensure_ca(
    *,
    base: str | Path | None = None,
    common_name: str = "Riddle Local MITM CA",
    days: int = 3650,
    force: bool = False,
) -> dict[str, Any]:
    """确保本地 CA 存在并返回状态；force=True 时重新生成并清理旧叶证书缓存。"""
    bdir = _resolve_base(base)
    cert_path = bdir / "ca.crt.pem"
    key_path = bdir / "ca.key.pem"
    with _LOCK:
        if not force and cert_path.is_file() and key_path.is_file():
            try:
                cert, key = _load_files(cert_path, key_path)
                if _spki_der(key.public_key()) == _spki_der(cert.public_key()):
                    return {
                        "ok": True,
                        "created": False,
                        "exists": True,
                        "has_key": True,
                        "tls_dir": str(bdir),
                        "cert_path": str(cert_path),
                        "key_path": str(key_path),
                        **_cert_dto(cert),
                    }
            except Exception:
                pass
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Riddle Security Lab"),
                x509.NameAttribute(NameOID.COMMON_NAME, str(common_name or "Riddle Local MITM CA")[:64]),
            ]
        )
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=max(1, int(days))))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        _write_atomic(key_path, _pem_key(key), 0o600)
        _write_atomic(cert_path, _pem_cert(cert), 0o644)
        _LEAF_CACHE.clear()
        _CTX_CACHE.clear()
        return {
            "ok": True,
            "created": True,
            "exists": True,
            "has_key": True,
            "tls_dir": str(bdir),
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            **_cert_dto(cert),
        }


def load_ca(base: str | Path | None = None) -> tuple[x509.Certificate, Any]:
    bdir = _resolve_base(base)
    cert_path = bdir / "ca.crt.pem"
    key_path = bdir / "ca.key.pem"
    try:
        cert, key = _load_files(cert_path, key_path)
        if _spki_der(key.public_key()) == _spki_der(cert.public_key()):
            return cert, key
    except Exception:
        pass
    ensure_ca(base=base)
    return _load_files(cert_path, key_path)


def ca_status(base: str | Path | None = None) -> dict[str, Any]:
    bdir = _resolve_base(base)
    cert_path = bdir / "ca.crt.pem"
    key_path = bdir / "ca.key.pem"
    if not cert_path.is_file():
        return {"exists": False, "tls_dir": str(bdir), "cert_path": str(cert_path), "key_path": str(key_path)}
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        return {
            "exists": True,
            "has_key": key_path.is_file(),
            "tls_dir": str(bdir),
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            **_cert_dto(cert),
        }
    except Exception as exc:
        return {
            "exists": False,
            "tls_dir": str(bdir),
            "cert_path": str(cert_path),
            "key_path": str(key_path),
            "error": f"CA 证书解析失败：{type(exc).__name__}",
        }


def ca_cert_pem(base: str | Path | None = None) -> str:
    cert, _ = load_ca(base)
    return _pem_cert(cert).decode("ascii")


def rotate_ca(
    *, base: str | Path | None = None, common_name: str = "Riddle Local MITM CA", days: int = 3650
) -> dict[str, Any]:
    res = ensure_ca(base=base, common_name=common_name, days=days, force=True)
    try:
        leaf_dir = _resolve_base(base) / "leafs"
        if leaf_dir.is_dir():
            for f in leaf_dir.iterdir():
                if f.is_file():
                    f.unlink()
    except OSError:
        pass
    return res


def ca_env_overrides(base: str | Path | None = None) -> dict[str, str]:
    """返回让子进程信任本地 CA 的环境变量（覆盖 curl/requests/openssl/node/git）。"""
    ensure_ca(base=base)
    cert_path = str(_resolve_base(base) / "ca.crt.pem")
    return {
        "SSL_CERT_FILE": cert_path,
        "REQUESTS_CA_BUNDLE": cert_path,
        "CURL_CA_BUNDLE": cert_path,
        "NODE_EXTRA_CA_CERTS": cert_path,
        "GIT_SSL_CAINFO": cert_path,
    }


def issue_leaf(
    hostname: str,
    *,
    base: str | Path | None = None,
    days: int = 365,
) -> dict[str, Any]:
    """为单个主机签发由本地 CA 签名的短期叶证书（含 DNS/IP SAN），带内存缓存。"""
    host = _normalize_host(hostname)
    if not host:
        raise ValueError("hostname 不能为空")
    bdir = _resolve_base(base)
    with _LOCK:
        ca_cert, ca_key = load_ca(bdir)
        fp = _fingerprint(ca_cert)
        cache_key = f"{bdir.resolve()}|{host.lower()}|{fp[:16]}|{int(days)}"
        cached = _LEAF_CACHE.get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name_for_host(host))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=max(1, int(days))))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(_san_for_host(host), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        leaf_pem = _pem_cert(cert).decode("ascii")
        chain_pem = leaf_pem + _pem_cert(ca_cert).decode("ascii")
        dto = {
            "hostname": host,
            "serial": format(cert.serial_number, "x"),
            "not_before": _iso(cert.not_valid_before_utc.replace(tzinfo=timezone.utc)
                               if cert.not_valid_before_utc.tzinfo is None else cert.not_valid_before_utc),
            "not_after": _iso(cert.not_valid_after_utc.replace(tzinfo=timezone.utc)
                              if cert.not_valid_after_utc.tzinfo is None else cert.not_valid_after_utc),
            "fingerprint_sha256": _fingerprint(cert),
            "ca_fingerprint_sha256": fp,
            "cert_pem": leaf_pem,
            "chain_pem": chain_pem,
            "key_pem": _pem_key(key).decode("ascii"),
            "days": int(days),
            "cached": False,
        }
        _LEAF_CACHE[cache_key] = dto
        return dto


def tls_context_for_host(hostname: str, *, base: str | Path | None = None, days: int = 365) -> ssl.SSLContext:
    """返回可服务指定主机的服务器端 SSLContext（叶证书链+私钥落盘并缓存）。"""
    host = _normalize_host(hostname)
    if not host:
        raise ValueError("hostname 不能为空")
    bdir = _resolve_base(base)
    with _LOCK:
        leaf = issue_leaf(host, base=bdir, days=days)
        cache_key = f"{bdir.resolve()}|{host.lower()}|{leaf['fingerprint_sha256'][:16]}"
        cached_ctx = _CTX_CACHE.get(cache_key)
        if cached_ctx is not None:
            return cached_ctx
        leaf_dir = bdir / "leafs"
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", host.lower())[:64] or "host"
        tag = hashlib.sha1(host.lower().encode("utf-8")).hexdigest()[:12]
        cert_file = leaf_dir / f"{safe}_{tag}.crt.pem"
        key_file = leaf_dir / f"{safe}_{tag}.key.pem"
        _write_atomic(key_file, leaf["key_pem"].encode("ascii"), 0o600)
        _write_atomic(cert_file, leaf["chain_pem"].encode("ascii"), 0o644)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except Exception:
            pass
        _CTX_CACHE[cache_key] = ctx
        return ctx


def self_signed_cert(
    hostname: str = "localhost",
    *,
    base: str | Path | None = None,
    days: int = 365,
    write: bool = True,
) -> dict[str, Any]:
    """生成自签服务证书（含 DNS/IP SAN），可落盘供反向代理或内置 HTTPS 直接引用。"""
    host = _normalize_host(hostname) or "localhost"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = _name_for_host(host)
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=max(1, int(days))))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(_san_for_host(host), critical=False)
        .sign(key, hashes.SHA256())
    )
    out: dict[str, Any] = {
        "ok": True,
        "hostname": host,
        **_cert_dto(cert),
        "cert_pem": _pem_cert(cert).decode("ascii"),
    }
    if write:
        sdir = _resolve_base(base) / "server"
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", host.lower())[:64] or "localhost"
        cert_file = sdir / f"{safe}.crt.pem"
        key_file = sdir / f"{safe}.key.pem"
        _write_atomic(key_file, _pem_key(key), 0o600)
        _write_atomic(cert_file, _pem_cert(cert), 0o644)
        out["cert_path"] = str(cert_file)
        out["key_path"] = str(key_file)
    return out
