"""内容寻址不可变证据 blob 存储：按 sha256 落盘、只读权限、可校验可回读。

布局：``<数据目录>/evidence_blobs/<sha[:2]>/<sha256>``；
相同内容只存一份（幂等），任何篡改都会被 verify_blob 检出。
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any


def default_base_dir() -> Path:
    env = os.environ.get("RIDDLE_EVIDENCE_DIR", "").strip()
    if env:
        return Path(env)
    try:
        from app.db import session as _session

        db = str(getattr(_session, "DB_PATH", "") or "")
        if db:
            return Path(db).resolve().parent / "evidence_blobs"
    except Exception:
        pass
    return Path.cwd() / "data" / "evidence_blobs"


def _blob_path(sha256: str, base: str | Path | None = None) -> Path:
    sha = str(sha256 or "").strip().lower()
    return Path(base or default_base_dir()) / sha[:2] / sha


def store_blob(content: bytes | str, *, base: str | Path | None = None) -> dict[str, Any]:
    """按内容 sha256 存储 blob；已存在直接复用（幂等），写后设为只读。"""
    raw = content.encode("utf-8") if isinstance(content, str) else bytes(content or b"")
    sha = hashlib.sha256(raw).hexdigest()
    path = _blob_path(sha, base)
    existed = path.is_file()
    if not existed:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".tmp{os.getpid()}")
        tmp.write_bytes(raw)
        os.replace(tmp, path)
        try:
            path.chmod(0o444)
        except OSError:
            pass
    return {"ok": True, "sha256": sha, "bytes": len(raw), "path": str(path), "reused": existed}


def verify_blob(sha256: str, *, base: str | Path | None = None) -> bool:
    path = _blob_path(sha256, base)
    if not path.is_file():
        return False
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest() == str(sha256 or "").strip().lower()
    except OSError:
        return False


def read_blob(sha256: str, *, base: str | Path | None = None) -> bytes | None:
    path = _blob_path(sha256, base)
    if not path.is_file():
        return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def blob_info(sha256: str, *, base: str | Path | None = None) -> dict[str, Any]:
    path = _blob_path(sha256, base)
    return {
        "sha256": str(sha256 or "").lower(),
        "exists": path.is_file(),
        "verified": verify_blob(sha256, base=base) if path.is_file() else False,
        "path": str(path),
    }
