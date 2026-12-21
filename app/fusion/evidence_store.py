"""内容寻址不可变证据 blob 存储门面（委托给 app.storage.BlobStore）。

布局（Local 后端）：``<数据目录>/evidence_blobs/<sha[:2]>/<sha256>``；
设置 ``RIDDLE_BLOB_BACKEND=s3`` 可切换至 S3/MinIO 兼容对象存储。
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.storage.blob_store import LocalBlobStore, get_blob_store


def default_base_dir() -> Path:
    store = get_blob_store()
    if isinstance(store, LocalBlobStore):
        return store.base_dir
    return Path.cwd() / "data" / "evidence_blobs"


def _blob_path(sha256: str, base: str | Path | None = None) -> Path:
    sha = str(sha256 or "").strip().lower()
    return Path(base or default_base_dir()) / sha[:2] / sha


def store_blob(content: bytes | str, *, base: str | Path | None = None) -> dict[str, Any]:
    """按内容 sha256 存储 blob；已存在直接复用（幂等），写后设为只读。"""
    return get_blob_store(base_dir=base).put(content)


def verify_blob(sha256: str, *, base: str | Path | None = None) -> bool:
    return get_blob_store(base_dir=base).verify(sha256)


def read_blob(sha256: str, *, base: str | Path | None = None) -> bytes | None:
    return get_blob_store(base_dir=base).get(sha256)


def blob_info(sha256: str, *, base: str | Path | None = None) -> dict[str, Any]:
    return get_blob_store(base_dir=base).info(sha256)
