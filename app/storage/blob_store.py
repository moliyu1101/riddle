"""Unified content-addressed BlobStore abstraction (Local filesystem + optional S3/MinIO).

Layout (Local): ``<base_dir>/<sha[:2]>/<sha256>`` (immutable, read-only).
Environment variables for S3 backend:
- ``RIDDLE_BLOB_BACKEND``: ``local`` (default) | ``s3``
- ``RIDDLE_S3_BUCKET``: target bucket name
- ``RIDDLE_S3_ENDPOINT``: optional S3-compatible endpoint (e.g. MinIO)
- ``RIDDLE_S3_PREFIX``: optional key prefix (default ``evidence_blobs``)
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class BlobStore(Protocol):
    def put(self, content: bytes | str) -> dict[str, Any]: ...
    def get(self, sha256: str) -> bytes | None: ...
    def exists(self, sha256: str) -> bool: ...
    def verify(self, sha256: str) -> bool: ...
    def delete(self, sha256: str) -> bool: ...
    def info(self, sha256: str) -> dict[str, Any]: ...


def _normalize_sha(sha256: str) -> str:
    sha = str(sha256 or "").strip().lower()
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        return ""
    return sha


class LocalBlobStore:
    """Immutable content-addressed local filesystem blob store."""

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir)

    def _path_for(self, sha256: str) -> Path | None:
        sha = _normalize_sha(sha256)
        if not sha:
            return None
        return self.base_dir / sha[:2] / sha

    def put(self, content: bytes | str) -> dict[str, Any]:
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content or b"")
        sha = hashlib.sha256(raw).hexdigest()
        path = self.base_dir / sha[:2] / sha
        existed = path.is_file()
        if not existed:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f"{path.name}.tmp{os.getpid()}")
            tmp.write_bytes(raw)
            os.replace(tmp, path)
            try:
                path.chmod(0o444)
            except OSError:
                pass
        return {
            "ok": True,
            "backend": "local",
            "sha256": sha,
            "bytes": len(raw),
            "path": str(path),
            "reused": existed,
        }

    def get(self, sha256: str) -> bytes | None:
        path = self._path_for(sha256)
        if path is None or not path.is_file():
            return None
        try:
            return path.read_bytes()
        except OSError:
            return None

    def exists(self, sha256: str) -> bool:
        path = self._path_for(sha256)
        return bool(path is not None and path.is_file())

    def verify(self, sha256: str) -> bool:
        sha = _normalize_sha(sha256)
        data = self.get(sha)
        if not sha or data is None:
            return False
        return hashlib.sha256(data).hexdigest() == sha

    def delete(self, sha256: str) -> bool:
        path = self._path_for(sha256)
        if path is None or not path.is_file():
            return False
        try:
            try:
                path.chmod(0o644)
            except OSError:
                pass
            path.unlink()
            return True
        except OSError:
            return False

    def info(self, sha256: str) -> dict[str, Any]:
        sha = _normalize_sha(sha256) or str(sha256 or "").lower()
        path = self._path_for(sha)
        exists = bool(path is not None and path.is_file())
        return {
            "backend": "local",
            "sha256": sha,
            "exists": exists,
            "verified": self.verify(sha) if exists else False,
            "path": str(path) if path is not None else "",
        }


class S3BlobStore:
    """Optional S3/MinIO-compatible content-addressed blob store (lazy boto3 import)."""

    def __init__(
        self,
        bucket: str,
        *,
        endpoint_url: str = "",
        prefix: str = "evidence_blobs",
        client: Any = None,
    ) -> None:
        self.bucket = bucket
        self.endpoint_url = endpoint_url
        self.prefix = prefix.strip("/")
        self._client = client

    def _s3(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("S3BlobStore requires optional dependency 'boto3'") from exc
        kwargs: dict[str, Any] = {}
        if self.endpoint_url:
            kwargs["endpoint_url"] = self.endpoint_url
        self._client = boto3.client("s3", **kwargs)
        return self._client

    def _key_for(self, sha256: str) -> str:
        sha = _normalize_sha(sha256)
        if not sha:
            raise ValueError("Invalid sha256 digest")
        return f"{self.prefix}/{sha[:2]}/{sha}" if self.prefix else f"{sha[:2]}/{sha}"

    def put(self, content: bytes | str) -> dict[str, Any]:
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content or b"")
        sha = hashlib.sha256(raw).hexdigest()
        key = self._key_for(sha)
        existed = self.exists(sha)
        if not existed:
            self._s3().put_object(Bucket=self.bucket, Key=key, Body=raw)
        return {
            "ok": True,
            "backend": "s3",
            "sha256": sha,
            "bytes": len(raw),
            "path": f"s3://{self.bucket}/{key}",
            "reused": existed,
        }

    def get(self, sha256: str) -> bytes | None:
        if not _normalize_sha(sha256):
            return None
        key = self._key_for(sha256)
        try:
            resp = self._s3().get_object(Bucket=self.bucket, Key=key)
            return resp["Body"].read()
        except Exception:
            return None

    def exists(self, sha256: str) -> bool:
        if not _normalize_sha(sha256):
            return False
        key = self._key_for(sha256)
        try:
            self._s3().head_object(Bucket=self.bucket, Key=key)
            return True
        except Exception:
            return False

    def verify(self, sha256: str) -> bool:
        sha = _normalize_sha(sha256)
        data = self.get(sha)
        if not sha or data is None:
            return False
        return hashlib.sha256(data).hexdigest() == sha

    def delete(self, sha256: str) -> bool:
        if not _normalize_sha(sha256):
            return False
        key = self._key_for(sha256)
        try:
            self._s3().delete_object(Bucket=self.bucket, Key=key)
            return True
        except Exception:
            return False

    def info(self, sha256: str) -> dict[str, Any]:
        sha = _normalize_sha(sha256) or str(sha256 or "").lower()
        exists = self.exists(sha)
        key = f"{self.prefix}/{sha[:2]}/{sha}" if self.prefix and _normalize_sha(sha) else ""
        return {
            "backend": "s3",
            "sha256": sha,
            "exists": exists,
            "verified": self.verify(sha) if exists else False,
            "path": f"s3://{self.bucket}/{key}" if key else "",
        }


def get_blob_store(base_dir: str | Path | None = None) -> BlobStore:
    """Resolve the active BlobStore backend from env (defaults to LocalBlobStore)."""
    backend = os.environ.get("RIDDLE_BLOB_BACKEND", "local").strip().lower()
    if backend == "s3" and base_dir is None:
        bucket = os.environ.get("RIDDLE_S3_BUCKET", "").strip()
        if not bucket:
            raise ValueError("RIDDLE_BLOB_BACKEND=s3 requires RIDDLE_S3_BUCKET")
        return S3BlobStore(
            bucket=bucket,
            endpoint_url=os.environ.get("RIDDLE_S3_ENDPOINT", "").strip(),
            prefix=os.environ.get("RIDDLE_S3_PREFIX", "evidence_blobs").strip() or "evidence_blobs",
        )
    if base_dir is None:
        env = os.environ.get("RIDDLE_EVIDENCE_DIR", "").strip()
        if env:
            base_dir = Path(env)
        else:
            try:
                from app.db import session as _session

                db = str(getattr(_session, "DB_PATH", "") or "")
                base_dir = Path(db).resolve().parent / "evidence_blobs" if db else Path.cwd() / "data" / "evidence_blobs"
            except Exception:
                base_dir = Path.cwd() / "data" / "evidence_blobs"
    return LocalBlobStore(base_dir)
