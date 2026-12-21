"""Zero-Secret Identity Broker (external credential injection proxy layer).

Design invariant:
- Sandboxed execution processes & LLM tool calls only pass a logical role tag
  (``X-Riddle-Role: user_a`` or ``X-Riddle-Credential-Id: <id>``).
- The broker runs OUTSIDE the sandbox, decrypts credentials from ``app.vault``
  only when ``scope_matches_url`` approves the destination host, injects the
  real auth headers/cookies upstream, and ALWAYS strips internal broker headers
  before the request leaves the host.
"""
from __future__ import annotations

from typing import Any, Callable

from app.vault import (
    decrypt_secret_payload,
    is_breaker_open,
    load_credential_sync,
    scope_matches_url,
    trip_or_record_auth_result,
)

BROKER_ROLE_HEADER = "x-riddle-role"
BROKER_CRED_HEADER = "x-riddle-credential-id"
BROKER_INTERNAL_HEADERS = frozenset({BROKER_ROLE_HEADER, BROKER_CRED_HEADER})


class IdentityBroker:
    """Resolves logical role/credential headers into scoped upstream auth material."""

    def __init__(
        self,
        *,
        task_id: str = "",
        db_path: str | None = None,
        credential_loader: Callable[[str], Any] | None = None,
        credential_updater: Callable[[Any, bool, int, str], None] | None = None,
        static_roles: dict[str, dict[str, str]] | None = None,
    ) -> None:
        self.task_id = task_id
        self.db_path = db_path
        self._credential_loader = credential_loader
        self._credential_updater = credential_updater
        self._static_roles: dict[str, dict[str, str]] = {
            k.strip().lower(): dict(v) for k, v in (static_roles or {}).items()
        }
        self.injected_count = 0
        self.blocked_scope_count = 0

    def register_role_headers(self, role: str, headers: dict[str, str]) -> None:
        key = str(role or "").strip().lower()
        if key:
            self._static_roles[key] = dict(headers)

    def _load_cred(self, cred_id: str) -> Any:
        if self._credential_loader is not None:
            return self._credential_loader(cred_id)
        return load_credential_sync(cred_id, task_id=self.task_id, db_path=self.db_path)

    def inject_headers(
        self,
        url: str,
        headers: dict[str, str] | list[tuple[str, str]],
    ) -> tuple[bool, list[tuple[str, str]], dict[str, Any]]:
        """Process broker tags on outbound request headers.

        Returns ``(allowed, sanitized_header_pairs, meta)``.
        Internal ``X-Riddle-*`` headers are ALWAYS stripped before returning.
        """
        pairs: list[tuple[str, str]] = (
            list(headers.items()) if isinstance(headers, dict) else list(headers)
        )
        role_tag = ""
        cred_id = ""
        cleaned: list[tuple[str, str]] = []
        for k, v in pairs:
            kl = str(k).strip().lower()
            if kl == BROKER_ROLE_HEADER:
                role_tag = str(v).strip()
                continue
            if kl == BROKER_CRED_HEADER:
                cred_id = str(v).strip()
                continue
            cleaned.append((str(k), str(v)))

        if not role_tag and not cred_id:
            return True, cleaned, {"injected": False}

        # 1. Static in-memory role session headers (e.g., from test or active session store)
        if role_tag and role_tag.lower() in self._static_roles:
            role_hdrs = self._static_roles[role_tag.lower()]
            existing_lower = {k.lower() for k, _ in cleaned}
            for hk, hv in role_hdrs.items():
                if hk.lower() not in existing_lower:
                    cleaned.append((hk, hv))
            self.injected_count += 1
            return True, cleaned, {"injected": True, "source": "static_role", "role": role_tag}

        # 2. Encrypted Vault credential injection with strict scope check & breaker check
        if not cred_id:
            return True, cleaned, {"injected": False, "reason": f"unknown role {role_tag!r}"}

        cred = self._load_cred(cred_id)
        if cred is None:
            return False, cleaned, {"injected": False, "error": f"credential_id {cred_id!r} not found"}
        if is_breaker_open(cred):
            return False, cleaned, {"injected": False, "error": f"credential {cred_id!r} circuit breaker is open"}
        if not scope_matches_url(getattr(cred, "target_scope", "*"), url):
            self.blocked_scope_count += 1
            return False, cleaned, {"injected": False, "error": f"credential {cred_id!r} blocked outside authorized scope for {url}"}

        try:
            payload = decrypt_secret_payload(getattr(cred, "encrypted_secret", ""))
        except Exception as exc:
            return False, cleaned, {"injected": False, "error": f"credential decrypt failed: {exc}"}

        kind = str(getattr(cred, "auth_kind", "cookie") or "cookie").lower()
        existing_lower = {k.lower() for k, _ in cleaned}
        if kind == "bearer":
            tok = str(payload.get("token") or payload.get("bearer") or payload.get("value") or "").strip()
            if tok and "authorization" not in existing_lower:
                cleaned.append(("Authorization", f"Bearer {tok}"))
        elif kind == "cookie":
            ck = str(payload.get("cookie") or payload.get("value") or "").strip()
            if ck and "cookie" not in existing_lower:
                cleaned.append(("Cookie", ck))
        elif kind == "basic":
            import base64

            user = str(getattr(cred, "username", "") or payload.get("username") or "")
            pwd = str(payload.get("password") or payload.get("value") or "")
            raw = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
            if "authorization" not in existing_lower:
                cleaned.append(("Authorization", f"Basic {raw}"))
        else:
            extra_hdrs = payload.get("headers")
            if isinstance(extra_hdrs, dict):
                for hk, hv in extra_hdrs.items():
                    if str(hk).lower() not in existing_lower:
                        cleaned.append((str(hk), str(hv)))

        self.injected_count += 1
        return True, cleaned, {"injected": True, "source": "vault", "credential_id": cred_id, "auth_kind": kind}

    def record_response_status(self, cred_id: str, status_code: int) -> None:
        if not cred_id:
            return
        cred = self._load_cred(cred_id)
        if cred is None:
            return
        ok = status_code not in (401, 403)
        if self._credential_updater is not None:
            self._credential_updater(cred, ok, status_code, "" if ok else f"HTTP {status_code}")
        else:
            trip_or_record_auth_result(cred, ok=ok, status_code=status_code)

    def status(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "zero_secret_mode": True,
            "registered_roles": sorted(self._static_roles.keys()),
            "injected_count": self.injected_count,
            "blocked_scope_count": self.blocked_scope_count,
        }
