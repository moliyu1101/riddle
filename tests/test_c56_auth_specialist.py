"""C56 认证专项自动检查器回归：JWT/OAuth/SAML/重置令牌/会话属性。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from app.tools import auth_specialist as aus
from app.tools.schemas import TOOL_SCHEMAS


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(header: dict, payload: dict, secret: str = "") -> str:
    h = _b64u(json.dumps(header, separators=(",", ":")).encode())
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    signing = f"{h}.{p}".encode("ascii")
    if str(header.get("alg", "")).lower() == "none" or not secret:
        sig = b""
    else:
        sig = hmac.new(secret.encode(), signing, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64u(sig) if sig else ''}"


def test_jwt_checks_alg_none_weak_secret_kid_and_expiry() -> None:
    none_tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "role": "admin", "exp": 9999999999})
    res = aus.inspect_jwt("Bearer " + none_tok)
    assert res["ok"] is True and res["alg"] == "none"
    ids = {f["id"] for f in res["findings"]}
    assert "jwt_alg_none" in ids and "jwt_no_expiry" not in ids
    assert res["claims"]["row"] if False else res["claims"]["role"] == "admin"

    weak_tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999}, secret="secret")
    res2 = aus.inspect_jwt(weak_tok)
    assert "jwt_weak_hmac_secret" in {f["id"] for f in res2["findings"]}

    strong_tok = _make_jwt({"alg": "HS256"}, {"sub": "1", "exp": 9999999999}, secret="a-very-long-random-secret-value-xyz")
    res3 = aus.inspect_jwt(strong_tok)
    assert "jwt_weak_hmac_secret" not in {f["id"] for f in res3["findings"]}

    bad_tok = _make_jwt({"alg": "HS256", "kid": "../../etc/passwd", "jku": "https://evil.example/jwks.json"}, {"sub": "1"})
    ids4 = {f["id"] for f in aus.inspect_jwt(bad_tok)["findings"]}
    assert {"jwt_kid_injection", "jwt_remote_key_url", "jwt_no_expiry"} <= ids4
    assert aus.inspect_jwt("not-a-jwt")["ok"] is False


def test_oauth_request_static_checks() -> None:
    url_no_state = "https://auth.example.edu.cn/oauth/authorize?client_id=app&response_type=code&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&scope=openid%20profile"
    res = aus.analyze_oauth_request(url_no_state, target_host="auth.example.edu.cn")
    ids = {f["id"] for f in res["findings"]}
    assert {"oauth_missing_state", "oauth_external_redirect_uri", "oidc_missing_nonce", "oauth_missing_pkce"} <= ids

    good = "https://auth.example.edu.cn/authorize?response_type=code&state=abc&redirect_uri=https%3A%2F%2Fapp.example.edu.cn%2Fcb&scope=openid&nonce=n1&code_challenge_method=S256"
    res2 = aus.analyze_oauth_request(good, target_host="app.example.edu.cn")
    assert res2["ok"] is True
    ids2 = {f["id"] for f in res2["findings"]}
    assert "oauth_missing_state" not in ids2 and "oauth_external_redirect_uri" not in ids2
    assert "oauth_implicit_flow" in {f["id"] for f in aus.analyze_oauth_request("https://a/au?response_type=token&state=x")["findings"]}


def test_saml_and_reset_and_cookie_checks() -> None:
    unsigned = (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
        '<saml:Assertion><saml:Conditions NotOnOrAfter="2020-01-01T00:00:00Z"/><saml:Subject>alice</saml:Subject></saml:Assertion>'
        '</samlp:Response>'
    )
    res = aus.analyze_saml_response(unsigned)
    ids = {f["id"] for f in res["findings"]}
    assert {"saml_unsigned", "saml_expired", "saml_missing_audience"} <= ids

    multi = (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
        '<saml:Assertion><saml:Subject>a</saml:Subject></saml:Assertion>'
        '<saml:Assertion><saml:Subject>b</saml:Subject></saml:Assertion>'
        '</samlp:Response>'
    )
    ids2 = {f["id"] for f in aus.analyze_saml_response(multi)["findings"]}
    assert "saml_multiple_assertions" in ids2
    assert aus.analyze_saml_response("<not-xml")["ok"] is False

    r1 = aus.analyze_reset_token("https://app.example.edu.cn/reset?token=123456789012&user=alice&next=https://x")
    ids3 = {f["id"] for f in r1["findings"]}
    assert "reset_token_numeric" in ids3 and "reset_url_user_param" in ids3 and "reset_open_redirect_param" in ids3
    r2 = aus.analyze_reset_token("https://app.example.edu.cn/reset?token=" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6")
    assert r2["token_length"] == 32 and not any(f["id"].startswith("reset_token_low") for f in r2["findings"])

    c = aus.analyze_session_cookies("Set-Cookie: JSESSIONID=abc; Path=/")
    ids4 = {f["id"] for f in c["findings"]}
    assert {"cookie_missing_httponly", "cookie_missing_secure", "cookie_missing_samesite"} <= ids4
    c2 = aus.analyze_session_cookies("Set-Cookie: JSESSIONID=abc; HttpOnly; Secure; SameSite=Lax")
    assert c2["finding_count"] == 0


def test_auto_auth_specialist_combines_and_tool_registered() -> None:
    tok = _make_jwt({"alg": "none"}, {"sub": "1"})
    res = aus.auto_auth_specialist(
        jwt_token=tok,
        oauth_url="https://auth.example.edu.cn/authorize?response_type=code",
        reset_url="https://app.example.edu.cn/reset?token=1234",
        set_cookie="Set-Cookie: SESSION=abc; Path=/",
    )
    assert res["ok"] is True
    assert set(res["sections"].keys()) == {"jwt", "oauth", "reset", "cookies"}
    assert res["finding_count"] >= 4
    assert res["findings"][0]["severity"] in ("critical", "high")
    assert "最小证据" in res["guidance"]
    assert aus.auto_auth_specialist()["ok"] is False

    names = set()
    for s in TOOL_SCHEMAS:
        fn = s.get("function") if isinstance(s.get("function"), dict) else s
        names.add(str(fn.get("name") or ""))
    assert "auth_specialist" in names
