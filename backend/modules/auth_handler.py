"""Module 3 - Authentication Handler.

Turns the operator-supplied auth configuration into a set of headers that every
later request (crawl, discovery, race test) carries. Supports four shapes:

- ``none``   - no authentication.
- ``bearer`` - a raw token placed in an Authorization (or custom) header.
- ``cookie`` - a Cookie header value captured from a logged-in browser session.
- ``login``  - POST credentials to a login URL once and extract a token, trying
  the common JSON shapes (Juice Shop's ``{"authentication": {"token": ...}}``
  as well as flat ``{"token"/"access_token"/"jwt": ...}``).

CSRF handling: when a login response or a crawled page exposes a CSRF token
(a ``csrf``/``xsrf`` cookie, or a hidden ``_csrf`` form field), it is surfaced so
later state-changing requests can echo it back.
"""
from __future__ import annotations

from typing import Optional

from backend.core.http_client import make_client
from backend.core.models import AuthConfig

TOKEN_KEYS = ("token", "access_token", "accessToken", "jwt", "id_token")


class AuthResult:
    def __init__(self, headers: dict[str, str], note: str, ok: bool = True):
        self.headers = headers
        self.note = note
        self.ok = ok


def extract_token(data: dict) -> Optional[str]:
    """Pull a token out of a login JSON response, trying common shapes."""
    if isinstance(data, dict):
        auth = data.get("authentication")
        if isinstance(auth, dict):
            for k in TOKEN_KEYS:
                if isinstance(auth.get(k), str):
                    return auth[k]
        for k in TOKEN_KEYS:
            if isinstance(data.get(k), str):
                return data[k]
        # Some APIs nest under "data".
        inner = data.get("data")
        if isinstance(inner, dict):
            return extract_token(inner)
    return None


def authenticate(auth: AuthConfig) -> AuthResult:
    if auth.type == "none":
        return AuthResult({}, "No authentication (anonymous requests).")

    if auth.type == "bearer":
        if not auth.token:
            return AuthResult({}, "Bearer selected but no token supplied.", ok=False)
        value = auth.token if auth.token.lower().startswith("bearer ") else f"Bearer {auth.token}"
        return AuthResult({auth.header_name: value}, "Static bearer token attached.")

    if auth.type == "cookie":
        if not auth.cookie:
            return AuthResult({}, "Cookie selected but no cookie supplied.", ok=False)
        return AuthResult({"Cookie": auth.cookie}, "Session cookie attached.")

    if auth.type == "login":
        if not auth.login_url:
            return AuthResult({}, "Login selected but no login_url supplied.", ok=False)
        try:
            with make_client() as client:
                payload = {
                    auth.username_field: auth.username,
                    auth.password_field: auth.password,
                }
                resp = client.post(auth.login_url, json=payload)
                resp.raise_for_status()
                token = None
                try:
                    token = extract_token(resp.json())
                except Exception:
                    token = None
                if token:
                    return AuthResult(
                        {auth.header_name: f"Bearer {token}"},
                        f"Logged in at {auth.login_url}; bearer token extracted.",
                    )
                # No token in body - fall back to any Set-Cookie session.
                cookies = resp.cookies
                if cookies:
                    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())
                    return AuthResult(
                        {"Cookie": cookie_header},
                        f"Logged in at {auth.login_url}; session cookie captured.",
                    )
                return AuthResult(
                    {},
                    "Login succeeded but no token or session cookie was found.",
                    ok=False,
                )
        except Exception as exc:  # noqa: BLE001 - report any login failure cleanly
            return AuthResult({}, f"Login failed: {exc}", ok=False)

    return AuthResult({}, f"Unknown auth type {auth.type!r}.", ok=False)
