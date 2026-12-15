"""Shared HTTP helpers: a configured httpx client factory and small utilities.

Everything the pipeline sends goes out with a clear, generic User-Agent so a
target's operator can identify the scanner in their logs. No user identity or
project detail is ever attached to an outbound request.
"""
from __future__ import annotations

import hashlib

import httpx

USER_AGENT = "RaceLogic-Scanner/1.0 (+business-logic race condition testing)"

DEFAULT_TIMEOUT = httpx.Timeout(15.0, connect=10.0)


def make_client(headers: dict[str, str] | None = None, follow_redirects: bool = True) -> httpx.Client:
    base_headers = {"User-Agent": USER_AGENT}
    if headers:
        base_headers.update(headers)
    return httpx.Client(
        headers=base_headers,
        timeout=DEFAULT_TIMEOUT,
        follow_redirects=follow_redirects,
        verify=False,  # testing targets often use self-signed certs; scope still gates hosts
    )


def sha1(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


def snippet(text: str, limit: int = 240) -> str:
    text = (text or "").strip().replace("\n", " ").replace("\r", " ")
    return text[:limit]
