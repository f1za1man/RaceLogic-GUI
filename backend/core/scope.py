"""Scope guard + authorization gate.

This is the GUI's main safety control, carried over from the original engine's
``racelogic/scope.py`` and extended for a discovery-driven workflow. Every URL
the pipeline is about to contact passes through :meth:`ScopeGuard.check` first.

Two independent checks are enforced:

1. **Host allowlist** - the only hosts in scope are the target host plus any the
   operator explicitly added. A request to any other host is refused, so a
   crawl that follows an off-site link can never leave the authorized target.
2. **Private-range block** - by default, requests to private / loopback / link
   local / cloud-metadata addresses are refused to reduce SSRF blast radius.
   The operator may opt into localhost testing (needed for the Flask lab and a
   local Juice Shop), which allowlists loopback for the chosen host only.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

# Cloud metadata + obvious internal endpoints that should never be contacted
# unless the operator is explicitly testing locally.
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata"}


class ScopeError(Exception):
    """Raised when a request targets a host outside the authorized scope."""


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _is_private_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Not a literal IP - resolve it. Fall back to "unknown" (treated as
        # public) if resolution fails, because the allowlist still gates it.
        try:
            resolved = socket.gethostbyname(host)
            ip = ipaddress.ip_address(resolved)
        except (socket.gaierror, ValueError, OSError):
            return False
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved


class ScopeGuard:
    def __init__(self, allowed_hosts: list[str], allow_local: bool = False):
        self.allowed = {h.lower() for h in allowed_hosts if h}
        self.allow_local = allow_local

    def in_scope(self, url: str) -> bool:
        try:
            self.check(url)
            return True
        except ScopeError:
            return False

    def check(self, url: str) -> None:
        host = host_of(url)
        if not host:
            raise ScopeError(f"Blocked: no host in URL {url!r}")

        if host not in self.allowed:
            raise ScopeError(
                f"Blocked: {host!r} is not in authorized scope "
                f"{sorted(self.allowed)}"
            )

        if host in _METADATA_HOSTS:
            raise ScopeError(f"Blocked: {host!r} is a cloud-metadata endpoint")

        if _is_private_ip(host) and not self.allow_local:
            raise ScopeError(
                f"Blocked: {host!r} resolves to a private/internal address. "
                f"Enable local testing in the scan options to allow this."
            )

    @classmethod
    def for_target(cls, target_url: str, extra_hosts: list[str] | None = None) -> "ScopeGuard":
        host = host_of(target_url)
        allow_local = _is_private_ip(host) or host in {"localhost", "127.0.0.1"}
        allowed = [host] + list(extra_hosts or [])
        return cls(allowed, allow_local=allow_local)
