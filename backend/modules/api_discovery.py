"""Module 2 - API Endpoint Discovery.

Finds API routes the crawler's link-walk alone would miss, from four sources:

1. **OpenAPI / Swagger** - probes a list of well-known documentation paths
   (``/openapi.json``, ``/swagger.json``, ``/v2/api-docs`` ...) and, if one is
   served, reads every path + method straight out of the spec. This is the
   richest and most reliable source when it exists.
2. **JavaScript files** - downloads each discovered script and mines it for
   URL-ish string literals and ``fetch`` / ``axios`` / ``XMLHttpRequest`` call
   targets, keeping the ones that look like API paths.
3. **Inline scripts** - the same mining, over inline ``<script>`` blocks.
4. **HTML forms** - carried straight through from the crawler as endpoints.

Everything is normalised to absolute URLs, de-duplicated by (method, url), and
filtered through the scope guard.
"""
from __future__ import annotations

import json
import re
from typing import Callable, Iterable, Optional
from urllib.parse import urljoin, urlparse

from backend.core.http_client import make_client
from backend.core.models import DiscoveredEndpoint, FormField
from backend.core.scope import ScopeGuard

Logger = Callable[[str, str], None]

# Common locations an API self-documents at.
OPENAPI_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api-docs",
    "/api/swagger.json",
    "/api/openapi.json",
    "/.well-known/openapi.json",
]

# A path that looks like an API route rather than a static asset or page.
_API_HINT = re.compile(r"/(api|rest|v\d+|graphql|rpc|service|internal|auth|users?|orders?|"
                       r"payments?|cart|basket|wallet|coupons?|checkout|bookings?)\b", re.I)

# String literals inside JS that look like a path or URL.
_URL_LITERAL = re.compile(r"""["'`](https?://[^"'`\s]+|/[A-Za-z0-9_\-/.{}:]{2,})["'`]""")

# fetch("...") / axios.get("...") / $.post("...") style call targets.
_CALL_TARGET = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|patch|delete|request)|open)\s*\(\s*["'`]([^"'`]+)["'`]""",
    re.I,
)
_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4", ".pdf")


class ApiDiscovery:
    def __init__(
        self,
        guard: ScopeGuard,
        base_url: str,
        headers: dict[str, str] | None = None,
        log: Optional[Logger] = None,
    ):
        self.guard = guard
        self.base_url = base_url
        self.headers = headers or {}
        self.log = log or (lambda level, msg: None)

    # -- public ------------------------------------------------------------
    def discover(
        self,
        js_files: Iterable[str],
        inline_scripts: Iterable[str],
    ) -> list[DiscoveredEndpoint]:
        found: dict[tuple[str, str], DiscoveredEndpoint] = {}

        for ep in self._from_openapi():
            found[(ep.method, ep.url)] = ep

        with make_client(self.headers) as client:
            for js in js_files:
                try:
                    resp = client.get(js)
                    text = resp.text
                except Exception as exc:  # noqa: BLE001
                    self.log("warn", f"api: could not fetch {js}: {exc}")
                    continue
                for ep in self._mine_text(text, origin=js):
                    found.setdefault((ep.method, ep.url), ep)

        for i, block in enumerate(inline_scripts):
            for ep in self._mine_text(block, origin=f"{self.base_url}#inline-{i}"):
                found.setdefault((ep.method, ep.url), ep)

        endpoints = list(found.values())
        self.log("ok", f"api: {len(endpoints)} candidate API endpoints discovered")
        return endpoints

    # -- OpenAPI -----------------------------------------------------------
    def _from_openapi(self) -> list[DiscoveredEndpoint]:
        root = f"{urlparse(self.base_url).scheme}://{urlparse(self.base_url).netloc}"
        with make_client(self.headers) as client:
            for path in OPENAPI_PATHS:
                url = root + path
                if not self.guard.in_scope(url):
                    continue
                try:
                    resp = client.get(url)
                except Exception:
                    continue
                if resp.status_code != 200:
                    continue
                try:
                    spec = resp.json()
                except (json.JSONDecodeError, ValueError):
                    continue
                if not isinstance(spec, dict) or "paths" not in spec:
                    continue
                self.log("ok", f"api: OpenAPI spec found at {path}")
                return self._parse_openapi(spec, root)
        return []

    def _parse_openapi(self, spec: dict, root: str) -> list[DiscoveredEndpoint]:
        endpoints: list[DiscoveredEndpoint] = []
        servers = spec.get("servers") or []
        server_base = ""
        if servers and isinstance(servers[0], dict):
            server_base = servers[0].get("url", "") or ""
        base_path = spec.get("basePath", "") or ""

        for raw_path, item in (spec.get("paths") or {}).items():
            if not isinstance(item, dict):
                continue
            joined = (server_base or root).rstrip("/") + base_path + raw_path
            if not joined.startswith("http"):
                joined = urljoin(root, base_path + raw_path)
            if not self.guard.in_scope(joined):
                continue
            for method, op in item.items():
                m = method.upper()
                if m not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                fields = self._openapi_fields(op if isinstance(op, dict) else {})
                endpoints.append(
                    DiscoveredEndpoint(
                        url=joined,
                        method=m,  # type: ignore[arg-type]
                        source="openapi",
                        discovered_on="OpenAPI spec",
                        fields=fields,
                        content_type="application/json" if fields else None,
                    )
                )
        return endpoints

    def _openapi_fields(self, op: dict) -> list[FormField]:
        fields: list[FormField] = []
        for p in op.get("parameters", []) or []:
            if isinstance(p, dict) and p.get("name"):
                fields.append(FormField(name=p["name"], type=str(p.get("in", "query"))))
        return fields

    # -- JS / inline mining ------------------------------------------------
    def _mine_text(self, text: str, origin: str) -> list[DiscoveredEndpoint]:
        candidates: set[str] = set()
        for m in _URL_LITERAL.finditer(text):
            candidates.add(m.group(1))
        for m in _CALL_TARGET.finditer(text):
            candidates.add(m.group(1))

        endpoints: list[DiscoveredEndpoint] = []
        for raw in candidates:
            raw = raw.strip()
            if not raw or raw.startswith(("data:", "blob:", "mailto:", "//")):
                continue
            if any(raw.lower().split("?")[0].endswith(ext) for ext in _STATIC_EXT):
                continue
            if not (raw.startswith("http") or raw.startswith("/")):
                continue
            if not _API_HINT.search(raw) and not raw.startswith("http"):
                # Keep only path-like strings that look like API routes.
                if raw.count("/") < 2:
                    continue
            url = urljoin(self.base_url, raw)
            if not self.guard.in_scope(url):
                continue
            endpoints.append(
                DiscoveredEndpoint(
                    url=url,
                    method="GET",
                    source="javascript",
                    discovered_on=origin,
                )
            )
        return endpoints
