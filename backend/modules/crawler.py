"""Module 1 - Website Crawler.

Starting from a single target URL, the crawler walks the site breadth-first
(same-origin only, bounded by max pages and depth) and collects the raw
material the later modules need:

- navigable pages (``<a href>``)
- HTML forms (action, method, and their input fields)
- JavaScript files (``<script src>``) for the API-discovery module to mine
- inline script blocks (also mined for endpoints)

Every URL is passed through the scope guard before it is fetched, so the crawl
can never follow a link off the authorized target.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import urldefrag, urljoin, urlparse

from bs4 import BeautifulSoup

from backend.core.http_client import make_client
from backend.core.models import DiscoveredEndpoint, FormField
from backend.core.scope import ScopeGuard, host_of

Logger = Callable[[str, str], None]  # (level, message)


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)
    js_files: list[str] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    forms: list[DiscoveredEndpoint] = field(default_factory=list)
    page_bodies: dict[str, str] = field(default_factory=dict)


def _same_registrable(a: str, b: str) -> bool:
    """Treat ``example.com`` and ``www.example.com`` as the same site."""
    a, b = a.lower(), b.lower()
    return a == b or a.lstrip("www.") == b.lstrip("www.")


class Crawler:
    def __init__(
        self,
        guard: ScopeGuard,
        headers: dict[str, str] | None = None,
        max_pages: int = 40,
        max_depth: int = 2,
        log: Optional[Logger] = None,
    ):
        self.guard = guard
        self.headers = headers or {}
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.log = log or (lambda level, msg: None)

    def crawl(self, start_url: str) -> CrawlResult:
        result = CrawlResult()
        start_host = host_of(start_url)
        seen: set[str] = set()
        queue: list[tuple[str, int]] = [(start_url, 0)]

        with make_client(self.headers) as client:
            while queue and len(result.pages) < self.max_pages:
                url, depth = queue.pop(0)
                url, _ = urldefrag(url)
                if url in seen:
                    continue
                seen.add(url)

                if not self.guard.in_scope(url):
                    continue

                try:
                    resp = client.get(url)
                except Exception as exc:  # noqa: BLE001
                    self.log("warn", f"crawl: could not fetch {url}: {exc}")
                    continue

                ctype = resp.headers.get("content-type", "")
                if "text/html" not in ctype and not url.endswith((".html", "/")):
                    # Still record non-HTML (e.g. a JSON index) but don't parse links.
                    continue

                html = resp.text
                result.pages.append(url)
                result.page_bodies[url] = html
                self.log("info", f"crawl: fetched {url} ({len(html)} bytes)")

                soup = BeautifulSoup(html, "html.parser")
                self._collect_scripts(url, soup, result)
                self._collect_forms(url, soup, result)

                if depth < self.max_depth:
                    for link in self._collect_links(url, soup):
                        lh = host_of(link)
                        if lh and _same_registrable(lh, start_host) and link not in seen:
                            queue.append((link, depth + 1))

        # De-duplicate JS files.
        result.js_files = sorted(set(result.js_files))
        self.log(
            "ok",
            f"crawl: {len(result.pages)} pages, {len(result.forms)} forms, "
            f"{len(result.js_files)} JS files",
        )
        return result

    def _collect_links(self, base: str, soup: BeautifulSoup) -> list[str]:
        links = []
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith(("mailto:", "tel:", "javascript:", "#")):
                continue
            links.append(urljoin(base, href))
        return links

    def _collect_scripts(self, base: str, soup: BeautifulSoup, result: CrawlResult) -> None:
        for s in soup.find_all("script"):
            src = s.get("src")
            if src:
                full = urljoin(base, src.strip())
                if self.guard.in_scope(full):
                    result.js_files.append(full)
            elif s.string:
                result.inline_scripts.append(s.string)

    def _collect_forms(self, base: str, soup: BeautifulSoup, result: CrawlResult) -> None:
        for form in soup.find_all("form"):
            action = form.get("action") or base
            url = urljoin(base, action.strip())
            if not self.guard.in_scope(url):
                continue
            method = (form.get("method") or "GET").upper()
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                method = "POST"

            fields: list[FormField] = []
            for el in form.find_all(["input", "textarea", "select"]):
                name = el.get("name")
                if not name:
                    continue
                fields.append(
                    FormField(
                        name=name,
                        type=el.get("type", el.name),
                        value=el.get("value", "") or "",
                    )
                )

            result.forms.append(
                DiscoveredEndpoint(
                    url=url,
                    method=method,  # type: ignore[arg-type]
                    source="html-form",
                    discovered_on=base,
                    fields=fields,
                    content_type="application/x-www-form-urlencoded",
                )
            )
