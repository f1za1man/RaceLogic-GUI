"""Scan orchestrator - wires the seven modules into one pipeline.

Pipeline, in order:

  (3) authenticate  ->  (1) crawl  ->  (2) API discovery  ->  (4) classify
  ->  (5) race test selected endpoints  ->  (6) analyze  ->  (7) report

Each stage reports progress through the ScanJob's log and percent so the GUI
can show a live view. The whole thing is driven by a single ScanConfig and
protected by the scope guard + authorization gate at every network step.
"""
from __future__ import annotations

import time
from typing import Callable

from backend.core.models import (
    DiscoveredEndpoint,
    Finding,
    ProgressEvent,
    ScanConfig,
    ScanJob,
)
from urllib.parse import urlparse

from backend.core.http_client import make_client
from backend.core.scope import ScopeGuard, host_of
from backend.modules import analyzer
from backend.modules.api_discovery import ApiDiscovery
from backend.modules.auth_handler import authenticate
from backend.modules.classifier import classify_all
from backend.modules.crawler import Crawler
from backend.modules.race_engine import RaceEngine
from backend.modules.reporter import build_summary

# A callback the store uses to persist the job after each update.
Persist = Callable[[ScanJob], None]


class Scanner:
    def __init__(self, job: ScanJob, persist: Persist | None = None):
        self.job = job
        self.persist = persist or (lambda j: None)
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    # -- progress helpers --------------------------------------------------
    def _log(self, level: str, message: str, module: str = "engine") -> None:
        self.job.log.append(ProgressEvent(level=level, module=module, message=message))
        self.job.touch()
        self.persist(self.job)

    def _stage(self, status, stage: str, percent: int) -> None:
        self.job.status = status
        self.job.current_stage = stage
        self.job.percent = percent
        self.job.touch()
        self.persist(self.job)

    def _check_cancel(self) -> None:
        if self._cancelled:
            raise _Cancelled()

    def _detect_reset(self, guard, cfg, headers, endpoints) -> str | None:
        """Find a state-reset endpoint for cleaner multi-run testing.

        Only runs against local/lab targets (the scope guard's allow_local flag),
        never against remote production hosts. It first looks for a discovered
        endpoint whose path mentions 'reset', then probes a couple of common lab
        reset paths. Lets single-use resources start each batch fresh so the
        per-run numbers mean something.
        """
        if not guard.allow_local:
            return None
        parsed = urlparse(cfg.target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        candidates = [e.url for e in endpoints if "reset" in urlparse(e.url).path.lower()]
        candidates += [origin + p for p in ("/reset", "/api/reset", "/_lab/reset")]
        seen = set()
        with make_client(headers) as client:
            for url in candidates:
                if url in seen or not guard.in_scope(url):
                    continue
                seen.add(url)
                try:
                    resp = client.post(url)
                except Exception:
                    continue
                if resp.status_code < 500 and resp.status_code != 404:
                    self._log("info", f"engine: using reset endpoint {url} (local lab mode)", "race-engine")
                    return url
        return None

    # -- main --------------------------------------------------------------
    def run(self) -> None:
        cfg = self.job.config
        try:
            if cfg.active_testing and not cfg.authorized:
                raise ValueError(
                    "Active testing requires authorization. Tick the authorization box, "
                    "or switch off active testing for a discovery-only scan."
                )

            guard = ScopeGuard.for_target(cfg.target_url, cfg.extra_hosts)
            guard.check(cfg.target_url)  # fail fast if the target itself is out of scope

            # (3) Authentication ------------------------------------------
            self._stage("discovering", "Authenticating", 5)
            auth = authenticate(cfg.auth)
            self._log("ok" if auth.ok else "warn", f"auth: {auth.note}", "auth")
            headers = auth.headers

            # (1) Crawl ---------------------------------------------------
            self._stage("discovering", "Crawling target", 12)
            self._log("info", f"crawl: starting at {cfg.target_url}", "crawler")
            crawler = Crawler(
                guard, headers=headers, max_pages=cfg.max_pages,
                max_depth=cfg.max_depth, log=lambda l, m: self._log(l, m, "crawler"),
            )
            crawl = crawler.crawl(cfg.target_url)
            self._check_cancel()

            # (2) API discovery -------------------------------------------
            self._stage("discovering", "Discovering API endpoints", 28)
            disco = ApiDiscovery(
                guard, cfg.target_url, headers=headers,
                log=lambda l, m: self._log(l, m, "api-discovery"),
            )
            api_endpoints = disco.discover(crawl.js_files, crawl.inline_scripts)
            self._check_cancel()

            # Merge forms + API endpoints, de-duplicate by signature.
            merged: dict[str, DiscoveredEndpoint] = {}
            for ep in crawl.forms + api_endpoints:
                merged.setdefault(ep.signature(), ep)
            endpoints = list(merged.values())
            self._log("ok", f"discovery: {len(endpoints)} unique endpoints", "engine")

            # (4) Classify ------------------------------------------------
            self._stage("classifying", "Classifying endpoints", 40)
            endpoints = classify_all(endpoints)
            self.job.endpoints = endpoints
            top = [e for e in endpoints if e.sensitivity >= cfg.min_sensitivity and e.state_changing]
            self._log(
                "ok",
                f"classifier: {len(top)} endpoints at/above sensitivity "
                f"{cfg.min_sensitivity} marked for testing",
                "classifier",
            )
            self.persist(self.job)

            # (5) + (6) Test + analyze ------------------------------------
            if not cfg.active_testing:
                self._log("warn", "Active testing disabled - discovery only.", "engine")
            else:
                to_test = top[: cfg.max_endpoints_to_test]
                reset_url = self._detect_reset(guard, cfg, headers, endpoints)
                engine = RaceEngine(
                    guard, headers=headers, concurrency=cfg.concurrency,
                    runs=cfg.runs, modes=cfg.modes, reset_url=reset_url,
                    log=lambda l, m: self._log(l, m, "race-engine"),
                )
                total = len(to_test) or 1
                for i, ep in enumerate(to_test):
                    self._check_cancel()
                    pct = 45 + int((i / total) * 45)
                    self._stage("testing", f"Race-testing {ep.method} {ep.url}", pct)
                    try:
                        test = engine.test_endpoint(ep)
                    except Exception as exc:  # noqa: BLE001
                        self._log("warn", f"engine: skipped {ep.url}: {exc}", "race-engine")
                        continue
                    self.job.tested.append(test)
                    finding = analyzer.analyze(test)
                    if finding:
                        self.job.findings.append(finding)
                        self._log(
                            "warn",
                            f"analyzer: {finding.severity.upper()} signal on {ep.method} {ep.url}",
                            "analyzer",
                        )
                    else:
                        self._log("ok", f"analyzer: no race signal on {ep.url}", "analyzer")
                    self.persist(self.job)

            # (7) Report --------------------------------------------------
            self._stage("reporting", "Generating report", 95)
            self.job.stats = build_summary(self.job)
            self._log(
                "ok",
                f"report: {self.job.stats['findings']} findings across "
                f"{self.job.stats['endpoints_tested']} tested endpoints",
                "reporter",
            )

            self._stage("done", "Completed", 100)
            self._log("ok", "Scan complete.", "engine")

        except _Cancelled:
            self._stage("cancelled", "Cancelled", self.job.percent)
            self._log("warn", "Scan cancelled by operator.", "engine")
        except Exception as exc:  # noqa: BLE001
            self.job.error = str(exc)
            self._stage("error", "Error", self.job.percent)
            self._log("error", f"Scan failed: {exc}", "engine")


class _Cancelled(Exception):
    pass
