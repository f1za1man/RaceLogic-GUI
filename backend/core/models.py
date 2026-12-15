"""Shared data models for the RaceLogic GUI pipeline.

These pydantic models are the contract that the seven backend modules pass
between each other, and the JSON shape the frontend consumes. They extend the
original engine's ResultSet idea to a generic, discovery-driven workflow that
can run against any authorized target rather than a fixed TOML file.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

# ----------------------------------------------------------------------------
# Discovery models (Modules 1, 2, 4)
# ----------------------------------------------------------------------------

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

# Business-operation categories the classifier recognises. "generic" is the
# fall-back for state-changing endpoints that do not match a known pattern.
Category = Literal[
    "payment",
    "wallet",
    "coupon",
    "inventory",
    "booking",
    "order",
    "account",
    "generic",
]

Source = Literal[
    "crawl-link",
    "html-form",
    "javascript",
    "openapi",
    "network",
    "manual",
]


class FormField(BaseModel):
    name: str
    type: str = "text"
    value: str = ""


class DiscoveredEndpoint(BaseModel):
    """One candidate endpoint found by the crawler / API discovery modules."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    url: str
    method: HttpMethod = "GET"
    source: Source = "crawl-link"
    # Where it was first seen (page URL or JS file), for the evidence trail.
    discovered_on: Optional[str] = None
    # Form / body fields, if known.
    fields: list[FormField] = Field(default_factory=list)
    content_type: Optional[str] = None
    sample_body: Optional[str] = None

    # Filled in by the classifier (Module 4).
    category: Category = "generic"
    sensitivity: int = 0  # 0..100, higher = more worth race-testing
    state_changing: bool = False
    classification_reasons: list[str] = Field(default_factory=list)

    def signature(self) -> str:
        return f"{self.method} {self.url}"


# ----------------------------------------------------------------------------
# Race-testing models (Modules 5, 6)
# ----------------------------------------------------------------------------

Mode = Literal["sequential", "concurrent", "single_packet"]


class RaceResponse(BaseModel):
    request_index: int
    status: int
    latency_ms: float = 0.0
    sent_offset_ms: float = 0.0
    body_sha1: str = ""
    body_len: int = 0
    body_snippet: str = ""
    # Any identifiers / numeric fields the analyzer pulled out of the body.
    extracted: dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None


class RaceBatch(BaseModel):
    """One batch of N identical requests sent in one timing mode, once."""

    mode: Mode
    concurrency: int
    run_id: int
    offset_spread_ms: float = 0.0
    responses: list[RaceResponse] = Field(default_factory=list)


class EndpointTest(BaseModel):
    """All timing-mode batches run against one endpoint."""

    endpoint: DiscoveredEndpoint
    batches: list[RaceBatch] = Field(default_factory=list)


# ----------------------------------------------------------------------------
# Findings / report models (Modules 6, 7)
# ----------------------------------------------------------------------------

Severity = Literal["critical", "high", "medium", "low", "info"]


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    title: str
    endpoint: str
    method: str
    category: Category
    severity: Severity
    confidence: Literal["confirmed", "probable", "possible", "inconclusive"]
    summary: str
    evidence: list[str] = Field(default_factory=list)
    # Per-mode success counts that produced the signal.
    signal: dict[str, Any] = Field(default_factory=dict)
    reproduction: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=lambda: ["CWE-362", "CWE-367"])


# ----------------------------------------------------------------------------
# Scan configuration + job state
# ----------------------------------------------------------------------------

AuthType = Literal["none", "bearer", "cookie", "login"]


class AuthConfig(BaseModel):
    type: AuthType = "none"
    # For type == "bearer": the raw token. For "cookie": a Cookie header value.
    token: Optional[str] = None
    cookie: Optional[str] = None
    header_name: str = "Authorization"
    # For type == "login": POST credentials to login_url and reuse the result.
    login_url: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    username_field: str = "email"
    password_field: str = "password"


class ScanConfig(BaseModel):
    target_url: str
    # The operator must affirm authorization; the scope guard enforces the host.
    authorized: bool = False
    auth: AuthConfig = Field(default_factory=AuthConfig)

    # Discovery limits (keep crawls polite and bounded).
    max_pages: int = 40
    max_depth: int = 2
    extra_hosts: list[str] = Field(default_factory=list)

    # Race-testing parameters.
    concurrency: int = 20
    runs: int = 5
    max_endpoints_to_test: int = 8
    modes: list[Mode] = Field(default_factory=lambda: ["sequential", "concurrent", "single_packet"])
    # Only test endpoints at or above this sensitivity. 0 lets everything through.
    min_sensitivity: int = 30

    # If false, discovery + classification run but no state-changing requests
    # are fired. Useful for a safe first pass on an unfamiliar target.
    active_testing: bool = True

    label: Optional[str] = None


ScanStatus = Literal["queued", "discovering", "classifying", "testing", "reporting", "done", "error", "cancelled"]


class ProgressEvent(BaseModel):
    ts: float = Field(default_factory=time.time)
    level: Literal["info", "ok", "warn", "error"] = "info"
    module: str = "engine"
    message: str


class ScanJob(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    config: ScanConfig
    status: ScanStatus = "queued"
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)
    percent: int = 0
    current_stage: str = "queued"
    error: Optional[str] = None

    endpoints: list[DiscoveredEndpoint] = Field(default_factory=list)
    tested: list[EndpointTest] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    log: list[ProgressEvent] = Field(default_factory=list)

    # Rolled-up counts for the dashboard.
    stats: dict[str, Any] = Field(default_factory=dict)

    def touch(self) -> None:
        self.updated_at = time.time()


class SavedTarget(BaseModel):
    """An entry in the reusable target list ("scan from list")."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:10])
    name: str
    url: str
    note: str = ""
    auth: AuthConfig = Field(default_factory=AuthConfig)
    created_at: float = Field(default_factory=time.time)
