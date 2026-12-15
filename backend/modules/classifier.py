"""Module 4 - Endpoint Classifier.

Decides which discovered endpoints are worth race-testing and why. Each
endpoint is scored for *sensitivity* (0-100) and tagged with a business
*category*. The signal comes from three cheap, explainable heuristics:

1. **Method** - state-changing verbs (POST/PUT/PATCH/DELETE) are the ones a race
   can corrupt; pure GETs are usually read-only and score low.
2. **Path keywords** - ``/checkout``, ``/coupon``, ``/wallet/withdraw``,
   ``/transfer``, ``/book`` and friends map to the categories the tool targets.
3. **Form / body fields** - fields like ``amount``, ``coupon``, ``quantity``
   reinforce the category even when the path is opaque.

The output drives the race engine: higher-sensitivity, state-changing endpoints
are tested first, bounded by the scan's ``max_endpoints_to_test``.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from backend.core.models import Category, DiscoveredEndpoint

# category -> (compiled keyword regex, base sensitivity contribution)
_CATEGORY_RULES: list[tuple[Category, re.Pattern[str], int]] = [
    ("payment", re.compile(r"pay(ment)?|checkout|charge|billing|invoice|transaction|stripe|paypal", re.I), 45),
    ("wallet", re.compile(r"wallet|balance|withdraw|deposit|transfer|topup|top-up|funds?|credits?", re.I), 45),
    ("coupon", re.compile(r"coupon|voucher|promo|discount|giftcard|gift-card|redeem|referral", re.I), 40),
    ("inventory", re.compile(r"stock|inventory|reserve|quantity|sku|availab", re.I), 35),
    ("booking", re.compile(r"book(ing)?|reserv|seat|ticket|appointment|slot|schedule", re.I), 35),
    ("order", re.compile(r"order|cart|basket|purchase|buy|checkout", re.I), 30),
    ("account", re.compile(r"account|profile|register|signup|sign-up|password|email|settings?|kyc|verify", re.I), 20),
]

_FIELD_HINTS = re.compile(r"amount|price|coupon|voucher|promo|quantity|qty|balance|"
                          r"wallet|token|idempotenc|order|seat|stock", re.I)

_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# GET paths that still change state (action-in-URL designs).
_GET_ACTION = re.compile(r"redeem|apply|withdraw|transfer|confirm|checkout|book|reserve|cancel|delete|add", re.I)


def classify(endpoint: DiscoveredEndpoint) -> DiscoveredEndpoint:
    path = urlparse(endpoint.url).path
    haystack = f"{path} {' '.join(f.name for f in endpoint.fields)}"
    reasons: list[str] = []
    score = 0
    category: Category = "generic"
    best = 0

    for cat, pattern, weight in _CATEGORY_RULES:
        if pattern.search(haystack):
            if weight > best:
                best = weight
                category = cat
            score += weight
            reasons.append(f"path/fields match '{cat}' pattern")

    # Method weighting.
    if endpoint.method in _STATE_CHANGING_METHODS:
        score += 25
        state_changing = True
        reasons.append(f"state-changing method {endpoint.method}")
    elif endpoint.method == "GET" and _GET_ACTION.search(path):
        score += 20
        state_changing = True
        reasons.append("GET with an action verb in the path (state-changing design)")
    else:
        state_changing = False

    # Field hints.
    if any(_FIELD_HINTS.search(f.name) for f in endpoint.fields):
        score += 10
        reasons.append("sensitive field name present")

    # OpenAPI / form sources are higher-signal than a scraped JS string.
    if endpoint.source in ("openapi", "html-form"):
        score += 5

    endpoint.category = category
    endpoint.sensitivity = max(0, min(100, score))
    endpoint.state_changing = state_changing
    endpoint.classification_reasons = reasons or ["no sensitive pattern matched"]
    return endpoint


def classify_all(endpoints: list[DiscoveredEndpoint]) -> list[DiscoveredEndpoint]:
    classified = [classify(e) for e in endpoints]
    classified.sort(key=lambda e: (e.state_changing, e.sensitivity), reverse=True)
    return classified
