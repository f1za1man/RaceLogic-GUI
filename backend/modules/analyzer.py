"""Module 6 - Response Analyzer.

Decides whether an endpoint's timing-mode batches look like a race condition,
and turns that judgement into a Finding. Unlike the original lab oracles - which
read fixed JSON keys such as ``applied`` or ``uses`` - this analyzer is generic
and works on any target by comparing behaviour *across* timing modes.

The core signal, straight from the project's methodology: a single-use action
run under tight timing should succeed *more often than the sequential baseline*.
For each mode it computes a "successful-action count" per run from several
independent signals, then compares the concurrent / single-packet modes against
sequential:

- **2xx success count** - how many requests in the batch were accepted.
- **distinct created-resource IDs** - different ``id``/``orderId``/``txId`` values
  in success bodies (duplicate resources created from one intended action).
- **numeric state going out of bounds** - a balance / stock / remaining field
  turning negative.

A finding is raised when a concurrent mode's success count exceeds the
sequential baseline (or exceeds 1 for a single-use operation). Everything is
reported as *probable / possible* and flagged for manual business-impact
verification - a timing signal is evidence, not proof.
"""
from __future__ import annotations

import json
import re
import statistics
from typing import Any, Optional

from backend.core.models import (
    Category,
    EndpointTest,
    Finding,
    Mode,
    RaceBatch,
    RaceResponse,
    Severity,
)

_ID_KEYS = ("id", "orderid", "order_id", "txid", "tx_id", "transactionid",
            "transaction_id", "paymentid", "payment_id", "reference", "ref", "uuid")
_NUM_KEYS = ("balance", "remaining", "stock", "quantity", "available", "funds", "amount")
_SUCCESS_WORDS = re.compile(r"\b(success|applied|accepted|confirmed|ok|created|processed|redeemed)\b", re.I)
_FAIL_WORDS = re.compile(r"\b(error|invalid|denied|rejected|already|used|expired|insufficient|fail|forbidden|conflict)\b", re.I)


def _parse_body(resp: RaceResponse) -> Optional[dict]:
    if not resp.body_snippet:
        return None
    # body_snippet is truncated; try to parse what we have.
    try:
        return json.loads(resp.body_snippet)
    except (json.JSONDecodeError, ValueError, TypeError):
        return None


def _is_success(resp: RaceResponse) -> bool:
    if resp.error is not None:
        return False
    if not (200 <= resp.status < 300):
        return False
    body = _parse_body(resp)
    if isinstance(body, dict):
        for key in ("ok", "success", "applied", "processed"):
            if body.get(key) is False:
                return False
    # A 2xx whose body screams failure but not success is treated as not-success.
    if resp.body_snippet and _FAIL_WORDS.search(resp.body_snippet) and not _SUCCESS_WORDS.search(resp.body_snippet):
        return False
    return True


def _extract(resp: RaceResponse) -> dict[str, Any]:
    out: dict[str, Any] = {}
    body = _parse_body(resp)
    if not isinstance(body, dict):
        return out
    lower = {str(k).lower(): v for k, v in body.items()}
    for k in _ID_KEYS:
        if k in lower and isinstance(lower[k], (str, int)):
            out["resource_id"] = str(lower[k])
            break
    for k in _NUM_KEYS:
        if k in lower and isinstance(lower[k], (int, float)):
            out["numeric"] = float(lower[k])
            out["numeric_key"] = k
            break
    return out


def _batch_success_count(batch: RaceBatch) -> int:
    return sum(1 for r in batch.responses if _is_success(r))


def _batch_distinct_ids(batch: RaceBatch) -> int:
    ids = set()
    for r in batch.responses:
        ex = _extract(r)
        if "resource_id" in ex:
            ids.add(ex["resource_id"])
    return len(ids)


def _batch_negative(batch: RaceBatch) -> bool:
    for r in batch.responses:
        ex = _extract(r)
        if "numeric" in ex and ex["numeric"] < 0:
            return True
    return False


def _mode_stats(test: EndpointTest, mode: Mode) -> dict[str, Any]:
    batches = [b for b in test.batches if b.mode == mode]
    if not batches:
        return {"present": False}
    successes = [_batch_success_count(b) for b in batches]
    distinct = [_batch_distinct_ids(b) for b in batches]
    negative = any(_batch_negative(b) for b in batches)
    spreads = [b.offset_spread_ms for b in batches]
    return {
        "present": True,
        "runs": len(batches),
        "success_counts": successes,
        "max_success": max(successes),
        "mean_success": round(statistics.mean(successes), 2),
        "runs_over_one": sum(1 for s in successes if s > 1),
        "max_distinct_ids": max(distinct) if distinct else 0,
        "negative_state": negative,
        "mean_spread_ms": round(statistics.mean(spreads), 3) if spreads else 0.0,
    }


def _severity_for(category: Category, confirmed_strength: int) -> Severity:
    high_value = {"payment", "wallet"}
    mid_value = {"coupon", "inventory", "order", "booking"}
    if category in high_value:
        return "critical" if confirmed_strength >= 2 else "high"
    if category in mid_value:
        return "high" if confirmed_strength >= 2 else "medium"
    return "medium" if confirmed_strength >= 2 else "low"


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _cap_severity(sev: Severity, floor: Severity) -> Severity:
    """Return `sev`, but no more severe than `floor` (e.g. cap a GET at medium)."""
    return sev if _SEV_RANK[sev] >= _SEV_RANK[floor] else floor


def analyze(test: EndpointTest) -> Optional[Finding]:
    ep = test.endpoint
    seq = _mode_stats(test, "sequential")
    con = _mode_stats(test, "concurrent")
    sp = _mode_stats(test, "single_packet")

    baseline = seq.get("max_success") if seq.get("present") else None
    concurrent_modes = [m for m in (con, sp) if m.get("present")]
    if not concurrent_modes:
        return None

    best_concurrent = max((m["max_success"] for m in concurrent_modes), default=0)
    any_over_one = any(m["runs_over_one"] > 0 for m in concurrent_modes)
    any_duplicate_ids = any(m["max_distinct_ids"] > 1 for m in concurrent_modes)
    any_negative = any(m["negative_state"] for m in concurrent_modes)

    # A credible race signal needs a *working single-use baseline*: the endpoint
    # must accept at least one request successfully in isolation. A baseline of 0
    # (or no sequential run at all) means the "successes" seen under concurrency
    # are not comparable - on live sites that is almost always CDN / anti-bot /
    # rate-limiter noise, not a race window - so no finding is raised.
    has_baseline = baseline is not None and baseline >= 1

    beats_baseline = has_baseline and best_concurrent > baseline
    single_use_breach = has_baseline and baseline == 1 and any_over_one and best_concurrent > 1
    dup_signal = has_baseline and any_duplicate_ids
    neg_signal = has_baseline and any_negative

    if not (beats_baseline or single_use_breach or dup_signal or neg_signal):
        return None

    # Confidence + strength.
    strength = 0
    evidence: list[str] = []
    if beats_baseline:
        strength += 1
        evidence.append(
            f"Concurrent timing accepted {best_concurrent} requests vs {baseline} "
            f"for the sequential baseline on the same endpoint."
        )
    if single_use_breach:
        strength += 1
        evidence.append(
            f"At least one concurrent batch accepted {best_concurrent} identical "
            f"requests where a single-use action should allow one."
        )
    if dup_signal:
        strength += 1
        evidence.append("Multiple distinct resource IDs were created from one intended action.")
    if neg_signal:
        strength += 1
        evidence.append("A balance/stock field went negative under concurrency (over-spend/oversell).")

    confidence = "probable" if (strength >= 1 and beats_baseline) else "possible"
    severity = _severity_for(ep.category, strength)

    # GET endpoints are almost always read-only status / polling routes; a genuine
    # state-changing race on a GET is unusual. Treat any GET signal as low
    # confidence and cap its severity so it can never surface as critical/high.
    if ep.method == "GET":
        confidence = "possible"
        severity = _cap_severity(severity, "medium")
        evidence.append(
            "GET endpoint: typically read-only. Confirm this request actually "
            "changes state on the server before treating the signal as a real race."
        )

    # The single-packet advantage note.
    if sp.get("present") and con.get("present"):
        if sp["max_success"] > con["max_success"]:
            evidence.append(
                "The synchronized single-packet mode beat naive concurrency "
                f"({sp['max_success']} vs {con['max_success']} accepted) - a race a "
                "naive scanner would have missed."
            )

    signal = {
        "sequential": seq,
        "concurrent": con,
        "single_packet": sp,
        "baseline_success": baseline,
        "best_concurrent_success": best_concurrent,
    }

    title = f"Possible {ep.category} race condition on {ep.method} {_short(ep.url)}"
    summary = (
        f"Under tight timing, {best_concurrent} identical requests were accepted "
        f"versus {baseline} for the sequential baseline. This pattern can indicate a "
        f"time-of-check/time-of-use race in a single-use {ep.category} operation and "
        f"should be confirmed manually before it is treated as a real finding."
    )

    return Finding(
        title=title,
        endpoint=ep.url,
        method=ep.method,
        category=ep.category,
        severity=severity,
        confidence=confidence,  # type: ignore[arg-type]
        summary=summary,
        evidence=evidence,
        signal=signal,
        reproduction=[
            f"Prepare {test.batches[0].concurrency} identical {ep.method} requests to {ep.url}.",
            "Send them sequentially and record how many succeed (the baseline).",
            "Send the same batch with synchronized (single-packet) timing.",
            "Compare the number of accepted/'success' responses between the two runs.",
            "A higher count under synchronized timing confirms the race window.",
        ],
        recommendations=[
            "Make the check and the state update one atomic operation (DB transaction or row-level lock).",
            "Add a unique constraint so the database itself refuses a duplicate single-use action.",
            "Do not rely on application-side checks alone to enforce a one-time limit.",
            "Log and alert on bursts of identical business operations from one principal.",
        ],
    )


def _short(url: str, limit: int = 60) -> str:
    return url if len(url) <= limit else url[: limit - 1] + "..."
