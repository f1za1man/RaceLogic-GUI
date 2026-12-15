"""Module 7 - Report Generator.

Rolls the findings and discovery data for one scan into (a) a machine-readable
JSON report and (b) a standalone, self-contained HTML report the operator can
hand to a stakeholder. The HTML has no external dependencies so it opens from
disk anywhere.
"""
from __future__ import annotations

import html
import json
import time
from datetime import datetime, timezone
from typing import Any

from backend.core.models import Finding, ScanJob

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_COLOR = {
    "critical": "#e5484d",
    "high": "#f76808",
    "medium": "#ffb224",
    "low": "#46a758",
    "info": "#8b8d98",
}


def build_summary(job: ScanJob) -> dict[str, Any]:
    by_sev: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    for f in job.findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
    return {
        "endpoints_discovered": len(job.endpoints),
        "endpoints_tested": len(job.tested),
        "findings": len(job.findings),
        "by_severity": by_sev,
        "by_category": by_cat,
        "state_changing": sum(1 for e in job.endpoints if e.state_changing),
    }


def to_json_report(job: ScanJob) -> dict[str, Any]:
    findings = sorted(job.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))
    return {
        "tool": "RaceLogic GUI",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": job.config.target_url,
        "label": job.config.label,
        "summary": build_summary(job),
        "findings": [f.model_dump() for f in findings],
        "discovered_endpoints": [e.model_dump() for e in job.endpoints],
        "disclaimer": (
            "Detection signals indicate a probable race condition and require "
            "manual business-impact verification before being treated as confirmed. "
            "Only test systems you are authorized to assess."
        ),
    }


def to_html_report(job: ScanJob) -> str:
    summary = build_summary(job)
    findings = sorted(job.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    sev_chips = "".join(
        f'<span class="chip" style="background:{_SEV_COLOR[s]}22;color:{_SEV_COLOR[s]};'
        f'border:1px solid {_SEV_COLOR[s]}55">{summary["by_severity"].get(s,0)} {s}</span>'
        for s in ("critical", "high", "medium", "low")
    )

    rows = []
    for f in findings:
        color = _SEV_COLOR.get(f.severity, "#8b8d98")
        evidence = "".join(f"<li>{html.escape(e)}</li>" for e in f.evidence)
        repro = "".join(f"<li>{html.escape(r)}</li>" for r in f.reproduction)
        recs = "".join(f"<li>{html.escape(r)}</li>" for r in f.recommendations)
        rows.append(f"""
        <div class="finding">
          <div class="finding-head">
            <span class="sev" style="background:{color}">{f.severity.upper()}</span>
            <h3>{html.escape(f.title)}</h3>
          </div>
          <div class="meta">
            <span><b>Endpoint:</b> {html.escape(f.method)} {html.escape(f.endpoint)}</span>
            <span><b>Category:</b> {html.escape(f.category)}</span>
            <span><b>Confidence:</b> {html.escape(f.confidence)}</span>
            <span><b>CWE:</b> {html.escape(", ".join(f.cwe))}</span>
          </div>
          <p>{html.escape(f.summary)}</p>
          <h4>Evidence</h4><ul>{evidence}</ul>
          <h4>Reproduction</h4><ol>{repro}</ol>
          <h4>Recommendations</h4><ul>{recs}</ul>
        </div>""")

    findings_html = "\n".join(rows) if rows else (
        '<p class="empty">No race-condition signals were raised on the tested endpoints.</p>'
    )

    disc_rows = "".join(
        f"<tr><td>{html.escape(e.method)}</td><td>{html.escape(e.url)}</td>"
        f"<td>{html.escape(e.category)}</td><td>{e.sensitivity}</td>"
        f"<td>{html.escape(e.source)}</td></tr>"
        for e in sorted(job.endpoints, key=lambda x: x.sensitivity, reverse=True)[:60]
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RaceLogic Report - {html.escape(job.config.target_url)}</title>
<style>
 * {{ box-sizing: border-box; }}
 body {{ font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
        margin:0; background:#0d1017; color:#e6e8ee; line-height:1.55; }}
 .wrap {{ max-width: 980px; margin: 0 auto; padding: 32px 24px 80px; }}
 h1 {{ font-size: 24px; margin:0 0 4px; }}
 .sub {{ color:#8b8d98; font-size:13px; margin-bottom:24px; }}
 .cards {{ display:grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:20px 0; }}
 .card {{ background:#161a23; border:1px solid #232834; border-radius:12px; padding:16px; }}
 .card .n {{ font-size:28px; font-weight:700; }}
 .card .l {{ color:#8b8d98; font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
 .chips {{ display:flex; gap:8px; flex-wrap:wrap; margin: 8px 0 24px; }}
 .chip {{ padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; }}
 .finding {{ background:#161a23; border:1px solid #232834; border-radius:12px; padding:20px; margin-bottom:16px; }}
 .finding-head {{ display:flex; align-items:center; gap:12px; }}
 .finding-head h3 {{ margin:0; font-size:17px; }}
 .sev {{ color:#0d1017; font-weight:800; font-size:11px; padding:3px 8px; border-radius:6px; }}
 .meta {{ display:flex; flex-wrap:wrap; gap:16px; color:#aeb2bd; font-size:13px; margin:12px 0; }}
 h4 {{ margin:14px 0 6px; font-size:13px; text-transform:uppercase; letter-spacing:.04em; color:#8b8d98; }}
 ul,ol {{ margin:0; padding-left:20px; }}
 table {{ width:100%; border-collapse:collapse; font-size:13px; }}
 th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #232834; }}
 th {{ color:#8b8d98; font-weight:600; }}
 .empty {{ color:#8b8d98; }}
 .note {{ background:#1a1410; border:1px solid #f7680833; color:#ffb98a; padding:12px 16px; border-radius:10px; font-size:13px; margin-top:28px; }}
</style></head>
<body><div class="wrap">
 <h1>RaceLogic - Business-Logic Race Condition Report</h1>
 <div class="sub">Target: {html.escape(job.config.target_url)} &middot; Generated {generated}</div>
 <div class="cards">
   <div class="card"><div class="n">{summary['endpoints_discovered']}</div><div class="l">Endpoints discovered</div></div>
   <div class="card"><div class="n">{summary['endpoints_tested']}</div><div class="l">Endpoints tested</div></div>
   <div class="card"><div class="n">{summary['state_changing']}</div><div class="l">State-changing</div></div>
   <div class="card"><div class="n">{summary['findings']}</div><div class="l">Findings</div></div>
 </div>
 <div class="chips">{sev_chips}</div>
 <h2>Findings</h2>
 {findings_html}
 <h2 style="margin-top:32px">Discovered endpoints (top 60)</h2>
 <table><thead><tr><th>Method</th><th>URL</th><th>Category</th><th>Sensitivity</th><th>Source</th></tr></thead>
 <tbody>{disc_rows}</tbody></table>
 <div class="note"><b>Verification required.</b> Detection signals indicate a probable race condition
 and must be manually confirmed for business impact before being treated as a confirmed vulnerability.
 Only test systems you are authorized to assess.</div>
</div></body></html>"""
