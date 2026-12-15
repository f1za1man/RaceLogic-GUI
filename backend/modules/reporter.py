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
    "critical": "#ff3b3b",
    "high": "#ff7a1a",
    "medium": "#ffc400",
    "low": "#1fd1a3",
    "info": "#6b6b70",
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
          <div class="rail" style="background:{color}">{f.severity.upper()}</div>
          <div class="fbody">
            <h3>{html.escape(f.title)}</h3>
            <div class="meta">
              <span><b>Endpoint</b> {html.escape(f.method)} {html.escape(f.endpoint)}</span>
              <span><b>Category</b> {html.escape(f.category)}</span>
              <span><b>Confidence</b> {html.escape(f.confidence)}</span>
              <span><b>CWE</b> {html.escape(" ".join(f.cwe))}</span>
            </div>
            <p>{html.escape(f.summary)}</p>
            <h4>Evidence</h4><ul>{evidence}</ul>
            <h4>Reproduction</h4><ol>{repro}</ol>
            <h4>Recommendations</h4><ul>{recs}</ul>
          </div>
        </div>""")

    findings_html = "\n".join(rows) if rows else (
        '<p class="empty">No race-condition signals were raised on the tested endpoints.</p>'
    )

    disc_rows = "".join(
        f"<tr><td>{html.escape(e.method)}</td><td class='u'>{html.escape(e.url)}</td>"
        f"<td>{html.escape(e.category)}</td><td>{e.sensitivity}</td>"
        f"<td>{html.escape(e.source)}</td></tr>"
        for e in sorted(job.endpoints, key=lambda x: x.sensitivity, reverse=True)[:60]
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RACELOGIC REPORT // {html.escape(job.config.target_url)}</title>
<style>
 * {{ box-sizing: border-box; }}
 body {{ font-family: "JetBrains Mono","IBM Plex Mono",ui-monospace,Consolas,monospace;
        margin:0; background:#0a0a0a; color:#f2f2ef; line-height:1.55; font-size:13px; }}
 .wrap {{ max-width: 960px; margin: 0 auto; padding: 36px 24px 90px; }}
 .kick {{ color:#c8f31e; font-size:10px; letter-spacing:3px; text-transform:uppercase; margin-bottom:10px; }}
 h1 {{ font-size:20px; margin:0 0 6px; letter-spacing:1px; text-transform:uppercase; }}
 h2 {{ font-size:12px; letter-spacing:2px; text-transform:uppercase; margin:34px 0 14px;
       padding-bottom:10px; border-bottom:1px solid #242427; }}
 h2::before {{ content:"// "; color:#c8f31e; }}
 .sub {{ color:#5a5a5f; font-size:11px; margin-bottom:26px; text-transform:uppercase; letter-spacing:1.5px; }}
 .cards {{ display:grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap:0;
           margin:20px 0; border:1px solid #242427; }}
 .card {{ background:#0f0f10; border-right:1px solid #242427; padding:16px; }}
 .card:last-child {{ border-right:0; }}
 .card .n {{ font-size:28px; font-weight:700; font-variant-numeric:tabular-nums; }}
 .card .l {{ color:#5a5a5f; font-size:9.5px; text-transform:uppercase; letter-spacing:1.5px; margin-top:6px; }}
 .chips {{ display:flex; gap:8px; flex-wrap:wrap; margin: 8px 0 24px; }}
 .chip {{ padding:5px 10px; font-size:10px; font-weight:700; text-transform:uppercase; letter-spacing:1px; }}
 .finding {{ background:#000; border:1px solid #242427; margin-bottom:12px; display:flex; }}
 .rail {{ flex:none; width:64px; display:grid; place-items:center; color:#0a0a0a; font-weight:800;
          font-size:11px; letter-spacing:1px; }}
 .fbody {{ padding:16px 18px; flex:1; min-width:0; }}
 .fbody h3 {{ margin:0 0 10px; font-size:14px; }}
 .meta {{ display:flex; flex-wrap:wrap; gap:14px; color:#9a9a9e; font-size:11px; margin:10px 0;
          text-transform:uppercase; letter-spacing:1px; }}
 .meta b {{ color:#5a5a5f; }}
 h4 {{ margin:16px 0 7px; font-size:10px; text-transform:uppercase; letter-spacing:2px; color:#c8f31e; }}
 p {{ color:#9a9a9e; }}
 ul,ol {{ margin:0; padding-left:18px; color:#9a9a9e; font-size:12px; }}
 table {{ width:100%; border-collapse:collapse; font-size:12px; border:1px solid #242427; }}
 th,td {{ text-align:left; padding:9px 11px; border-bottom:1px solid #242427; }}
 th {{ color:#5a5a5f; font-weight:600; font-size:9.5px; text-transform:uppercase; letter-spacing:1.5px; background:#0f0f10; }}
 td.u {{ color:#c8f31e; }}
 .empty {{ color:#5a5a5f; text-transform:uppercase; letter-spacing:1.5px; }}
 .note {{ background:#000; border:1px solid #242427; border-left:2px solid #ff7a1a; color:#9a9a9e;
          padding:14px 16px; font-size:11.5px; margin-top:30px; }}
 .note b {{ color:#ff7a1a; }}
</style></head>
<body><div class="wrap">
 <div class="kick">RaceLogic / Business-Logic Race Condition Report</div>
 <h1>Scan Report</h1>
 <div class="sub">Target {html.escape(job.config.target_url)} &middot; Generated {generated}</div>
 <div class="cards">
   <div class="card"><div class="n">{summary['endpoints_discovered']}</div><div class="l">Endpoints discovered</div></div>
   <div class="card"><div class="n">{summary['endpoints_tested']}</div><div class="l">Endpoints tested</div></div>
   <div class="card"><div class="n">{summary['state_changing']}</div><div class="l">State-changing</div></div>
   <div class="card"><div class="n">{summary['findings']}</div><div class="l">Findings</div></div>
 </div>
 <div class="chips">{sev_chips}</div>
 <h2>Findings</h2>
 {findings_html}
 <h2>Discovered Endpoints (top 60)</h2>
 <table><thead><tr><th>Method</th><th>URL</th><th>Category</th><th>Sensitivity</th><th>Source</th></tr></thead>
 <tbody>{disc_rows}</tbody></table>
 <div class="note"><b>Verification required.</b> Detection signals indicate a probable race condition
 and must be manually confirmed for business impact before being treated as a confirmed vulnerability.
 Only test systems you are authorized to assess.</div>
</div></body></html>"""
