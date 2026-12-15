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


_SEV_ABBR = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO"}


def _sev_abbr(sev: str) -> str:
    return _SEV_ABBR.get(sev, sev.upper())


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

    # Severity summary: show only the severities that actually occurred.
    present_sev = [s for s in ("critical", "high", "medium", "low")
                   if summary["by_severity"].get(s, 0)]
    if present_sev:
        sev_chips = "".join(
            f'<span class="chip" style="color:{_SEV_COLOR[s]};border-color:{_SEV_COLOR[s]}">'
            f'<b>{summary["by_severity"][s]}</b> {s}</span>'
            for s in present_sev
        )
    else:
        sev_chips = '<span class="chip ok"><b>0</b> findings</span>'

    rows = []
    for f in findings:
        color = _SEV_COLOR.get(f.severity, "#6b6b70")
        evidence = "".join(f"<li>{html.escape(e)}</li>" for e in f.evidence) or "<li>n/a</li>"
        repro = "".join(f"<li>{html.escape(r)}</li>" for r in f.reproduction) or "<li>n/a</li>"
        recs = "".join(f"<li>{html.escape(r)}</li>" for r in f.recommendations) or "<li>n/a</li>"
        rows.append(f"""
        <article class="finding">
          <div class="rail" style="background:{color}">{html.escape(_sev_abbr(f.severity))}</div>
          <div class="fbody">
            <h3>{html.escape(f.title)}</h3>
            <div class="endpoint"><span class="verb">{html.escape(f.method)}</span> {html.escape(f.endpoint)}</div>
            <dl class="meta">
              <div><dt>Category</dt><dd>{html.escape(f.category)}</dd></div>
              <div><dt>Confidence</dt><dd>{html.escape(f.confidence)}</dd></div>
              <div><dt>Severity</dt><dd>{html.escape(f.severity)}</dd></div>
              <div><dt>CWE</dt><dd>{html.escape(", ".join(f.cwe))}</dd></div>
            </dl>
            <p>{html.escape(f.summary)}</p>
            <h4>Evidence</h4><ul>{evidence}</ul>
            <h4>Reproduction</h4><ol>{repro}</ol>
            <h4>Recommendations</h4><ul>{recs}</ul>
          </div>
        </article>""")

    findings_html = "\n".join(rows) if rows else (
        '<p class="empty">No race-condition signals were raised on the tested endpoints.</p>'
    )

    disc_rows = "".join(
        f"<tr><td><span class='verb'>{html.escape(e.method)}</span></td>"
        f"<td class='u'>{html.escape(e.url)}</td>"
        f"<td>{html.escape(e.category)}</td><td class='num'>{e.sensitivity}</td>"
        f"<td>{html.escape(e.source)}</td></tr>"
        for e in sorted(job.endpoints, key=lambda x: x.sensitivity, reverse=True)[:60]
    ) or "<tr><td colspan='5' class='empty'>No endpoints discovered.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RaceLogic Report - {html.escape(job.config.target_url)}</title>
<style>
 * {{ box-sizing: border-box; }}
 body {{ font-family: "JetBrains Mono","IBM Plex Mono",ui-monospace,Consolas,monospace;
        margin:0; background:#0a0a0a; color:#e9e9e6; line-height:1.6; font-size:13px; }}
 .wrap {{ max-width: 940px; margin: 0 auto; padding: 40px 28px 100px; }}
 .kick {{ color:#c8f31e; font-size:10px; letter-spacing:3px; text-transform:uppercase; margin-bottom:12px; }}
 h1 {{ font-size:22px; margin:0 0 14px; letter-spacing:0.5px; }}
 h2 {{ font-size:12px; letter-spacing:2px; text-transform:uppercase; margin:40px 0 16px;
       padding-bottom:11px; border-bottom:1px solid #2a2a2e; color:#f2f2ef; }}
 h2::before {{ content:"// "; color:#c8f31e; }}
 .sub {{ color:#8a8a90; font-size:12px; margin:0 0 6px; }}
 .sub b {{ color:#8a8a90; font-weight:400; }}
 .sub .v {{ color:#c8f31e; }}
 /* summary bank */
 .cards {{ display:grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap:0;
           margin:24px 0 16px; border:1px solid #2a2a2e; }}
 .card {{ background:#101012; border-right:1px solid #2a2a2e; padding:18px; }}
 .card:last-child {{ border-right:0; }}
 .card .n {{ font-size:30px; font-weight:700; font-variant-numeric:tabular-nums; line-height:1; }}
 .card .l {{ color:#6a6a70; font-size:9.5px; text-transform:uppercase; letter-spacing:1.5px; margin-top:9px; }}
 .chips {{ display:flex; gap:8px; flex-wrap:wrap; margin: 4px 0 8px; }}
 .chip {{ padding:6px 12px; font-size:11px; letter-spacing:1px; text-transform:uppercase;
          border:1px solid #2a2a2e; background:#101012; }}
 .chip b {{ font-weight:700; }}
 .chip.ok {{ color:#1fd1a3; border-color:#1fd1a3; }}
 /* findings */
 .finding {{ background:#060606; border:1px solid #2a2a2e; margin-bottom:14px; display:flex; }}
 .rail {{ flex:none; width:60px; display:flex; align-items:center; justify-content:center;
          color:#0a0a0a; font-weight:800; font-size:11px; letter-spacing:1px; }}
 .fbody {{ padding:18px 20px; flex:1; min-width:0; }}
 .fbody h3 {{ margin:0 0 12px; font-size:15px; line-height:1.4; }}
 .endpoint {{ background:#101012; border:1px solid #2a2a2e; padding:9px 12px; margin:0 0 14px;
              font-size:12px; color:#c8f31e; word-break:break-all; }}
 .endpoint .verb {{ color:#ff7a1a; font-weight:700; margin-right:8px; }}
 .meta {{ display:grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr));
          gap:1px; background:#2a2a2e; border:1px solid #2a2a2e; margin:0 0 16px; }}
 .meta > div {{ background:#101012; padding:9px 12px; }}
 .meta dt {{ color:#6a6a70; font-size:9px; text-transform:uppercase; letter-spacing:1.5px; margin:0 0 4px; }}
 .meta dd {{ margin:0; font-size:12px; color:#e9e9e6; }}
 h4 {{ margin:18px 0 8px; font-size:10px; text-transform:uppercase; letter-spacing:2px; color:#c8f31e; }}
 p {{ color:#b4b4b8; margin:12px 0; }}
 ul,ol {{ margin:8px 0; padding-left:20px; color:#b4b4b8; font-size:12.5px; }}
 li {{ margin-bottom:6px; }}
 /* table */
 .tbl {{ overflow-x:auto; border:1px solid #2a2a2e; }}
 table {{ width:100%; border-collapse:collapse; font-size:12px; }}
 th,td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #212124; vertical-align:top; }}
 tr:last-child td {{ border-bottom:0; }}
 th {{ color:#6a6a70; font-weight:600; font-size:9.5px; text-transform:uppercase; letter-spacing:1.5px; background:#101012; }}
 td.u {{ color:#c8f31e; word-break:break-all; max-width:420px; }}
 td.num {{ font-variant-numeric:tabular-nums; }}
 .verb {{ color:#ff7a1a; font-weight:700; }}
 .empty {{ color:#6a6a70; padding:16px 0; }}
 .note {{ background:#060606; border:1px solid #2a2a2e; border-left:3px solid #ff7a1a; color:#b4b4b8;
          padding:16px 18px; font-size:12px; margin-top:34px; line-height:1.6; }}
 .note b {{ color:#ff7a1a; }}
</style></head>
<body><div class="wrap">
 <div class="kick">RaceLogic / Business-Logic Race Condition Report</div>
 <h1>{html.escape(job.config.label or "Scan Report")}</h1>
 <div class="sub"><b>Target</b> &nbsp;<span class="v">{html.escape(job.config.target_url)}</span></div>
 <div class="sub"><b>Generated</b> &nbsp;{generated}</div>
 <div class="cards">
   <div class="card"><div class="n">{summary['endpoints_discovered']}</div><div class="l">Endpoints discovered</div></div>
   <div class="card"><div class="n">{summary['endpoints_tested']}</div><div class="l">Endpoints tested</div></div>
   <div class="card"><div class="n">{summary['state_changing']}</div><div class="l">State-changing</div></div>
   <div class="card"><div class="n">{summary['findings']}</div><div class="l">Findings</div></div>
 </div>
 <h2>Severity Summary</h2>
 <div class="chips">{sev_chips}</div>
 <h2>Findings</h2>
 {findings_html}
 <h2>Discovered Endpoints (top 60)</h2>
 <div class="tbl"><table><thead><tr><th>Method</th><th>URL</th><th>Category</th><th>Sens.</th><th>Source</th></tr></thead>
 <tbody>{disc_rows}</tbody></table></div>
 <div class="note"><b>Verification required.</b> Detection signals indicate a probable race condition
 and must be manually confirmed for business impact before being treated as a confirmed vulnerability.
 Only test systems you are authorized to assess.</div>
</div></body></html>"""
