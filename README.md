# RaceLogic GUI

A web dashboard for **RaceLogic**, a race-aware business-logic vulnerability
scanner. Point it at a single authorized URL and it runs a full seven-module
pipeline — crawl → API discovery → authentication → classification → race
testing → response analysis → reporting — and shows the results live.

It extends the original command-line RaceLogic engine (which required a hand-written
TOML target file per endpoint) into a discovery-driven tool that **fetches
everything it needs itself** from one starting URL, so it can be run against real
web applications, not only the Flask lab.

![pipeline](https://img.shields.io/badge/modules-7-5b8cff) ![python](https://img.shields.io/badge/python-3.11%2B-46d19a) ![cwe](https://img.shields.io/badge/CWE-362%2F367-ff7a18)

---

## What it does

Business-logic race conditions only appear when many requests hit the same
operation at almost the same moment: a single-use coupon applied twice, a
one-item stock oversold, a wallet spent past zero, an idempotency key bypassed.
They are invisible to ordinary one-request-at-a-time testing, and naive
concurrency scanners miss them because network jitter spreads requests apart
wider than the server's race window.

RaceLogic sends each candidate operation in **three timing modes** and compares
the outcomes:

| Mode | What it does | Role |
|------|--------------|------|
| `sequential` | one request after another | baseline — a lock should hold |
| `concurrent` | fired together behind a barrier, separate connections | what naive scanners do |
| `single_packet` | last-byte synchronization, all final bytes released together (HTTP/1.1 **and** TLS) | the race-only mode |

The **core signal**: a single-use action that succeeds *more often under tight
timing than under the sequential baseline* is the signature of a
time-of-check/time-of-use race (`CWE-362`, `CWE-367`).

Technique reference: James Kettle, *“Smashing the state machine: the true
potential of web race conditions”*, PortSwigger Research, 2023.

---

## The seven modules

| # | Module | File | Role |
|---|--------|------|------|
| 1 | Website Crawler | `backend/modules/crawler.py` | discovers pages, links, forms, JS files |
| 2 | API Endpoint Discovery | `backend/modules/api_discovery.py` | mines HTML/JS, OpenAPI/Swagger and forms for API routes |
| 3 | Authentication Handler | `backend/modules/auth_handler.py` | bearer tokens, cookies, CSRF, login sessions |
| 4 | Endpoint Classifier | `backend/modules/classifier.py` | scores payment / wallet / coupon / stock / booking / order / account endpoints |
| 5 | Race Condition Testing Engine | `backend/modules/race_engine.py` | sequential, concurrent and single-packet timing |
| 6 | Response Analyzer | `backend/modules/analyzer.py` | compares behaviour across modes to find race signals |
| 7 | Report Generator | `backend/modules/reporter.py` | findings, evidence, severity, reproduction, recommendations |

A `Scanner` (`backend/scanner.py`) wires them together and streams progress to the
dashboard; `backend/app.py` is the FastAPI server.

---

## Quick start

### Windows

```bat
cd racelogic-gui
start.bat
```

### Linux / macOS

```bash
cd racelogic-gui
./start.sh
```

### Manual

```bash
cd racelogic-gui
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Unix:     source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

The dashboard opens at **http://127.0.0.1:8000**. The REST API is documented at
`http://127.0.0.1:8000/api/docs`.

---

## Using the dashboard

Two ways in, exactly as requested:

- **New Scan** — type one URL (plus optional auth and parameters) and start. The
  tool discovers endpoints and tests them itself.
- **Target List** — save targets and re-scan any of them with one click.

Every scan shows a live pipeline, a progress bar, a stat row, the discovered
endpoints, the findings (with evidence and recommendations) and a live log. Each
finished scan exports a **JSON** report and a standalone **HTML** report.

---

## Trying it against the Flask lab

The original repo ships a deliberately vulnerable Flask lab. Start it, then scan
a vulnerable endpoint:

```bash
# in the original RaceLogic repo
python flask_lab/app.py          # serves on http://127.0.0.1:5000
```

In the dashboard, New Scan →
`http://127.0.0.1:5000/coupon/vulnerable` (method/flow auto-detected),
tick **I am authorized**, Start. The concurrent and single-packet modes should
raise a coupon race signal while `/coupon/protected` stays clean.

> Running against `localhost` automatically enables local testing in the scope
> guard. For any other host, only the target host (and hosts you add) are ever
> contacted.

---

## Safety and authorization

RaceLogic sends real, state-changing requests. It is built for **authorized**
testing only.

- **Authorization gate** — no scan runs unless you affirm you are authorized.
- **Scope guard** — every request is checked against a host allowlist derived
  from the target; a crawl can never leave it.
- **Private-range block** — requests to private, loopback, link-local and
  cloud-metadata addresses are blocked by default (loopback is allowed only when
  the target itself is local).
- **Honest reporting** — detection signals are labelled *probable / possible* and
  flagged for manual business-impact verification. A timing signal is evidence,
  not proof.

Only test systems you own or have explicit written permission to assess.

---

## Project layout

```
racelogic-gui/
  backend/
    app.py              FastAPI app + static hosting
    scanner.py          seven-module pipeline orchestrator
    store.py            job + saved-target persistence
    core/
      models.py         pydantic data contract
      scope.py          scope guard + authorization gate
      http_client.py    shared HTTP helpers
    modules/
      crawler.py        (1) website crawler
      api_discovery.py  (2) API endpoint discovery
      auth_handler.py   (3) authentication handler
      classifier.py     (4) endpoint classifier
      race_engine.py    (5) race condition testing engine
      analyzer.py       (6) response analyzer
      reporter.py       (7) report generator
  frontend/
    index.html
    assets/css/styles.css
    assets/js/app.js
  run.py                launcher
  start.bat / start.sh  one-command setup + run
  requirements.txt
```

---

## Requirements

- Python 3.11+ (developed on 3.12 / 3.14)
- Dependencies pinned in `requirements.txt` (FastAPI, uvicorn, httpx,
  BeautifulSoup, pydantic). No Node / build step — the frontend is static.
