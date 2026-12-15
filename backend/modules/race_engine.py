"""Module 5 - Race Condition Testing Engine.

Fires a batch of N identical requests at one endpoint in up to three timing
modes, each repeated several times. This is a generalisation of the original
engine's three runners so it works against any discovered endpoint rather than
a fixed TOML target.

Timing modes
------------
- ``sequential``   - requests sent one after another (the baseline; a lock
  almost always holds here, so it should look safe).
- ``concurrent``   - fired together on separate connections behind a barrier
  (what naive multi-threaded scanners do; jitter still spreads them apart).
- ``single_packet``- last-byte synchronization: every request is written except
  its final byte, then all final bytes are released together with Nagle
  disabled, so the requests land in the server's race window almost
  simultaneously. Works over plain HTTP/1.1 and TLS.

Source of the synchronized-release technique: James Kettle, "Smashing the state
machine", PortSwigger Research, 2023.
"""
from __future__ import annotations

import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional
from urllib.parse import urlparse

import httpx

from backend.core.http_client import make_client, sha1, snippet
from backend.core.models import (
    DiscoveredEndpoint,
    EndpointTest,
    Mode,
    RaceBatch,
    RaceResponse,
)
from backend.core.scope import ScopeGuard

Logger = Callable[[str, str], None]


def _build_body_and_headers(ep: DiscoveredEndpoint, headers: dict[str, str]) -> tuple[str, dict[str, str]]:
    h = dict(headers)
    body = ep.sample_body or ""
    if ep.method in ("POST", "PUT", "PATCH") and ep.fields and not body:
        # Build a minimal JSON body from known field names.
        import json as _json

        sample = {f.name: (f.value or "test") for f in ep.fields if f.type not in ("submit", "button")}
        if sample:
            body = _json.dumps(sample)
            h.setdefault("Content-Type", "application/json")
    if body and "Content-Type" not in h:
        h["Content-Type"] = "application/json"
    return body, h


class RaceEngine:
    def __init__(
        self,
        guard: ScopeGuard,
        headers: dict[str, str] | None = None,
        concurrency: int = 20,
        runs: int = 5,
        modes: Optional[list[Mode]] = None,
        reset_url: Optional[str] = None,
        log: Optional[Logger] = None,
    ):
        self.guard = guard
        self.headers = headers or {}
        self.concurrency = concurrency
        self.runs = runs
        self.modes: list[Mode] = modes or ["sequential", "concurrent", "single_packet"]
        # Optional state-reset endpoint. Only ever set for local/lab targets, so
        # single-use resources start each batch fresh and multi-run numbers are
        # meaningful. Never used against production targets.
        self.reset_url = reset_url
        self.log = log or (lambda level, msg: None)

    def _reset(self) -> None:
        if not self.reset_url:
            return
        try:
            with make_client(self.headers) as client:
                client.post(self.reset_url)
        except Exception:
            pass

    def test_endpoint(self, ep: DiscoveredEndpoint) -> EndpointTest:
        self.guard.check(ep.url)
        body, headers = _build_body_and_headers(ep, self.headers)
        test = EndpointTest(endpoint=ep)

        runners = {
            "sequential": self._run_sequential,
            "concurrent": self._run_concurrent,
            "single_packet": self._run_single_packet,
        }
        for mode in self.modes:
            runner = runners[mode]
            for run_id in range(self.runs):
                self._reset()  # fresh state per batch when a reset endpoint is known
                batch = runner(ep, body, headers, run_id)
                test.batches.append(batch)
            self.log("info", f"engine: {ep.method} {ep.url} - {mode} x{self.runs} done")
        return test

    # -- sequential --------------------------------------------------------
    def _run_sequential(self, ep, body, headers, run_id) -> RaceBatch:
        responses: list[RaceResponse] = []
        offsets: list[float] = []
        with make_client(headers) as client:
            start = time.perf_counter()
            for i in range(self.concurrency):
                t0 = time.perf_counter()
                offset = round((t0 - start) * 1000, 3)
                offsets.append(offset)
                responses.append(self._send_httpx(client, ep, body, headers, i, offset))
        return self._batch("sequential", run_id, offsets, responses)

    # -- concurrent (barrier) ---------------------------------------------
    def _run_concurrent(self, ep, body, headers, run_id) -> RaceBatch:
        n = self.concurrency
        barrier = threading.Barrier(n)
        start = time.perf_counter()
        offsets: list[float] = [0.0] * n

        def send(i: int) -> RaceResponse:
            barrier.wait()
            t0 = time.perf_counter()
            offset = round((t0 - start) * 1000, 3)
            offsets[i] = offset
            with make_client(headers) as client:
                return self._send_httpx(client, ep, body, headers, i, offset)

        with ThreadPoolExecutor(max_workers=n) as pool:
            responses = list(pool.map(send, range(n)))
        responses.sort(key=lambda r: r.request_index)
        return self._batch("concurrent", run_id, offsets, responses)

    # -- single packet (last-byte sync) -----------------------------------
    def _run_single_packet(self, ep, body, headers, run_id) -> RaceBatch:
        parsed = urlparse(ep.url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        is_tls = parsed.scheme == "https"
        host_header = host if port in (80, 443) else f"{host}:{port}"
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        raw = self._raw_bytes(ep.method, path, host_header, headers, body)
        n = self.concurrency
        socks: list[socket.socket] = []
        offsets: list[float] = [0.0] * n

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        try:
            # Phase 1: open each connection, send all but the final byte.
            for _ in range(n):
                s = socket.create_connection((host, port), timeout=15.0)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if is_tls:
                    s = ctx.wrap_socket(s, server_hostname=host)
                s.sendall(raw[:-1])
                socks.append(s)

            # Phase 2: release every final byte as close together as possible.
            start = time.perf_counter()
            for i, s in enumerate(socks):
                offsets[i] = round((time.perf_counter() - start) * 1000, 3)
                s.sendall(raw[-1:])

            # Phase 3: read responses.
            responses: list[RaceResponse] = []
            for i, s in enumerate(socks):
                responses.append(self._read_raw(s, i, offsets[i]))
        except Exception as exc:  # noqa: BLE001
            # Fall back cleanly: record the failure rather than crashing the scan.
            self.log("warn", f"engine: single_packet fell back for {ep.url}: {exc}")
            responses = [
                RaceResponse(request_index=i, status=0, sent_offset_ms=offsets[i], error=str(exc))
                for i in range(n)
            ]
        finally:
            for s in socks:
                try:
                    s.close()
                except Exception:
                    pass
        return self._batch("single_packet", run_id, offsets, responses)

    # -- helpers -----------------------------------------------------------
    def _send_httpx(self, client, ep, body, headers, i, offset) -> RaceResponse:
        t0 = time.perf_counter()
        try:
            resp = client.request(ep.method, ep.url, headers=headers, content=body or None)
            latency = round((time.perf_counter() - t0) * 1000, 2)
            text = resp.text
            return RaceResponse(
                request_index=i,
                status=resp.status_code,
                latency_ms=latency,
                sent_offset_ms=offset,
                body_sha1=sha1(text),
                body_len=len(text),
                body_snippet=snippet(text),
            )
        except Exception as exc:  # noqa: BLE001
            return RaceResponse(request_index=i, status=0, sent_offset_ms=offset, error=str(exc))

    def _raw_bytes(self, method, path, host_header, headers, body) -> bytes:
        body_bytes = (body or "").encode()
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}", "Connection: close"]
        for k, v in headers.items():
            if k.lower() in ("host", "connection", "content-length"):
                continue
            lines.append(f"{k}: {v}")
        lines.append(f"Content-Length: {len(body_bytes)}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode()
        return head + body_bytes

    def _read_raw(self, s: socket.socket, i: int, offset: float) -> RaceResponse:
        try:
            s.settimeout(15.0)
            raw = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > 2_000_000:
                    break
            head, _, body = raw.partition(b"\r\n\r\n")
            first = head.split(b"\r\n", 1)[0].decode(errors="replace")
            parts = first.split()
            status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            text = body.decode(errors="replace")
            return RaceResponse(
                request_index=i,
                status=status,
                sent_offset_ms=offset,
                body_sha1=sha1(text),
                body_len=len(text),
                body_snippet=snippet(text),
            )
        except Exception as exc:  # noqa: BLE001
            return RaceResponse(request_index=i, status=0, sent_offset_ms=offset, error=str(exc))

    def _batch(self, mode: Mode, run_id, offsets, responses) -> RaceBatch:
        real = [o for o in offsets if o is not None]
        spread = round(max(real) - min(real), 3) if real else 0.0
        return RaceBatch(
            mode=mode,
            concurrency=self.concurrency,
            run_id=run_id,
            offset_spread_ms=spread,
            responses=responses,
        )
