"""Per-attack metrics collector.

One :class:`AttackMetrics` per running attack. The engine's workers push
into it (counters + latency histogram via :mod:`core.metrics`); the worker
snapshot loop calls :meth:`AttackMetrics.snapshot` every ~2 s to build a
``core.MetricsSnapshot`` for the node/controller, plus one final snapshot when the
attack finishes.

Counters : sent / ok / error / timeout / shed, bytes in/out.
Gauges   : inflight / queue_depth / rate_rps (sent-delta between snapshots) /
           concurrency (the current AIMD window).
"""
from __future__ import annotations

import time

from core import LatencyHistogram, MetricsSnapshot


class AttackMetrics:
    """Counters + histogram for one attack; snapshot → core.MetricsSnapshot."""

    def __init__(self, attack_id: str = "", method: str = "", target: str = ""):
        self.attack_id = attack_id
        self.method = method
        self.target = target
        # counters
        self.sent = 0
        self.ok = 0
        self.error = 0
        self.timeout = 0
        self.shed = 0
        self.bytes_in = 0
        self.bytes_out = 0
        # latency
        self.latency = LatencyHistogram()
        # rate bookkeeping (sent delta since the last snapshot)
        self._last_sent = 0
        self._last_ts = time.monotonic()

    # -- counters ------------------------------------------------------------ #
    def note_sent(self) -> None:
        self.sent += 1

    def note_shed(self) -> None:
        self.shed += 1

    def note_result(
        self,
        ok: bool = True,
        timed_out: bool = False,
        latency_ms: float = 0.0,
        bytes_in: int = 0,
        bytes_out: int = 0,
        units: int = 1,
    ) -> None:
        """Record one completed request unit (success, error or timeout).
        ``units`` lets burst-looped methods count K datagrams in one call."""
        u = max(1, int(units))
        if timed_out:
            self.timeout += u
        elif ok:
            self.ok += u
        else:
            self.error += u
        if latency_ms and latency_ms > 0:
            self.latency.record(latency_ms, u)
        self.bytes_in += bytes_in
        self.bytes_out += bytes_out

    # -- snapshot ------------------------------------------------------------ #
    def snapshot(
        self,
        *,
        started_ts: float = 0.0,
        inflight: int = 0,
        queue_depth: int = 0,
        concurrency: int = 0,
    ) -> MetricsSnapshot:
        now = time.monotonic()
        dt = now - self._last_ts
        rate = (self.sent - self._last_sent) / dt if dt > 0.001 else 0.0
        self._last_sent = self.sent
        self._last_ts = now
        return MetricsSnapshot(
            attack_id=self.attack_id,
            method=self.method,
            target=self.target,
            started_ts=started_ts,
            sent=self.sent,
            ok=self.ok,
            error=self.error,
            timeout=self.timeout,
            shed=self.shed,
            bytes_in=self.bytes_in,
            bytes_out=self.bytes_out,
            inflight=inflight,
            queue_depth=queue_depth,
            rate_rps=round(rate, 1),
            concurrency=concurrency,
            latency=self.latency.summary(),
        )
