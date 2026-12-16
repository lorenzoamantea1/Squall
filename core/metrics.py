"""Attack metrics: a latency histogram + a snapshot envelope.

Clients compute these per running attack and push them up to the controller, which
serves them to the dashboard, the Prometheus endpoint, and the SQLite rollups.
The histogram uses fixed logarithmic buckets (cheap, allocation-free) and
reports percentiles by within-bucket interpolation — accurate enough for a
live chart without storing every sample.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

# Log-spaced latency buckets in milliseconds.
_BOUNDS = (1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000)


@dataclass
class LatencySummary:
    count: int = 0
    mean: float = 0.0
    p50: float = 0.0
    p95: float = 0.0
    p99: float = 0.0
    max: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> "LatencySummary":
        return LatencySummary(**{k: d.get(k, 0) for k in asdict(LatencySummary())})


class LatencyHistogram:
    """Fixed-bucket latency recorder."""

    __slots__ = ("_counts", "_total", "_sum", "_max")

    def __init__(self):
        self._counts = [0] * (len(_BOUNDS) + 1)
        self._total = 0
        self._sum = 0.0
        self._max = 0.0

    def record(self, ms: float, count: int = 1) -> None:
        """Record *count* samples of *ms* (burst-looped methods record one
        sample per datagram without paying K histogram calls)."""
        n = max(1, int(count))
        self._total += n
        self._sum += ms * n
        if ms > self._max:
            self._max = ms
        for i, bound in enumerate(_BOUNDS):
            if ms <= bound:
                self._counts[i] += n
                return
        self._counts[-1] += n

    def _percentile(self, p: float) -> float:
        if self._total == 0:
            return 0.0
        target = p * self._total
        cum = 0
        prev_bound = 0.0
        for i, bound in enumerate(_BOUNDS):
            cum += self._counts[i]
            if cum >= target:
                # interpolate within (prev_bound, bound]
                bucket = self._counts[i]
                if bucket == 0:
                    return float(bound)
                within = (target - (cum - bucket)) / bucket
                lo = prev_bound if i > 0 else 0.0
                return lo + within * (bound - lo)
            prev_bound = float(bound)
        return self._max

    def summary(self) -> LatencySummary:
        if self._total == 0:
            return LatencySummary()
        return LatencySummary(
            count=self._total,
            mean=self._sum / self._total,
            p50=round(self._percentile(0.50), 3),
            p95=round(self._percentile(0.95), 3),
            p99=round(self._percentile(0.99), 3),
            max=round(self._max, 3),
        )

    def merge(self, other: "LatencyHistogram") -> None:
        for i in range(len(self._counts)):
            self._counts[i] += other._counts[i]
        self._total += other._total
        self._sum += other._sum
        self._max = max(self._max, other._max)


@dataclass
class MetricsSnapshot:
    """One push of an attack's live metrics."""

    attack_id: str = ""
    method: str = ""
    target: str = ""
    started_ts: float = 0.0
    # counters
    sent: int = 0
    ok: int = 0
    error: int = 0
    timeout: int = 0
    shed: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    # gauges
    inflight: int = 0
    queue_depth: int = 0
    rate_rps: float = 0.0
    concurrency: int = 0
    # latency
    latency: LatencySummary = field(default_factory=LatencySummary)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["latency"] = self.latency.to_dict()
        return d

    @staticmethod
    def from_dict(d: dict) -> "MetricsSnapshot":
        snap = MetricsSnapshot()
        for k, v in d.items():
            if k == "latency":
                snap.latency = LatencySummary.from_dict(v)
            elif hasattr(snap, k):
                setattr(snap, k, v)
        return snap
