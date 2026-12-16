"""Controller persistence — SQLite schema, upserts and queries.

Three tables live in ``controller/data/squall.db``:

* ``campaigns``       — named attack plans + their schedule.
* ``attack_runs``     — one row per fired attack (campaign or ad-hoc).
* ``metrics_rollups`` — 1-minute buckets of attack metrics (delta-accumulated
  counters, peak rate, latest percentiles).

One :mod:`sqlite3` connection guarded by a :class:`threading.Lock`: the
controller threads (node readers, campaign scheduler) and the API threads all
write through it.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

from core import MetricsSnapshot

_SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    name        TEXT PRIMARY KEY,
    plan        TEXT NOT NULL,              -- JSON list of attack specs
    schedule    TEXT NOT NULL,              -- JSON {"kind": ..., ...}
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_ts  REAL NOT NULL,
    last_run_ts REAL,
    next_run_ts REAL
);
CREATE TABLE IF NOT EXISTS attack_runs (
    id          TEXT PRIMARY KEY,
    campaign    TEXT,
    client_id   TEXT NOT NULL,
    method      TEXT,
    url         TEXT,
    duration    INTEGER,
    concurrency INTEGER,
    rate        INTEGER,
    started_ts  REAL,
    ended_ts    REAL,
    status      TEXT NOT NULL DEFAULT 'running',
    result      TEXT
);
CREATE TABLE IF NOT EXISTS metrics_rollups (
    attack_id  TEXT NOT NULL,
    bucket_ts  REAL NOT NULL,               -- minute-aligned epoch
    sent       INTEGER NOT NULL DEFAULT 0,
    ok         INTEGER NOT NULL DEFAULT 0,
    error      INTEGER NOT NULL DEFAULT 0,
    shed       INTEGER NOT NULL DEFAULT 0,
    bytes_in   INTEGER NOT NULL DEFAULT 0,
    bytes_out  INTEGER NOT NULL DEFAULT 0,
    rate_max   REAL NOT NULL DEFAULT 0,
    p50        REAL NOT NULL DEFAULT 0,
    p95        REAL NOT NULL DEFAULT 0,
    p99        REAL NOT NULL DEFAULT 0,
    pushes     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (attack_id, bucket_ts)
);
CREATE INDEX IF NOT EXISTS idx_runs_campaign ON attack_runs (campaign);
CREATE INDEX IF NOT EXISTS idx_runs_started ON attack_runs (started_ts);
"""

_ROLLUP_UPSERT = """
INSERT INTO metrics_rollups
    (attack_id, bucket_ts, sent, ok, error, shed, bytes_in, bytes_out,
     rate_max, p50, p95, p99, pushes)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
ON CONFLICT (attack_id, bucket_ts) DO UPDATE SET
    sent      = sent + excluded.sent,
    ok        = ok + excluded.ok,
    error     = error + excluded.error,
    shed      = shed + excluded.shed,
    bytes_in  = bytes_in + excluded.bytes_in,
    bytes_out = bytes_out + excluded.bytes_out,
    rate_max  = MAX(rate_max, excluded.rate_max),
    p50       = excluded.p50,
    p95       = excluded.p95,
    p99       = excluded.p99,
    pushes    = pushes + 1
"""


class Store:
    """Thread-safe SQLite helper for the controller."""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            # WAL: API readers never block the writer threads (and vice
            # versa); NORMAL + busy_timeout keep multi-writer bursts cheap.
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    # -- internal ----------------------------------------------------------- #
    def _exec(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def _query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    # -- metrics rollups ------------------------------------------------------ #
    def rollup(self, snap: MetricsSnapshot, prev: Optional[MetricsSnapshot]) -> None:
        """Accumulate one METRICS push into its 1-minute bucket."""
        def delta(name: str) -> int:
            cur = getattr(snap, name, 0) or 0
            before = getattr(prev, name, 0) or 0 if prev is not None else 0
            return max(0, cur - before)

        lat = snap.latency
        bucket = int(time.time() // 60) * 60
        self._exec(
            _ROLLUP_UPSERT,
            (
                snap.attack_id, bucket,
                delta("sent"), delta("ok"), delta("error"), delta("shed"),
                delta("bytes_in"), delta("bytes_out"),
                snap.rate_rps, lat.p50, lat.p95, lat.p99,
            ),
        )

    def rollups(self, attack_id: str, limit: int = 120) -> list[dict]:
        return self._query(
            "SELECT * FROM metrics_rollups WHERE attack_id = ? "
            "ORDER BY bucket_ts DESC LIMIT ?",
            (attack_id, limit),
        )

    # -- attack runs ---------------------------------------------------------- #
    def add_run(self, run_id: str, *, campaign: Optional[str] = None,
                client_id: str = "", method: str = "", url: str = "",
                duration: int = 0, concurrency: int = 0, rate: int = 0,
                started_ts: Optional[float] = None) -> None:
        self._exec(
            "INSERT OR REPLACE INTO attack_runs "
            "(id, campaign, client_id, method, url, duration, concurrency, "
            " rate, started_ts, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'running')",
            (run_id, campaign, client_id, method, url, duration, concurrency,
             rate, started_ts or time.time()),
        )

    def end_run(self, run_id: str, status: str = "ok",
                result: Any = None) -> None:
        self._exec(
            "UPDATE attack_runs SET status = ?, ended_ts = ?, result = ? "
            "WHERE id = ?",
            (status, time.time(),
             json.dumps(result) if result is not None else None, run_id),
        )

    def list_runs(self, limit: int = 50) -> list[dict]:
        return self._query(
            "SELECT * FROM attack_runs ORDER BY started_ts DESC LIMIT ?",
            (limit,),
        )

    def clear_runs(self, campaign: Optional[str] = None) -> int:
        """Delete run history — all of it, or one campaign's. Returns the
        number of rows removed."""
        if campaign:
            cur = self._exec("DELETE FROM attack_runs WHERE campaign = ?",
                             (campaign,))
        else:
            cur = self._exec("DELETE FROM attack_runs")
        return cur.rowcount

    # -- campaigns ------------------------------------------------------------ #
    def upsert_campaign(self, name: str, plan: list[dict], schedule: dict,
                        *, enabled: bool = True,
                        next_run_ts: Optional[float] = None) -> None:
        self._exec(
            "INSERT INTO campaigns (name, plan, schedule, enabled, created_ts, "
            "                       last_run_ts, next_run_ts) "
            "VALUES (?, ?, ?, ?, ?, NULL, ?) "
            "ON CONFLICT (name) DO UPDATE SET plan = excluded.plan, "
            "  schedule = excluded.schedule, enabled = excluded.enabled, "
            "  next_run_ts = excluded.next_run_ts",
            (name, json.dumps(plan), json.dumps(schedule),
             1 if enabled else 0, time.time(), next_run_ts),
        )

    def get_campaign(self, name: str) -> Optional[dict]:
        rows = self._query("SELECT * FROM campaigns WHERE name = ?", (name,))
        return rows[0] if rows else None

    def list_campaigns(self) -> list[dict]:
        return self._query("SELECT * FROM campaigns ORDER BY name")

    def due_campaigns(self, now: float) -> list[dict]:
        return self._query(
            "SELECT * FROM campaigns WHERE enabled = 1 "
            "AND next_run_ts IS NOT NULL AND next_run_ts <= ? ORDER BY next_run_ts",
            (now,),
        )

    def set_campaign_times(self, name: str, *, last_run_ts: float,
                           next_run_ts: Optional[float]) -> None:
        self._exec(
            "UPDATE campaigns SET last_run_ts = ?, next_run_ts = ? WHERE name = ?",
            (last_run_ts, next_run_ts, name),
        )

    def set_campaign_enabled(self, name: str, enabled: bool) -> None:
        self._exec(
            "UPDATE campaigns SET enabled = ?, next_run_ts = ? WHERE name = ?",
            (1 if enabled else 0, None if not enabled else time.time(), name),
        )

    def delete_campaign(self, name: str) -> None:
        """Drop a campaign and the run history it produced."""
        self._exec("DELETE FROM campaigns WHERE name = ?", (name,))
        self._exec("DELETE FROM attack_runs WHERE campaign = ?", (name,))
