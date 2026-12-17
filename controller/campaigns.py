"""Campaigns — named attack plans with a schedule, fired by a scheduler thread.

A campaign is a list of attack specs plus a schedule:

* ``{"kind": "once"}``                  — fires once, then disables itself.
* ``{"kind": "interval", "interval_s": N}`` — fires every N seconds.
* ``{"kind": "cron", "time": "HH:MM"}``    — cron-lite: fires daily at HH:MM.

Firing an attack spec creates an ``attack_runs`` row and sends a COMMAND
through the controller; the RESPONSE hook closes the run row when the client
answers. The scheduler is a plain daemon thread ticking every second, so it
coexists with the uvicorn loop and the shell thread.
"""
from __future__ import annotations

import json
import shlex
import threading
import time
import uuid
from typing import Optional

from core import get_logger

TICK_S = 1.0


# --------------------------------------------------------------------------- #
# Attack-spec parsing (shared with the shell's `campaign create --attacks`)
# --------------------------------------------------------------------------- #
def parse_attack_spec(text: str) -> dict:
    """Parse ``client method url [duration] [concurrency] [rate]``.

    Also accepts ``key=value`` tokens in any order. Multiple specs are
    ``;``-separated (see :func:`parse_attack_specs`).
    """
    tokens = shlex.split(text)
    if len(tokens) < 3:
        raise ValueError(
            f"attack spec needs 'client method url': {text!r}"
        )
    spec = {
        "client": tokens[0],
        "method": tokens[1].upper(),
        "url": tokens[2],
        "duration": 30,
        "concurrency": 100,
        "rate": 0,
    }
    positional = 3
    for tok in tokens[3:]:
        if "=" in tok:
            key, _, val = tok.partition("=")
            if key in spec:
                spec[key] = int(val)
                continue
            raise ValueError(f"unknown attack option {key!r}")
        if positional >= 6:
            raise ValueError(f"too many attack spec tokens: {text!r}")
        key = ("duration", "concurrency", "rate")[positional - 3]
        spec[key] = float(tok) if key == "rate" else int(tok)
        positional += 1
    return spec


def parse_attack_specs(text: str) -> list[dict]:
    """Parse a ``;``-separated list of attack specs."""
    return [parse_attack_spec(s) for s in text.split(";") if s.strip()]


def parse_schedule(text: Optional[str]) -> dict:
    """Parse ``once`` | ``interval:<seconds>`` | ``cron:<HH:MM>``."""
    text = (text or "once").strip().lower()
    if text == "once":
        return {"kind": "once"}
    if text.startswith("interval:"):
        seconds = int(text.partition(":")[2])
        if seconds <= 0:
            raise ValueError("interval needs positive seconds")
        return {"kind": "interval", "interval_s": seconds}
    if text.startswith("cron:"):
        hh_mm = text.partition(":")[2]
        hh, _, mm = hh_mm.partition(":")
        hour, minute = int(hh), int(mm or 0)
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError(f"bad cron time {hh_mm!r}")
        return {"kind": "cron", "time": f"{hour:02d}:{minute:02d}"}
    raise ValueError(f"bad schedule {text!r} (once | interval:N | cron:HH:MM)")


def next_run_ts(schedule: dict, now: float) -> Optional[float]:
    """When *schedule* next fires after *now* (None = never again)."""
    kind = schedule.get("kind", "once")
    if kind == "once":
        return now
    if kind == "interval":
        return now + max(5.0, float(schedule.get("interval_s", 300)))
    if kind == "cron":
        hh, _, mm = schedule.get("time", "00:00").partition(":")
        target = time.localtime(now)
        day_start = now - (target.tm_hour * 3600 + target.tm_min * 60
                          + target.tm_sec)
        fire_at = day_start + int(hh) * 3600 + int(mm) * 60
        if fire_at <= now:
            fire_at += 86400
        return fire_at
    raise ValueError(f"unknown schedule kind {kind!r}")


# --------------------------------------------------------------------------- #
# Campaign manager
# --------------------------------------------------------------------------- #
class CampaignManager:
    """Creates, schedules and fires campaigns."""

    def __init__(self, store, controller, logger=None):
        self.store = store
        self.controller = controller
        self.log = logger or get_logger("controller.campaigns")
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # -- lifecycle ---------------------------------------------------------- #
    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._loop, name="campaign-scheduler", daemon=True
        )
        self._thread.start()

    def shutdown(self) -> None:
        """Stop the scheduler thread (the campaign-disabling ``stop`` is
        :meth:`CampaignManager.stop` — different thing, same name on purpose
        of the CLI surface; the thread side is ``shutdown``)."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                for rec in self.store.due_campaigns(time.time()):
                    self._fire(rec)
            except Exception as exc:  # keep the scheduler alive
                self.log.warning(f"campaign scheduler error: {exc}")
            self._stop.wait(TICK_S)

    # -- public API ----------------------------------------------------------- #
    @staticmethod
    def _parsed(rec: Optional[dict]) -> Optional[dict]:
        """One campaign record with plan/schedule decoded — the same shape
        :meth:`list` returns, so create/run/stop/set_enabled responses match
        the dashboard's expectations instead of shipping raw JSON strings."""
        if rec is None:
            return None
        rec = dict(rec)
        if isinstance(rec.get("plan"), str):
            rec["plan"] = json.loads(rec["plan"])
        if isinstance(rec.get("schedule"), str):
            rec["schedule"] = json.loads(rec["schedule"])
        return rec

    def create(self, name: str, attacks: list[dict], schedule: dict) -> dict:
        if not name:
            raise ValueError("campaign needs a name")
        if not attacks:
            raise ValueError("campaign needs at least one attack spec")
        self.store.upsert_campaign(
            name, attacks, schedule,
            enabled=True, next_run_ts=next_run_ts(schedule, time.time()),
        )
        self.log.info(f"campaign {name!r} created "
                      f"({len(attacks)} attack(s), schedule={schedule})")
        return self._parsed(self.store.get_campaign(name))

    def run(self, name: str) -> dict:
        """Fire a campaign right now (independent of its schedule)."""
        rec = self.store.get_campaign(name)
        if rec is None:
            raise KeyError(name)
        self._fire(rec)
        return self._parsed(self.store.get_campaign(name))

    def stop(self, name: str) -> dict:
        rec = self.store.get_campaign(name)
        if rec is None:
            raise KeyError(name)
        self.store.set_campaign_enabled(name, False)
        self.log.info(f"campaign {name!r} stopped")
        return self._parsed(self.store.get_campaign(name))

    def set_enabled(self, name: str, enabled: bool) -> dict:
        rec = self.store.get_campaign(name)
        if rec is None:
            raise KeyError(name)
        if enabled:
            self.store.set_campaign_enabled(name, True)
            # re-arm the schedule instead of firing immediately
            sched = rec["schedule"]
            if isinstance(sched, str):
                sched = json.loads(sched)
            self.store.set_campaign_times(
                name,
                last_run_ts=rec.get("last_run_ts") or 0.0,
                next_run_ts=next_run_ts(sched, time.time()),
            )
        else:
            self.store.set_campaign_enabled(name, False)
        self.log.info(f"campaign {name!r} "
                      f"{'enabled' if enabled else 'disabled'}")
        return self._parsed(self.store.get_campaign(name))

    def delete(self, name: str) -> dict:
        rec = self.store.get_campaign(name)
        if rec is None:
            raise KeyError(name)
        self.store.delete_campaign(name)
        self.log.info(f"campaign {name!r} deleted")
        return {"deleted": name}

    def list(self) -> list[dict]:
        out = []
        for rec in self.store.list_campaigns():
            rec = dict(rec)
            rec["plan"] = json.loads(rec["plan"])
            rec["schedule"] = json.loads(rec["schedule"])
            out.append(rec)
        return out

    # -- firing ---------------------------------------------------------------- #
    def _fire(self, rec: dict) -> None:
        name = rec["name"]
        plan = json.loads(rec["plan"]) if isinstance(rec["plan"], str) else rec["plan"]
        schedule = (json.loads(rec["schedule"])
                    if isinstance(rec["schedule"], str) else rec["schedule"])
        now = time.time()
        self.log.info(f"campaign {name!r} firing {len(plan)} attack(s)")
        for spec in plan:
            run_id = f"run-{uuid.uuid4().hex[:12]}"
            self.store.add_run(
                run_id, campaign=name, client_id=spec.get("client", ""),
                method=spec.get("method", "GET"), url=spec.get("url", ""),
                duration=int(spec.get("duration", 30)),
                concurrency=int(spec.get("concurrency", 100)),
                rate=float(spec.get("rate", 0) or 0), started_ts=now,
            )
            try:
                self.controller.send_command(
                    spec["client"], "attack",
                    attack_id=run_id,
                    method=spec.get("method", "GET"),
                    url=spec.get("url", ""),
                    duration=int(spec.get("duration", 30)),
                    concurrency=int(spec.get("concurrency", 100)),
                    rate=float(spec.get("rate", 0) or 0),
                    on_response=self._run_hook(run_id),
                )
            except Exception as exc:
                self.log.warning(f"campaign {name!r}: {exc}")
                self.store.end_run(run_id, "error", {"error": str(exc)})
        # schedule bookkeeping
        if schedule.get("kind") == "once":
            self.store.set_campaign_times(name, last_run_ts=now,
                                          next_run_ts=None)
            self.store.set_campaign_enabled(name, False)
        else:
            self.store.set_campaign_times(
                name, last_run_ts=now,
                next_run_ts=next_run_ts(schedule, now),
            )

    def _run_hook(self, run_id: str):
        def hook(body: dict) -> None:
            self.store.end_run(
                run_id,
                status=body.get("status", "ok"),
                result=body.get("result"),
            )
        return hook
