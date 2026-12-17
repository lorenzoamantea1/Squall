"""Shell command implementations for the controller.

Parse + dispatch: ``connect``, ``topology``, ``clients``, ``nodes``,
``nodes mesh``, ``attack start|stop|list``, ``campaign create|run|list|stop``,
``bench``, ``metrics``, ``stopall``, ``stop``/``detach``/``destroy``
(per-client lifecycle), ``status``, ``trust``, ``log``, ``help``, ``quit``.

Role gating: ``viewer`` < ``operator`` < ``admin``. Each command declares its
minimum role; the processor rejects below it.

``help`` derives its listing from the handlers: the FIRST line of each
docstring is the short description, everything below it is the detail
``help <command>`` shows (the convention; the tests enforce it).
"""
from __future__ import annotations

import difflib
import inspect
import json
import re
import shlex
import time
from datetime import datetime
from typing import Callable, Optional

from core import get_logger

from .campaigns import (
    CampaignManager,
    parse_attack_spec,
    parse_attack_specs,
    parse_schedule,
)
from .controller import Controller, ControllerError, node_hosts

ROLE_LEVELS = {"viewer": 0, "operator": 1, "admin": 2}

ATTACK_METHODS = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "H2", "WS", "SLOWLORIS",
    "SYN", "ACK", "FIN", "RST", "CONNECT", "UDP", "ICMP", "DNS",
    # CUSTOM is the engine's scapy crafting method; the dashboard reads this
    # list through /api/methods so shell and UI never drift apart.
    "CUSTOM",
]

#: Single source of truth for the shell completer + ``help`` (was duplicated
#: inline in shell.py and could drift).
COMMAND_WORDS = (
    "connect", "topology", "clients", "nodes", "attack", "campaign",
    "bench", "build", "metrics", "stopall", "stop", "detach", "destroy",
    "status", "trust", "log", "role", "help", "quit",
)


# Minimum role per command (campaign/attack/nodes subcommands refine it).
_GATING = {
    "connect": "admin",
    "topology": "viewer",
    "clients": "viewer",
    "nodes": "viewer",
    # attack/campaign subcommands tighten their own gating below
    "attack": "viewer",
    "campaign": "viewer",
    "bench": "operator",
    "stopall": "operator",
    "stop": "operator",
    "detach": "operator",
    "destroy": "admin",
    "build": "operator",
    "status": "viewer",
    "metrics": "viewer",
    "trust": "viewer",
    "log": "viewer",
    "role": "viewer",
    "help": "viewer",
    "quit": "viewer",
}
_CAMPAIGN_GATING = {"create": "admin", "stop": "admin",
                    "delete": "admin", "enable": "admin",
                    "disable": "admin", "run": "operator", "list": "viewer",
                    "clear": "admin"}
#: attack subcommand gating — single source for the dispatcher AND the
#: ``help <command>`` role line.
_ATTACK_GATING = {"start": "operator", "stop": "operator",
                  "clear": "operator", "list": "viewer"}


# -- help formatting --------------------------------------------------------- #
def _subcmd_roles(gating: dict, joiner: str = " — ") -> list[str]:
    """``["list — viewer", ...]`` — subcommands grouped by role level."""
    chunks = []
    for role in ("viewer", "operator", "admin"):
        subs = sorted(s for s, r in gating.items() if r == role)
        if subs:
            chunks.append(f"{'/'.join(subs)}{joiner}{role}")
    return chunks


def _gating_line(cmd: str) -> str:
    """The role line for ``help <command>`` — per subcommand for the two
    commands whose gate refines below the base role."""
    gating = _ATTACK_GATING if cmd == "attack" else (
        _CAMPAIGN_GATING if cmd == "campaign" else None)
    if gating is None:
        return f"role: {_GATING.get(cmd, '?')}"
    return "roles: " + "; ".join(_subcmd_roles(gating))


def _gating_footnote() -> str:
    """The ``help`` table footnote: per-subcommand roles for attack and
    campaign (their table rows carry a *)."""
    out = ["  * subcommand roles:"]
    for cmd, gating in (("attack", _ATTACK_GATING),
                        ("campaign", _CAMPAIGN_GATING)):
        out.append(f"    {cmd} — "
                   + "; ".join(_subcmd_roles(gating, ": ")))
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Formatting helpers
# --------------------------------------------------------------------------- #
def _fmt_ts(ts: Optional[float]) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def _fmt_uptime(started: Optional[float]) -> str:
    if not started:
        return "-"
    secs = max(0, int(time.time() - started))
    return f"{secs // 60}m{secs % 60:02d}s"


def table(rows: list[list[str]], headers: list[str]) -> str:
    if not rows:
        return "(empty)"
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))
    def fmt(cells):
        return "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(cells))
    out = [fmt(headers), fmt(["-" * w for w in widths])]
    out += [fmt(r) for r in rows]
    return "\n".join(out)


def _rst_plain(text: str) -> str:
    """Strip the little rst markup (``code``, :role:`target`) from
    docstrings for shell output."""
    text = re.sub(r"``([^`]+)``", r"\1", text)
    text = re.sub(r":[a-z]+:`([^`]+)`", r"\1", text)
    return text


def _short_desc(handler) -> str:
    """The one-line description for the ``help`` table: the FIRST line
    of the handler's docstring, rst-stripped (the docstring convention:
    first line = short description, the rest = ``help <command>``
    detail)."""
    doc = _rst_plain(inspect.getdoc(handler) or "")
    for line in doc.splitlines():
        if line.strip():
            return line.strip()
    return "?"


# --------------------------------------------------------------------------- #
# Command processor
# --------------------------------------------------------------------------- #
class CommandProcessor:
    """Parses shell lines and runs them against the controller et al."""

    def __init__(self, controller: Controller, store, campaigns: CampaignManager,
                 config: dict, trust, *, role: str = "admin",
                 logger=None, on_quit: Optional[Callable[[], None]] = None,
                 reload_config: Optional[Callable[[], dict]] = None):
        if role not in ROLE_LEVELS:
            raise ValueError(f"unknown role {role!r}")
        self.controller = controller
        self.store = store
        self.campaigns = campaigns
        self.config = config
        self.trust = trust
        self.role = role
        self.log = logger or get_logger("controller")
        self.on_quit = on_quit
        self.quit_requested = False
        self._reload_config = reload_config
        self._handlers: dict[str, Callable[[list[str]], str]] = {
            "connect": self._cmd_connect,
            "topology": self._cmd_topology,
            "clients": self._cmd_clients,
            "nodes": self._cmd_nodes,
            "attack": self._cmd_attack,
            "campaign": self._cmd_campaign,
            "bench": self._cmd_bench,
            "build": self._cmd_build,
            "metrics": self._cmd_metrics,
            "stopall": self._cmd_stopall,
            "stop": self._cmd_stop_client,
            "detach": self._cmd_detach_client,
            "destroy": self._cmd_destroy_client,
            "status": self._cmd_status,
            "trust": self._cmd_trust,
            "log": self._cmd_log,
            "role": self._cmd_role,
            "help": self._cmd_help,
            "quit": self._cmd_quit,
        }

    def _fresh_config(self) -> dict:
        """The config the shell's own commands should trust.

        ``self.config`` is the snapshot the controller process started
        with — the operator may have edited ``controller.toml`` since
        (the classic case: the ``nodes`` list changed). When a
        ``reload_config`` hook was provided (controller/main.py passes
        one over CONFIG_PATH + DEFAULTS), ``connect`` and ``build``
        re-read the file; without a hook the startup snapshot stays the
        answer (the legacy behaviour). The Controller's own startup node
        links keep using the startup config on purpose — only these two
        shell commands re-read; no restart semantics.
        """
        if self._reload_config is not None:
            return self._reload_config()
        return self.config

    # -- role --------------------------------------------------------------- #
    def _level(self, role: str) -> int:
        return ROLE_LEVELS[role]

    def _require(self, role: str) -> Optional[str]:
        if self._level(self.role) >= self._level(role):
            return None
        return f"permission denied: {self.role!r} needs at least {role!r}"

    # -- dispatch ------------------------------------------------------------- #
    def execute(self, line: str) -> str:
        line = (line or "").strip()
        if not line:
            return ""
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            return f"parse error: {exc}"
        cmd = tokens[0].lower()
        args = tokens[1:]
        handler = self._handlers.get(cmd)
        if handler is None:
            return f"unknown command {cmd!r} — try 'help'"
        err = self._require(_GATING.get(cmd, "viewer"))
        if err:
            return err
        try:
            return handler(args) or ""
        except ControllerError as exc:
            return f"error: {exc}"
        except (KeyError, ValueError) as exc:
            return f"error: {exc}"
        except Exception as exc:  # the shell must never die on a bad command
            self.log.warning(f"command {line!r} failed: {exc}")
            return f"error: {exc}"

    # -- commands -------------------------------------------------------------- #
    def _cmd_connect(self, args: list[str]) -> str:
        """Add node connections (config hosts by default).

        Usage: connect [host:port ...] — no args → the config file's
        hosts (controller.toml ``nodes``; re-read from disk via the
        reload hook, see _fresh_config). Links self-heal: each address
        reconnects with backoff on failure.
        """
        addrs = args or node_hosts(self._fresh_config())
        if not addrs:
            return "error: no addresses given and none in config"
        for addr in addrs:
            self.controller.connect_node(addr)
            self.controller.log("info", f"connect requested for {addr}")
        return "\n".join(f"connecting to node {addr} …" for addr in addrs)

    def _cmd_topology(self, args: list[str]) -> str:
        """Fleet topology: nodes, clients, mesh peers.

        Every node with its clients underneath, mesh peers, and clients
        stranded on a down/unknown node.
        """
        topo = self.controller.topology()
        lines = [f"controller: {topo['controller_id']}"]
        clients_by_node: dict[str, list] = {}
        for c in topo["clients"]:
            clients_by_node.setdefault(c["node_addr"], []).append(c)
        for m in topo["nodes"]:
            state = "UP" if m["connected"] else "DOWN"
            peers = f" peers={m['peers']}" if m["peers"] else ""
            lines.append(
                f"  node {m['node_id']} [{m['addr']}] {state} "
                f"clients={m['client_count']}{peers}"
            )
            for c in clients_by_node.get(m["addr"], []):
                lines.append(
                    f"    └─ client {c['client_id']} @{c.get('addr', '?')} "
                    f"load={c.get('load', 0.0)}"
                )
        # A client is "unassigned" when its serving node is not connected
        # (the old check compared against node records that carry no client
        # list at all, so every client looked orphaned).
        up_addrs = {m["addr"] for m in topo["nodes"] if m["connected"]}
        orphans = [c["client_id"] for c in topo["clients"]
                   if c["node_addr"] not in up_addrs]
        if orphans:
            lines.append("  unassigned (node down/unknown): "
                         + ", ".join(orphans))
        return "\n".join(lines)

    def _cmd_clients(self, args: list[str]) -> str:
        """List clients: id, serving node, addresses, load."""
        rows = [[c["client_id"], c["node_id"], c["node_addr"],
                 c["addr"] or "-", f"{c['load']}"]
                for c in self.controller.clients()]
        return table(rows, ["CLIENT", "NODE", "NODE ADDR", "CLIENT ADDR", "LOAD"])

    def _cmd_nodes(self, args: list[str]) -> str:
        """List nodes; ``nodes mesh`` shows mesh gossip.

        Node rows: id, address, state, uptime, client count. ``nodes
        mesh``: the mesh peers each node reports + its load.
        """
        if args and args[0].lower() == "mesh":
            topo = self.controller.topology()
            rows = [[m["node_id"], m["addr"],
                     ", ".join(m["peers"]) or "-", f"{m['load']}"]
                    for m in topo["nodes"]]
            return table(rows, ["NODE", "ADDR", "MESH PEERS", "LOAD"])
        rows = [[m["node_id"], m["addr"],
                 "UP" if m["connected"] else "DOWN",
                 _fmt_uptime(m["since"]) if m["connected"] else "-",
                 m["client_count"]]
                for m in self.controller.nodes()]
        return table(rows, ["NODE", "ADDR", "STATE", "UP FOR", "CLIENTS"])

    def _cmd_attack(self, args: list[str]) -> str:
        """Attack lifecycle: start | stop | list | clear.

        Usage: ``attack start <client|all> <method> <url>
        [duration=30] [concurrency=100] [rate=0]`` — returns at once
        (watch ``attack list`` / the dashboard). ``attack stop <id>``
        fans a stop out to every participant; ``attack list`` shows the
        ledger; ``attack clear`` drops finished rows.
        """
        if not args:
            return "usage: attack start <client|all> <method> <url> " \
                   "[duration=30] [concurrency=100] [rate=0] | stop <id> " \
                   "| list | clear"
        sub = args[0].lower()
        err = self._require(_ATTACK_GATING.get(sub, "viewer"))
        if err:
            return err
        if sub == "start":
            return self._attack_start(args[1:])
        if sub == "stop":
            return self._attack_stop(args[1:])
        if sub == "list":
            return self._attack_list(args[1:])
        if sub == "clear":
            n = self.controller.clear_attacks()
            if n:
                return (f"cleared {n} finished attack(s) from the ledger "
                        "(running kept)")
            return "(no finished attacks to clear)"
        return f"error: unknown attack subcommand {sub!r}"

    def _parse_attack_args(self, args: list[str]) -> dict:
        if len(args) < 3:
            raise ValueError(
                "usage: attack start <client|all> <method> <url> "
                "[duration=30] [concurrency=100] [rate=0]"
            )
        spec = parse_attack_spec(" ".join(args[:3]))
        for tok in args[3:]:
            if "=" in tok:
                key, _, val = tok.partition("=")
                if key in spec:
                    spec[key] = float(val) if key == "rate" else int(val)
                    continue
                raise ValueError(f"unknown attack option {key!r}")
        return spec

    def _attack_start(self, args: list[str]) -> str:
        spec = self._parse_attack_args(args)
        msg_id = self.controller.send_command(
            spec["client"], "attack",
            method=spec["method"], url=spec["url"],
            duration=spec["duration"], concurrency=spec["concurrency"],
            rate=spec["rate"],
        )
        attack_id = msg_id  # attack_id defaults to the envelope id
        who = (spec["client"] if spec["client"] not in ("all", "*", "")
               else "all clients")
        # Non-blocking: a 60 s attack used to freeze the shell for 75 s with
        # no feedback. Start it, hand back the id, let the ledger watch.
        return (f"attack {attack_id} started: {spec['method']} {spec['url']} "
                f"on {who} "
                f"(duration={spec['duration']}s concurrency={spec['concurrency']} "
                f"rate={spec['rate']}) — watch 'attack list' or the dashboard")

    def _attack_stop(self, args: list[str]) -> str:
        """Stop one attack (fans a stop out to every participant)."""
        if not args:
            return "usage: attack stop <attack_id>"
        attack_id = args[0]
        try:
            # stop fans out to every client the attack runs on
            msg_id = self.controller.stop_attack(attack_id)
        except Exception as exc:
            return f"error: {exc}"
        body = self.controller.wait(msg_id, timeout=10)
        if body is None:
            return f"stop sent for {attack_id} (no confirmation yet)"
        return f"attack {attack_id} → {body.get('status', 'stopped')}"

    def _attack_list(self, args: list[str]) -> str:
        """The attack ledger: id, clients, method, target, status, age."""
        rows = []
        for a in self.controller.attacks():
            rows.append([
                a["attack_id"], a.get("client", "-"), a.get("method", "-"),
                a.get("target", "-"), a.get("status", "?"),
                _fmt_uptime(a.get("started")),
            ])
        return table(rows, ["ATTACK ID", "CLIENT", "METHOD", "TARGET",
                            "STATUS", "AGE"])

    def _cmd_campaign(self, args: list[str]) -> str:
        """Plan + schedule recurring attack campaigns.

        ``create`` plans + schedules (``--attacks "client method url
        [dur] [conc] [rate]";...``, ``--schedule once|interval:N|
        cron:HH:MM``); ``run`` fires now; ``stop`` disables;
        ``enable``/``disable`` re-arm; ``delete`` drops plan + run
        history; ``clear`` drops run history (all or one campaign).
        """
        if not args:
            return ("usage: campaign create|run|list|stop|enable|disable"
                    "|delete|clear …")
        sub = args[0].lower()
        err = self._require(_CAMPAIGN_GATING.get(sub, "operator"))
        if err:
            return err
        if sub == "clear":
            name = args[1] if len(args) > 1 else None
            n = self.store.clear_runs(name)
            scope = f"campaign {name!r}" if name else "all campaigns"
            if n:
                return f"cleared {n} run(s) — {scope}"
            return f"no run history to clear — {scope}"
        if sub == "create":
            return self._campaign_create(args[1:])
        if sub == "run":
            if not args[1:]:
                return "usage: campaign run <name>"
            rec = self.campaigns.run(args[1])
            plan = json.loads(rec["plan"]) if isinstance(rec["plan"], str) \
                else rec["plan"]
            return (f"campaign {args[1]!r} fired "
                    f"({len(plan)} attack(s))")
        if sub == "list":
            return self._campaign_list()
        if sub == "stop":
            if not args[1:]:
                return "usage: campaign stop <name>"
            self.campaigns.stop(args[1])
            return f"campaign {args[1]!r} stopped"
        if sub == "delete":
            if not args[1:]:
                return "usage: campaign delete <name>"
            self.campaigns.delete(args[1])
            return f"campaign {args[1]!r} deleted"
        if sub in ("enable", "disable"):
            if not args[1:]:
                return f"usage: campaign {sub} <name>"
            self.campaigns.set_enabled(args[1], sub == "enable")
            return f"campaign {args[1]!r} {'enabled' if sub == 'enable' else 'disabled'}"
        return f"error: unknown campaign subcommand {sub!r}"

    def _campaign_create(self, args: list[str]) -> str:
        """Create a campaign: ``campaign create <name> [--attacks "...;..."]
        [--schedule once|interval:N|cron:HH:MM]``."""
        if not args:
            return "usage: campaign create <name> [--attacks ...] " \
                   "[--schedule once|interval:N|cron:HH:MM]"
        name = args[0]
        attacks_text = ""
        schedule_text = "once"
        i = 1
        while i < len(args):
            tok = args[i]
            if tok == "--attacks" and i + 1 < len(args):
                attacks_text = args[i + 1]
                i += 2
            elif tok.startswith("--attacks="):
                attacks_text = tok.partition("=")[2]
                i += 1
            elif tok == "--schedule" and i + 1 < len(args):
                schedule_text = args[i + 1]
                i += 2
            elif tok.startswith("--schedule="):
                schedule_text = tok.partition("=")[2]
                i += 1
            else:
                raise ValueError(f"unknown option {tok!r}")
        attacks = parse_attack_specs(attacks_text) if attacks_text else []
        schedule = parse_schedule(schedule_text)
        rec = self.campaigns.create(name, attacks, schedule)
        return (f"campaign {name!r} created: {len(attacks)} attack(s), "
                f"schedule={schedule_text}")

    def _campaign_list(self) -> str:
        """Table of campaigns: schedule, enabled, plan, last/next run."""
        rows = []
        for c in self.campaigns.list():
            plan = c["plan"]
            summary = ", ".join(f"{a['client']}:{a['method']}" for a in plan)
            sched = c["schedule"]
            sched_s = (sched.get("kind", "?")
                       + (f":{sched.get('interval_s')}"
                          if sched.get("kind") == "interval" else "")
                       + (f":{sched.get('time')}"
                          if sched.get("kind") == "cron" else ""))
            rows.append([
                c["name"], "on" if c["enabled"] else "off", sched_s,
                len(plan), summary[:48],
                _fmt_ts(c["last_run_ts"]), _fmt_ts(c["next_run_ts"]),
            ])
        return table(rows, ["CAMPAIGN", "ON", "SCHEDULE", "ATTACKS",
                            "PLAN", "LAST RUN", "NEXT RUN"])

    def _cmd_bench(self, args: list[str]) -> str:
        """Quick benchmark attack on one client.

        Usage: bench [url] [duration=10] — GET on the first connected
        client with 50 workers; prints the summary when it lands
        (sent/ok/err/p95 + approximate req/s).
        """
        url = args[0] if args else "http://127.0.0.1:8000/"
        duration = int(args[1]) if len(args) > 1 else 10
        clients = self.controller.clients()
        if not clients:
            return "error: no clients connected to bench"
        client = clients[0]["client_id"]
        msg_id = self.controller.send_command(
            client, "attack", method="GET", url=url,
            duration=duration, concurrency=50, rate=0,
        )
        out = [f"bench: GET {url} on {client} for {duration}s …"]
        body = self.controller.wait(msg_id, timeout=duration + 20)
        if body is None:
            out.append("… no response yet (check 'metrics')")
        else:
            result = body.get("result") or {}
            sent = result.get("sent", 0) or 0
            rps = sent / duration if duration else 0
            out.append(f"→ {body.get('status')}: sent={sent} "
                       f"ok={result.get('ok', '?')} err={result.get('error', '?')} "
                       f"p95={result.get('p95_ms', '?')}ms (~{rps:.0f} req/s)")
        return "\n".join(out)

    def _cmd_metrics(self, args: list[str]) -> str:
        """Latest metrics: rate + latency percentiles.

        Usage: metrics [attack_id] — one attack's snapshot, or every
        attack's (sent/ok/err, rps, p50/p95/p99).
        """
        attack_id = args[0] if args else None
        data = self.controller.metrics(attack_id)
        if not data:
            return ("no metrics yet" if attack_id
                    else "no metrics yet (start an attack)")
        snaps = [data] if attack_id else list(data.values())
        rows = []
        for s in snaps:
            lat = s.get("latency", {})
            rows.append([
                s.get("attack_id", "?"), s.get("method", "-"),
                s.get("target", "-"), f"{s.get('rate_rps', 0):.1f}",
                s.get("sent", 0), s.get("ok", 0), s.get("error", 0),
                f"{lat.get('p50', 0):.1f}", f"{lat.get('p95', 0):.1f}",
                f"{lat.get('p99', 0):.1f}",
            ])
        return table(rows, ["ATTACK", "METHOD", "TARGET", "RPS", "SENT",
                            "OK", "ERR", "P50", "P95", "P99"])

    def _cmd_stopall(self, args: list[str]) -> str:
        """Stop every running attack.

        One stop per participant.
        """
        n = self.controller.stop_all()
        if n:
            return f"stop-all: {n} attack(s) told to stop"
        return "(no running attacks)"

    # -- per-client lifecycle ---------------------------------------------------- #
    def _cmd_stop_client(self, args: list[str]) -> str:
        """Shut one client down (graceful exit).

        Usage: stop <client_id> — GOODBYE; it leaves the fleet until the
        next startup/autostart.
        """
        return self._client_action(args, "stop", "shutdown")

    def _cmd_detach_client(self, args: list[str]) -> str:
        """Detach one client (it keeps running standalone).

        Usage: detach <client_id> — drops the node/controller
        connection; its last attack continues to completion, nothing is
        tracked. Ends only with the machine (kill or reboot; reboot +
        autostart re-registers it).
        """
        return self._client_action(args, "detach", "detach")

    def _cmd_destroy_client(self, args: list[str]) -> str:
        """Destroy one client (footprint + its own executable).

        Usage: destroy <client_id> — disconnect + delete itself: data
        footprint (keys, trust, config, log, pid) and, for packaged
        builds, the executable. The next run regenerates a fresh
        identity.
        """
        return self._client_action(args, "destroy", "destroy")

    def _client_action(self, args: list[str], word: str, kind: str) -> str:
        """Shared stop/detach/destroy body: route *kind* to one client
        (exact roster client_id, like ``attack``'s <client>) and wait for
        its ack — the ``attack stop`` pattern."""
        if not args:
            return f"usage: {word} <client_id>"
        client_id = args[0]
        try:
            msg_id = self.controller.send_command(client_id, kind)
        except Exception as exc:
            return f"error: {exc}"
        body = self.controller.wait(msg_id, timeout=10)
        if body is None:
            return f"{word} {client_id}: sent, no confirmation yet"
        status = body.get("status", "?")
        if status == "ok":
            return f"{word} {client_id}: ok"
        return f"{word} {client_id}: {status} ({body.get('error', '?')})"

    def _cmd_build(self, args: list[str]) -> str:
        """Package the client into a standalone executable.

        Usage: build [out-dir] [pyinstaller|nuitka|zipapp|auto] [--name=X] [--node HOST:PORT]
        (defaults: out-dir build, artifact name hostworker)

        The build bakes the controller's configured nodes into the client
        as its default connection target — re-read from disk via the
        reload hook (edits to ``controller.toml`` take effect without a
        controller restart; see :meth:`_fresh_config`); ``--node``
        (repeatable) overrides that list for this build.
        """
        from controller.build import NAME, build_client, resolve_backend
        out = "build"
        backend = "auto"
        name = NAME
        nodes: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            low = arg.lower()
            if low in ("pyinstaller", "nuitka", "zipapp", "auto"):
                backend = low
            elif low == "--name" and i + 1 < len(args):
                name = args[i + 1]
                i += 1
            elif low.startswith("--name="):
                name = arg.split("=", 1)[1]
            elif low == "--node" and i + 1 < len(args):
                nodes.append(args[i + 1])
                i += 1
            elif low.startswith("--node="):
                nodes.append(arg.split("=", 1)[1])
            else:
                out = arg
            i += 1
        path = build_client(out, backend=backend, name=name,
                            nodes=nodes or node_hosts(self._fresh_config()))
        return f"built {path} ({resolve_backend(backend)})"

    def _cmd_status(self, args: list[str]) -> str:
        """One-line fleet status.

        Controller, nodes up, clients, running attacks.
        """
        s = self.controller.summary()
        running = sum(1 for a in self.controller.attacks()
                      if a.get("status") == "running")
        return (f"controller {s['controller_id']} · "
                f"nodes {s['nodes_connected']}/{s['nodes_total']} up · "
                f"{s['clients']} client(s) · {running} attack(s) running")

    def _cmd_trust(self, args: list[str]) -> str:
        """Pinned TOFU identities.

        Key, role, address, first/last seen.
        """
        dump = self.trust.dump()
        pins = dump.get("pins", {})
        if not pins:
            return "(no pinned identities yet)"
        rows = []
        for key, rec in pins.items():
            rows.append([key[:12] + "…", rec.get("role", "?"),
                         rec.get("addr", "?"), _fmt_ts(rec.get("first_seen")),
                         _fmt_ts(rec.get("last_seen"))])
        return table(rows, ["IDENTITY", "ROLE", "ADDR", "FIRST SEEN",
                            "LAST SEEN"])

    def _cmd_log(self, args: list[str]) -> str:
        """Show recent controller journal lines.

        Usage: log [n] — the last n lines (default 20).
        """
        last = int(args[0]) if args else 20
        entries = self.controller.log_ring(last)
        return "\n".join(
            f"{_fmt_ts(e['ts'])} {e['level']:<5} {e['msg']}" for e in entries
        ) or "(log ring empty)"

    def _cmd_role(self, args: list[str]) -> str:
        """Show the current role + configured operators.

        The operator list comes from controller.toml ``[operators]
        users``.
        """
        users = (self.config.get("operators", {}) or {}).get("users", {}) or {}
        lines = [f"current role: {self.role} "
                 f"(viewer < operator < admin)"]
        if users:
            lines.append("operators: " + ", ".join(
                f"{name}={role}" for name, role in users.items()))
        return "\n".join(lines)

    def _cmd_help(self, args: list[str]) -> str:
        """This help — help <command> for details.

        ``help`` lists every command with its one-line description (the
        first line of the handler's docstring) and its minimum role.
        ``help <command>`` shows that command's full description plus
        the role gating (per subcommand for attack/campaign).
        """
        if not args:
            return self._commands_table()
        cmd = args[0].lower()
        handler = self._handlers.get(cmd)
        if handler is None:
            guess = difflib.get_close_matches(cmd, COMMAND_WORDS, n=1)
            hint = f" — did you mean {guess[0]!r}?" if guess else ""
            return f"no help for {cmd!r}{hint} ('help' lists everything)"
        doc = _rst_plain(inspect.getdoc(handler) or "")
        lines = [l.strip() for l in doc.splitlines() if l.strip()]
        short = lines[0] if lines else "(no description)"
        out = [f"{cmd} — {short}"]
        if lines[1:]:
            out.append("")
            out += [f"  {l}" for l in lines[1:]]
        out.append("")
        out.append(f"  {_gating_line(cmd)}")
        return "\n".join(out)

    def _commands_table(self) -> str:
        """The ``help`` listing: every command word, its one-line
        description (the handler docstring's first line), and the
        minimum role. attack/campaign carry a * — subcommand roles vary
        (footnoted below)."""
        rows = []
        for word in COMMAND_WORDS:
            handler = self._handlers.get(word)
            short = _short_desc(handler) if handler is not None else "?"
            role = _GATING.get(word, "?")
            if word in ("attack", "campaign"):
                role += "*"
            rows.append((word, short, role))
        w = max(len(r[0]) for r in rows) + 2
        d = max(len(r[1]) for r in rows) + 2
        out = ["Squall controller commands — help <command> for details",
               "minimum role per command (viewer < operator < admin)",
               ""]
        out += [f"  {word:<{w}}{short:<{d}}{role}"
                for word, short, role in rows]
        out.append("")
        out.append(_gating_footnote())
        return "\n".join(out)

    def _cmd_quit(self, args: list[str]) -> str:
        """Leave the controller.

        In --both mode this also stops uvicorn.
        """
        self.quit_requested = True
        if self.on_quit is not None:
            self.on_quit()
        return "leaving the controller … ⛈"
