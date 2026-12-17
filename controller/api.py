"""Controller web dashboard — FastAPI + uvicorn.

* ``GET /``            serves ``controller/web/index.html`` (static files mounted).
* ``GET /events``      SSE (hand-rolled StreamingResponse + queue): topology
  updates, metrics pushes, attack changes, log lines.
* ``GET /api/topology|clients|nodes|methods|attacks|campaigns|runs|metrics|
  rollups|logs``  current state (``/api/metrics?attack_id=``: latest snapshots).
* ``GET /metrics``     Prometheus text exposition (hand-rolled).
* ``POST /api/attacks/start|stop|stop-all|clear``  attack controls —
  ``start`` accepts the engine options dict (burst/hold_ms/size/…).
* ``POST /api/clients/{id}/stop|detach|destroy``  per-client lifecycle.
* ``POST /api/campaigns`` + ``campaigns/run|stop|toggle|delete``  campaign
  management; ``POST /api/runs/clear`` + ``POST /api/logs/clear``.

FastAPI/uvicorn are guarded imports: :func:`create_app` returns ``None`` when
they are missing, so ``controller/main.py`` can run shell-only.
"""
from __future__ import annotations

import asyncio
import json
import pathlib
from typing import Optional

from core import get_logger
from .campaigns import parse_attack_specs, parse_schedule

COMPONENT_DIR = pathlib.Path(__file__).resolve().parent
WEB_DIR = COMPONENT_DIR / "web"

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import (FileResponse, JSONResponse,
                                   PlainTextResponse)
    from fastapi.staticfiles import StaticFiles
    FASTAPI_AVAILABLE = True
except ImportError:  # pragma: no cover
    FASTAPI_AVAILABLE = False

SSE_KEEPALIVE_S = 15.0
EVENT_QUEUE_SIZE = 256
MAX_PAGE = 500            # clamp for ?limit= / ?last= query params


async def _json_body(request: Request) -> dict:
    """Request JSON body as a dict. Raises ValueError on junk so the caller
    can answer 400 instead of uvicorn's 500."""
    try:
        body = await request.json()
    except Exception as exc:
        raise ValueError(f"body is not valid JSON: {exc}") from exc
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object")
    return body


def _clamp(n: int, lo: int = 1, hi: int = MAX_PAGE) -> int:
    return max(lo, min(int(n), hi))


def create_app(controller, store, campaigns, config: dict):
    """Build the dashboard app. Returns None without fastapi installed."""
    if not FASTAPI_AVAILABLE:
        return None
    log = get_logger("controller.api")

    app = FastAPI(title="Squall controller", docs_url=None, redoc_url=None)

    # -- shared-secret gate -------------------------------------------------- #
    # controller.toml [api] token. Empty = open (the LAN-trust default).
    # Supplied via the X-Squall-Token header or a ?token= query param (the
    # latter also rides on EventSource, which cannot set headers). Static
    # assets carry no secrets and stay ungated.
    api_token = str((config.get("api") or {}).get("token", "") or "").strip()

    @app.middleware("http")
    async def _token_gate(request: Request, call_next):
        if api_token and not request.url.path.endswith((".js", ".css")):
            supplied = (request.headers.get("x-squall-token")
                        or request.query_params.get("token", ""))
            if supplied != api_token:
                return JSONResponse({"error": "unauthorized"},
                                    status_code=401)
        return await call_next(request)

    @app.middleware("http")
    async def _no_cache_assets(request: Request, call_next):
        """The console is a dev tool, not a CDN: always revalidate html/css/js
        so a controller restart with new assets is visible on reload."""
        resp = await call_next(request)
        path = request.url.path
        if path in ("/", "/index.html") or path.endswith((".css", ".js")):
            resp.headers["Cache-Control"] = "no-cache"
        return resp

    # -- pages + static ------------------------------------------------------ #
    @app.get("/")
    def index():
        return FileResponse(WEB_DIR / "index.html")

    # NOTE: the static mount goes LAST — a Mount("/") would otherwise match
    # before every route defined after it.

    # -- SSE ----------------------------------------------------------------- #
    @app.get("/events")
    async def events():
        controller.bind_loop(asyncio.get_running_loop())
        q: asyncio.Queue = asyncio.Queue(maxsize=EVENT_QUEUE_SIZE)
        controller.subscribe_async(q)

        async def stream():
            try:
                yield "event: hello\n"
                yield f"data: {json.dumps(controller.summary())}\n\n"
                while True:
                    try:
                        item = await asyncio.wait_for(q.get(),
                                                      timeout=SSE_KEEPALIVE_S)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if item is None:
                        break
                    yield (f"event: {item['event']}\n"
                           f"data: {json.dumps(item['data'])}\n\n")
            finally:
                controller.unsubscribe_async(q)

        from fastapi.responses import StreamingResponse
        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache",
                     "X-Accel-Buffering": "no"},
        )

    # -- REST state ------------------------------------------------------------ #
    @app.get("/api/topology")
    def api_topology():
        return controller.topology()

    @app.get("/api/clients")
    def api_clients():
        return controller.clients()

    @app.get("/api/nodes")
    def api_nodes():
        return controller.nodes()

    @app.get("/api/methods")
    def api_methods():
        # Single source of truth for the dashboard's method dropdown: the
        # same list the shell completes against (controller.commands).
        from .commands import ATTACK_METHODS
        return {"methods": list(ATTACK_METHODS)}

    @app.get("/api/attacks")
    def api_attacks():
        return controller.attacks()

    @app.get("/api/campaigns")
    def api_campaigns():
        return campaigns.list()

    @app.get("/api/runs")
    def api_runs(limit: int = 60):
        return store.list_runs(_clamp(limit))

    @app.post("/api/campaigns")
    async def api_campaign_create(request: Request):
        try:
            body = await _json_body(request)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        try:
            rec = campaigns.create(
                body.get("name", ""),
                parse_attack_specs(body.get("attacks", "")),
                parse_schedule(body.get("schedule")),
            )
        except Exception as exc:
            return {"error": str(exc)}
        return {"campaign": rec}

    @app.post("/api/campaigns/run")
    async def api_campaign_run(request: Request):
        try:
            body = await _json_body(request)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        try:
            rec = campaigns.run(body.get("name", ""))
        except KeyError:
            return {"error": f"unknown campaign {body.get('name', '')!r}"}
        except Exception as exc:
            return {"error": str(exc)}
        return {"campaign": rec}

    @app.post("/api/campaigns/stop")
    async def api_campaign_stop(request: Request):
        try:
            body = await _json_body(request)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        try:
            rec = campaigns.stop(body.get("name", ""))
        except KeyError:
            return {"error": f"unknown campaign {body.get('name', '')!r}"}
        except Exception as exc:
            return {"error": str(exc)}
        return {"campaign": rec}

    @app.post("/api/campaigns/toggle")
    async def api_campaign_toggle(request: Request):
        try:
            body = await _json_body(request)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        name = body.get("name", "")
        try:
            rec = campaigns.set_enabled(name, bool(body.get("enabled")))
        except KeyError:
            return {"error": f"unknown campaign {name!r}"}
        except Exception as exc:
            return {"error": str(exc)}
        return {"campaign": rec}

    @app.post("/api/campaigns/delete")
    async def api_campaign_delete(request: Request):
        try:
            body = await _json_body(request)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        name = body.get("name", "")
        try:
            out = campaigns.delete(name)
        except KeyError:
            return {"error": f"unknown campaign {name!r}"}
        except Exception as exc:
            return {"error": str(exc)}
        return out

    @app.get("/api/metrics")
    def api_metrics(attack_id: Optional[str] = None):
        data = controller.metrics(attack_id)
        if attack_id is not None and not data:
            return PlainTextResponse("{}", status_code=404)
        return data

    @app.get("/api/rollups")
    def api_rollups(attack_id: str, limit: int = 60):
        return store.rollups(attack_id, _clamp(limit))

    @app.get("/api/logs")
    def api_logs(last: int = 200):
        return controller.log_ring(_clamp(last))

    # -- attack controls --------------------------------------------------------- #
    @app.post("/api/logs/clear")
    def api_logs_clear():
        return {"cleared": controller.clear_logs()}

    @app.post("/api/attacks/start")
    async def api_attack_start(request: Request):
        try:
            body = await _json_body(request)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        client = body.get("client") or "all"   # default: whole fleet
        try:
            msg_id = controller.send_command(
                client, "attack",
                attack_id=body.get("attack_id"),
                method=body.get("method", "GET"),
                url=body.get("url", ""),
                duration=int(body.get("duration", 30)),
                concurrency=int(body.get("concurrency", 100)),
                rate=float(body.get("rate", 0) or 0),
                options=body.get("options"),
            )
        except ValueError as exc:
            return JSONResponse({"error": f"bad numeric field: {exc}"},
                                status_code=400)
        except Exception as exc:
            return {"error": str(exc)}
        log.info(f"api: attack started for {client} (id {msg_id})")
        return {"id": msg_id, "attacks": controller.attacks()}

    @app.post("/api/attacks/stop-all")
    def api_attacks_stop_all():
        return {"stopped": controller.stop_all()}

    @app.post("/api/attacks/clear")
    async def api_attacks_clear(request: Request):
        try:
            body = await _json_body(request)
        except ValueError:
            body = {}
        keep = bool(body.get("keep_running", True))
        return {"cleared": controller.clear_attacks(keep_running=keep)}

    @app.post("/api/runs/clear")
    async def api_runs_clear(request: Request):
        try:
            body = await _json_body(request)
        except ValueError:
            body = {}
        name = body.get("campaign") or None
        return {"cleared": store.clear_runs(name)}

    @app.post("/api/attacks/stop")
    async def api_attack_stop(request: Request):
        try:
            body = await _json_body(request)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        attack_id = body.get("attack_id")
        if not attack_id:
            return {"error": "attack_id is required"}
        try:
            msg_id = controller.stop_attack(attack_id)   # every participant
        except Exception as exc:
            return {"error": str(exc)}
        return {"id": msg_id, "attacks": controller.attacks()}

    # -- per-client lifecycle ---------------------------------------------------- #
    # Endpoints only (no dashboard buttons yet): fire the kind at one client
    # and hand back the envelope id — same non-blocking shape as attack start;
    # the roster/SSE feed reflects the outcome.
    def _client_action(client_id: str, kind: str, word: str) -> dict:
        try:
            msg_id = controller.send_command(client_id, kind)
        except Exception as exc:
            return {"error": str(exc)}
        log.info(f"api: {word} → {client_id} (id {msg_id})")
        return {"id": msg_id, "client_id": client_id, "action": word}

    @app.post("/api/clients/{client_id}/stop")
    def api_client_stop(client_id: str):
        """Shut one client down (graceful exit)."""
        return _client_action(client_id, "shutdown", "stop")

    @app.post("/api/clients/{client_id}/detach")
    def api_client_detach(client_id: str):
        """Detach one client (standalone; keeps running)."""
        return _client_action(client_id, "detach", "detach")

    @app.post("/api/clients/{client_id}/destroy")
    def api_client_destroy(client_id: str):
        """Destroy one client (disconnect + delete its footprint)."""
        return _client_action(client_id, "destroy", "destroy")

    # -- Prometheus --------------------------------------------------------------- #
    @app.get("/metrics")
    def prometheus():
        return PlainTextResponse(_prometheus(controller),
                                 media_type="text/plain; version=0.0.4")

    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=False),
              name="web")
    return app


def _prometheus(controller) -> str:
    """Hand-rolled Prometheus text exposition."""
    summary = controller.summary()
    lines: list[str] = []

    def gauge(name: str, value, labels: Optional[dict] = None):
        label_s = ""
        if labels:
            label_s = "{" + ",".join(
                f'{k}="{v}"' for k, v in sorted(labels.items())) + "}"
        lines.append(f"squall_{name}{label_s} {value}")

    def header(name: str, kind: str, help_text: str, doc: str):
        lines.append(f"# HELP squall_{name} {help_text}")
        lines.append(f"# TYPE squall_{name} {kind}")
        lines.append(doc)

    header("nodes_total", "gauge", "Nodes known to this controller",
           f"squall_nodes_total {summary['nodes_total']}")
    header("nodes_connected", "gauge", "Nodes currently connected",
           f"squall_nodes_connected {summary['nodes_connected']}")
    header("clients", "gauge", "Connected clients",
           f"squall_clients {summary['clients']}")
    header("attacks_active", "gauge", "Running attacks",
           f"squall_attacks_active {summary['attacks_active']}")

    for a in controller.attacks():
        if a.get("status") != "running":
            continue
        labels = {"attack_id": a["attack_id"],
                  "client": a.get("client", ""),
                  "method": a.get("method", "")}
        gauge("attack_active", 1, labels)
        snap = controller.metrics(a["attack_id"])
        if snap:
            lat = snap.get("latency", {})
            gauge("attack_rps", snap.get("rate_rps", 0.0), labels)
            gauge("attack_concurrency", snap.get("concurrency", 0), labels)
            gauge("attack_inflight", snap.get("inflight", 0), labels)
            gauge("attack_latency_p50_ms", lat.get("p50", 0.0), labels)
            gauge("attack_latency_p95_ms", lat.get("p95", 0.0), labels)
            gauge("attack_latency_p99_ms", lat.get("p99", 0.0), labels)
            gauge("attack_sent_total", snap.get("sent", 0), labels)
            gauge("attack_ok_total", snap.get("ok", 0), labels)
            gauge("attack_error_total", snap.get("error", 0), labels)
            gauge("attack_shed_total", snap.get("shed", 0), labels)
            gauge("attack_bytes_in_total", snap.get("bytes_in", 0), labels)
            gauge("attack_bytes_out_total", snap.get("bytes_out", 0), labels)

    return "\n".join(lines) + "\n"
