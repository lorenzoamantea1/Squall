"""Bench target — a tiny HTTP server for the flood engines to hammer.

Speaks three protocols on one port (stdlib + ``h2`` only):

* **HTTP/1.1** — GET/HEAD/POST/PUT/DELETE via :mod:`http.server`.
* **HTTP/2**   — a connection whose first bytes are the h2 preface
  (``PRI * HTTP/2.0``) is served by an :mod:`h2` state machine: the bench
  target's H2 leg multiplexes real streams over it, and the H2RapidReset
  baseline gets its instant-RST streams.
* **WebSocket** — ``GET /ws`` with an ``Upgrade: websocket`` header answers
  101 and echoes every frame back until close.

Two entry points:

* ``await start_local(host)``  — in-process handle (``.http_url`` +
  ``await .shutdown()``) for the test harnesses.
* ``python3 bench/target.py --port 8765``  — foreground server (the
  integration harness and ``bench/bench.py`` both hit it).

Responses are a fixed short body so the measured latency is
connection/scheduler cost, not payload cost.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_BODY = b"squall target ok\n"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

try:
    import h2.config
    import h2.connection
    import h2.events

    _H2_OK = True
except ImportError:  # pragma: no cover — h2 is in requirements.txt
    _H2_OK = False


def _respond(handler: BaseHTTPRequestHandler, body: bytes = _BODY) -> None:
    handler.send_response(200)
    handler.send_header("Content-Type", "text/plain")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        try:
            # Nagle on a keep-alive ping-pong costs ~40 ms per request (the
            # classic delayed-ACK stall): flood engines are small-write
            # workloads, so disable it on every accepted connection.
            self.connection.setsockopt(socket.IPPROTO_TCP,
                                       socket.TCP_NODELAY, 1)
        except OSError:
            pass

    # -- protocol sniffing ---------------------------------------------------- #
    def handle(self) -> None:
        # An h2 client opens with the connection preface
        # "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" — serve those connections with
        # the h2 state machine instead of the HTTP/1.1 request parser.
        head = self.rfile.peek(16)
        if _H2_OK and head.startswith(b"PRI"):
            try:
                self._serve_h2()
            except Exception:
                pass  # broken pipe / protocol error at close — nothing to log
            return
        super().handle()

    # -- HTTP/1.1 -------------------------------------------------------------- #
    def do_GET(self) -> None:  # noqa: N802 — http.server naming
        if (self.headers.get("Upgrade", "").lower() == "websocket"
                and self.path.startswith("/ws")):
            self._serve_ws()
            return
        _respond(self)

    def do_POST(self) -> None:  # noqa: N802
        self._drain_body()
        _respond(self)

    def do_PUT(self) -> None:  # noqa: N802
        self._drain_body()
        _respond(self)

    def do_DELETE(self) -> None:  # noqa: N802
        self._drain_body()
        _respond(self)

    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(_BODY)))
        self.end_headers()

    def _drain_body(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(length)

    # -- WebSocket (echo) -------------------------------------------------------- #
    def _serve_ws(self) -> None:
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode()).digest()
        ).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True  # the ws loop owns the connection now
        rfile = self.rfile
        wfile = self.wfile

        def _read(n: int) -> bytes:
            out = b""
            while len(out) < n:
                chunk = rfile.read(n - len(out))
                if not chunk:
                    raise EOFError
                out += chunk
            return out

        while True:
            try:
                hdr = _read(2)
                b1, b2 = hdr[0], hdr[1]
                length = b2 & 0x7F
                if length == 126:
                    length = int.from_bytes(_read(2), "big")
                elif length == 127:
                    length = int.from_bytes(_read(8), "big")
                payload = _read(length) if length else b""
                if b2 & 0x80:  # masked (client → server)
                    mask = _read(4)
                    payload = bytes(p ^ mask[i % 4]
                                    for i, p in enumerate(payload))
                opcode = b1 & 0x0F
                if opcode == 0x8:  # close
                    break
                # echo back, unmasked (server → client)
                out = bytearray([0x80 | opcode])
                n = len(payload)
                if n < 126:
                    out.append(n)
                elif n < 65536:
                    out += bytearray([126]) + n.to_bytes(2, "big")
                else:
                    out += bytearray([127]) + n.to_bytes(8, "big")
                out += payload
                wfile.write(bytes(out))
                wfile.flush()
            except (EOFError, OSError, ValueError):
                break

    # -- HTTP/2 ------------------------------------------------------------------ #
    def _serve_h2(self) -> None:
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False)
        )
        conn.initiate_connection()
        self.wfile.write(conn.data_to_send())
        self.wfile.flush()
        self.close_connection = True
        done = False
        while not done:
            # read1, NOT read: BufferedReader.read(n) waits for n bytes (or
            # EOF) — an h2 client that sends a few frames and waits for the
            # response would deadlock against it. read1 returns whatever
            # arrived in one raw chunk.
            data = self.rfile.read1(65536)
            if not data:
                break
            try:
                events = conn.receive_data(data)
            except Exception:
                break  # ProtocolError from a client that hung up mid-frame
            for ev in events:
                if isinstance(ev, h2.events.RequestReceived):
                    conn.send_headers(
                        ev.stream_id,
                        [(":status", "200"),
                         ("content-type", "text/plain"),
                         ("content-length", str(len(_BODY)))],
                        end_stream=False,
                    )
                    conn.send_data(ev.stream_id, _BODY, end_stream=True)
                elif isinstance(ev, h2.events.DataReceived):
                    conn.acknowledge_received_data(
                        ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.ConnectionTerminated):
                    done = True
                    break
            out = conn.data_to_send()
            if out:
                self.wfile.write(out)
                self.wfile.flush()

    def log_message(self, *args) -> None:   # keep the harness logs clean
        pass


class _Server(ThreadingHTTPServer):
    """ThreadingHTTPServer with a sane listen backlog.

    ``request_queue_size`` must be a *class* attribute: socketserver calls
    ``listen()`` inside ``__init__``, so assigning it on the instance after
    construction is too late (connect-churn floods saw 1 s SYN retransmits
    against the default backlog of 5).
    """

    request_queue_size = 128


class TargetHandle:
    """Live target server: ``http_url`` to point an engine at, async close."""

    def __init__(self, httpd: ThreadingHTTPServer, host: str, port: int):
        self._httpd = httpd
        self.host = host
        self.port = port
        self.http_url = f"http://{host}:{port}/"

    async def shutdown(self) -> None:
        stop = threading.Thread(target=self._httpd.shutdown, daemon=True)
        stop.start()
        stop.join()
        self._httpd.server_close()


def _serve(host: str, port: int) -> ThreadingHTTPServer:
    httpd = _Server((host, port), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


async def start_local(host: str = "127.0.0.1",
                      port: int = 0) -> TargetHandle:
    """Spin the target up in-process on *host*:*port* (0 = free port)."""
    httpd = _serve(host, port)
    return TargetHandle(httpd, host, httpd.server_address[1])


def main() -> None:
    ap = argparse.ArgumentParser(description="bench target HTTP server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    httpd = _serve(args.host, args.port)
    print(f"bench target listening on {args.host}:{httpd.server_address[1]}",
          flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
