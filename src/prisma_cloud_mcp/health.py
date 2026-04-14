from __future__ import annotations

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

HealthSnapshot = Callable[[], dict[str, Any]]


class _HealthHandler(BaseHTTPRequestHandler):
    snapshot_fn: HealthSnapshot

    def do_GET(self) -> None:  # noqa: N802
        snapshot = self.snapshot_fn()
        if self.path == "/healthz/live":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "prisma-cloud-mcp"})
            return
        if self.path == "/healthz/ready":
            ready = bool(snapshot.get("ready", False))
            status = HTTPStatus.OK if ready else HTTPStatus.SERVICE_UNAVAILABLE
            self._send_json(status, snapshot)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        # Silence default HTTP server access logs; structured logging is handled elsewhere.
        return

    def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode()
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@dataclass(slots=True)
class HealthServer:
    host: str
    port: int
    snapshot_fn: HealthSnapshot
    _server: ThreadingHTTPServer | None = None
    _thread: threading.Thread | None = None

    def start(self) -> None:
        if self._server is not None:
            return

        handler_class = type(
            "HealthHandler",
            (_HealthHandler,),
            {"snapshot_fn": staticmethod(self.snapshot_fn)},
        )
        server = ThreadingHTTPServer((self.host, self.port), handler_class)
        thread = threading.Thread(target=server.serve_forever, name="health-server", daemon=True)
        thread.start()
        self._server = server
        self._thread = thread

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        self._server = None
        self._thread = None

