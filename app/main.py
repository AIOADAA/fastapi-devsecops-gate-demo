from __future__ import annotations

import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

ITEMS: dict[str, dict[str, Any]] = {
    "item-1": {"id": "item-1", "name": "demo-item", "price": 1000},
    "item-2": {"id": "item-2", "name": "safe-item", "price": 2500},
}

_ITEM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def health_handler() -> tuple[int, dict[str, Any]]:
    return HTTPStatus.OK, {"status": "ok", "service": "devsecops-gate-demo"}


def item_lookup_handler(item_id: str) -> tuple[int, dict[str, Any]]:
    if not _ITEM_ID_RE.fullmatch(item_id or ""):
        return HTTPStatus.BAD_REQUEST, {
            "error": "invalid_item_id",
            "message": "item_id must match [A-Za-z0-9_-]{1,32}",
        }

    item = ITEMS.get(item_id)
    if item is None:
        return HTTPStatus.NOT_FOUND, {
            "error": "not_found",
            "message": f"item '{item_id}' not found",
        }

    return HTTPStatus.OK, {"item": item}


try:
    from fastapi import FastAPI, HTTPException

    app = FastAPI(title="fastapi-devsecops-gate-demo", version="1.2.0")

    @app.get("/health")
    def health() -> dict[str, Any]:
        _, payload = health_handler()
        return payload

    @app.get("/items/{item_id}")
    def get_item(item_id: str) -> dict[str, Any]:
        status, payload = item_lookup_handler(item_id)
        if status != HTTPStatus.OK:
            raise HTTPException(status_code=int(status), detail=payload)
        return payload

except Exception:  # pragma: no cover - optional dependency fallback
    app = None


class _StdlibHandler(BaseHTTPRequestHandler):
    server_version = "GateDemoHTTP/1.0"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/health":
            status, payload = health_handler()
            self._send_json(int(status), payload)
            return

        if path.startswith("/items/"):
            item_id = path.split("/items/", 1)[1]
            status, payload = item_lookup_handler(item_id)
            self._send_json(int(status), payload)
            return

        self._send_json(
            int(HTTPStatus.NOT_FOUND),
            {"error": "not_found", "message": "endpoint not found"},
        )

    def log_message(self, format: str, *args: object) -> None:
        return


def run_stdlib_server(host: str = "0.0.0.0", port: int = 8000) -> None:
    with ThreadingHTTPServer((host, port), _StdlibHandler) as httpd:
        httpd.serve_forever()


if __name__ == "__main__":
    run_stdlib_server()

