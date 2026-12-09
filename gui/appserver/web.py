"""The HTTP handler (token and Host checks, static files) and the server's entry point."""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import api, appstate, basics, vmlink, workers

PUBLIC_API = {"/api/session"}
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    """The app's HTTP handler: static page plus a token-protected JSON API."""

    server_version = "safetorrent"

    def log_message(self, fmt: str, *args: object) -> None:  # pylint: disable=arguments-differ
        """Log requests, except the page's frequent /api/state polls."""
        if "/api/state" not in (str(args[0]) if args else ""):
            sys.stderr.write(f"{self.log_date_time_string()} {fmt % args}\n")

    def send(self, code: int, body: bytes, ctype: str) -> None:
        """Send a response with security headers."""
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; script-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def json(self, code: int, obj: object) -> None:
        """Send obj as a JSON response."""
        self.send(code, json.dumps(obj).encode(), "application/json")

    def allowed(self, path: str) -> bool:
        """Return True if the request may proceed: right Host header and a valid token."""
        host = self.headers.get("Host", "")
        if host not in (f"127.0.0.1:{basics.PORT}", f"localhost:{basics.PORT}"):
            return False
        if path.startswith("/api/") and path not in PUBLIC_API:
            given = self.headers.get("X-Safetorrent-Token", "")
            return hmac.compare_digest(given.encode("utf-8", "replace"), TOKEN.encode())
        return True

    def handle_any(self, method: str) -> None:
        """Serve one request."""
        path, _, query = self.path.partition("?")
        if path == "/ping":
            return self.send(200, api.ping_answer(query).encode(), "text/plain")
        if not self.allowed(path):
            return self.json(403, {"error": "Not allowed. Open SafeTorrent from its app icon."})
        if method == "GET" and path in STATIC:
            name, ctype = STATIC[path]
            return self.send(200, (basics.ROOT / "gui" / name).read_bytes(), ctype)
        body: basics.Body = {}
        if method == "POST":
            got = self.read_body()
            if isinstance(got, tuple):
                return self.json(got[0], {"error": got[1]})
            body = got
        return self.dispatch(method, path, body)

    def read_body(self) -> basics.Body | tuple[int, str]:
        """Return the POSTed JSON object, or (HTTP status, message) to refuse the request."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0:
            return 400, "Bad request."
        if length > basics.MAX_BODY:
            return 413, "That file is too large to be a .torrent."
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return 415, "Expected JSON."
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return 400, "Bad request."
        if not isinstance(body, dict):
            return 400, "Bad request."
        return body

    def dispatch(self, method: str, path: str, body: basics.Body) -> None:
        """Run the API handler for the request and send its answer."""
        try:
            m = re.fullmatch(r"/api/items/([0-9a-f]+)/([\w-]+)", path)
            if method == "POST" and m:
                return self.json(200, api.item_action(m.group(1), m.group(2), body))
            handler = api.ROUTES.get((method, path))
            if not handler:
                return self.json(404, {"error": "Not found."})
            return self.json(200, handler(body))
        except basics.ApiError as e:
            return self.json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001 - any bug becomes a 500, never a dropped connection
            traceback.print_exc()
            return self.json(500, {"error": f"Unexpected error: {e}"})

    def do_GET(self) -> None:
        """Serve a GET request."""
        self.handle_any("GET")

    def do_POST(self) -> None:
        """Serve a POST request."""
        self.handle_any("POST")


def load_token() -> str:
    """Return the API token, creating it on first run."""
    basics.CONF_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not basics.TOKEN_FILE.exists():
        basics.TOKEN_FILE.write_text(secrets.token_urlsafe(32))
        os.chmod(basics.TOKEN_FILE, 0o600)
    return basics.TOKEN_FILE.read_text().strip()


TOKEN = load_token()


def main() -> None:
    """Serve the app on 127.0.0.1 until quit."""
    server = ThreadingHTTPServer(("127.0.0.1", basics.PORT), Handler)
    server.daemon_threads = True

    def boot() -> None:
        workers.ensure_vm_running()
        if appstate.State.vm == "Running":
            with contextlib.suppress(basics.ApiError):
                vmlink.cli("sync", timeout=120)
        threading.Thread(target=workers.items_worker, daemon=True).start()
        threading.Thread(target=workers.health_worker, daemon=True).start()

    threading.Thread(target=boot, daemon=True).start()
    print(f"safetorrent GUI on http://127.0.0.1:{basics.PORT}", flush=True)
    server.serve_forever()
