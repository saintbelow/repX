#!/usr/bin/env python3
"""Local dev server for the repX site.

- `Cache-Control: no-store` on every response, so edits to the page, scripts,
  or the rebuilt .wasm show up on a plain reload during live testing;
- correct MIME types for .wasm and ES modules;
- bound to 127.0.0.1 only.

    python3 site/serve.py [port]        # default 8000
"""

import functools
import http.server
import os
import json
import threading
from urllib.parse import unquote
import sys


sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import atlas

FEED_LOCKS = {name: threading.Lock() for name in ("sinkholes", "controllers", "claims", "sensor")}


class NoStoreHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".js": "text/javascript",
        ".mjs": "text/javascript",
    }

    def do_GET(self):
        if not self.path.startswith("/api/atlas/"):
            return super().do_GET()
        port = self.server.server_port
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host") not in hosts or (
            "Origin" in self.headers and self.headers["Origin"] not in {"http://" + h for h in hosts}
        ):
            return self.send_error(403)
        layer = unquote(self.path[len("/api/atlas/"):])
        name = "sinkholes" if layer.startswith("tag/") and len(layer) <= 128 else layer
        if name not in FEED_LOCKS:
            return self.send_error(404)
        with FEED_LOCKS[name]:
            try:
                body = json.dumps(atlas.snapshot(layer), allow_nan=False).encode()
            except OSError:
                return self.send_error(503, "Atlas cache unavailable")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    root = os.path.dirname(os.path.abspath(__file__))
    handler = functools.partial(NoStoreHandler, directory=root)
    with http.server.ThreadingHTTPServer(("127.0.0.1", port), handler) as httpd:
        print(f"repX site: http://127.0.0.1:{port}/  (no-store; Ctrl-C or kill to stop)", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
