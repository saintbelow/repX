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
import sys


class NoStoreHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".js": "text/javascript",
        ".mjs": "text/javascript",
    }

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
