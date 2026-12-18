#!/usr/bin/env python3
"""
Play Fogwhistle CTF on your own computer:

    python serve.py          then open http://127.0.0.1:8000/
    python serve.py 8080     to use another port

Any static web server works. This one is Python's built-in server with two fixes:

* It speaks HTTP/1.1. On Windows, the HTTP/1.0 connection handling of `python -m http.server`
  sometimes stalls a download halfway, which leaves the Toolbox stuck on "Loading...".
* It sends the right content types for .js and .log files, whatever the Windows registry says.

It only listens on your own computer (127.0.0.1), not on your network.
"""
import functools
import http.server
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class Handler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".png": "image/png",
        ".ico": "image/x-icon",
        ".log": "text/plain; charset=utf-8",
        ".txt": "text/plain; charset=utf-8",
        ".md": "text/plain; charset=utf-8",
    }


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    handler = functools.partial(Handler, directory=str(ROOT))
    with http.server.ThreadingHTTPServer(("127.0.0.1", port), handler) as server:
        print(f"Fogwhistle CTF is running at http://127.0.0.1:{port}/  (press Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")


if __name__ == "__main__":
    main()
