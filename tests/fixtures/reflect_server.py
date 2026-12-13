"""A tiny, local, stdlib-based vulnerable fixture for offline Phase 5b tests.

Reflects a single query param back in the body — a generic reflection bug, NOT
a real CVE and NOT a weaponized payload. Run with:

    python tests/fixtures/reflect_server.py 127.0.0.1 <port>

It binds to loopback only and never reaches the network.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs


class ReflectHandler(BaseHTTPRequestHandler):
    """Echoes the ``q`` query param back in the response body."""

    seen_requests: list[dict] = []

    def log_message(self, fmt, *args):  # silence; the audit log is the record
        return

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        reflected = qs.get("q", [""])[0]
        body = f"reflected: {reflected}\n".encode("utf-8")
        ReflectHandler.seen_requests.append(
            {
                "path": self.path,
                "method": self.command,
                "headers": dict(self.headers),
                "query": qs,
            }
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        ReflectHandler.seen_requests.append(
            {"path": self.path, "method": "POST", "headers": dict(self.headers),
             "body": body}
        )
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


def main(host: str = "127.0.0.1", port: int = 0):
    server = ThreadingHTTPServer((host, port), ReflectHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    import sys

    main(sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1",
         int(sys.argv[2]) if len(sys.argv) > 2 else 0)
