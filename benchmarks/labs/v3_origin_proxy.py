"""Pass-through HTTP proxy that adds the browser Origin a staff-session API checks (Ghost admin sessions).

Every request is forwarded unchanged to the upstream, except that Host and, when absent, Origin name the
upstream's public URL. Responses (status, headers, body, redirects) are returned as they are. The scanner itself
is unchanged: this is part of the lab harness, as a browser would be.

  python v3_origin_proxy.py --listen 28095 --upstream 18095 --origin http://localhost:18095
"""
from __future__ import annotations

import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade"}


def make_handler(upstream: int, origin: str):
    host = origin.split("://", 1)[1]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _forward(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP | {"host"}}
            headers["Host"] = host
            if not any(k.lower() == "origin" for k in headers):
                headers["Origin"] = origin
            conn = http.client.HTTPConnection("127.0.0.1", upstream, timeout=120)
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
            except OSError as exc:
                self.send_error(502, f"upstream: {exc}")
                return
            finally:
                conn.close()
            self.send_response_only(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() not in HOP | {"content-length"}:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

        def log_message(self, *args) -> None:  # quiet
            pass

    return Handler


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, required=True)
    ap.add_argument("--upstream", type=int, required=True)
    ap.add_argument("--origin", required=True)
    a = ap.parse_args()
    ThreadingHTTPServer(("127.0.0.1", a.listen), make_handler(a.upstream, a.origin)).serve_forever()


if __name__ == "__main__":
    main()
