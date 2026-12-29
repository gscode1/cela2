#!/usr/bin/env python3
"""Minimal HTTPS mock for api.anthropic.com used by the local Cela 2.0 PoC demo."""

import argparse
import http.server
import json
import ssl
import time


def make_handler(expected_key: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _reject(self, status: int, body: bytes = b""):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if "Proxy-Authorization" in self.headers:
                self._reject(400, b"Proxy-Authorization leaked\n")
                return False
            got = self.headers.get("x-api-key", "")
            if got != expected_key:
                self._reject(401, b"invalid x-api-key\n")
                return False
            return True

        def do_POST(self):
            # Read the body first: closing with unread data resets the connection, which can
            # lose an error response.
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if self.path != "/v1/messages":
                self._reject(404)
                return
            if not self._check_auth():
                return
            try:
                item = json.loads(raw).get("item", 0)
            except Exception:
                item = 0
            body = json.dumps({"ok": True, "reply": f"summary-{item}"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path != "/v1/stream":
                self._reject(404)
                return
            if not self._check_auth():
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for i in range(300):
                    chunk = f"data: tick-{i}\n\n".encode()
                    self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.2)
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

    return Handler


def main():
    p = argparse.ArgumentParser(description="Mock HTTPS LLM server for Cela 2.0 demo")
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--port", type=int, default=18443)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--expected-key", required=True)
    args = p.parse_args()

    srv = http.server.ThreadingHTTPServer((args.bind, args.port), make_handler(args.expected_key))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"mock_llm listening on https://{args.bind}:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
