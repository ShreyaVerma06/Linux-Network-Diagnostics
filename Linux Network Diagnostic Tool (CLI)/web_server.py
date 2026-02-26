#!/usr/bin/env python3

import json
import os
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


ROOT = os.path.dirname(os.path.abspath(__file__))
WEBUI_DIR = os.path.join(ROOT, "webui")


def run_netdiag(args: list[str]) -> tuple[int, str]:
    cmd = [sys.executable, os.path.join(ROOT, "netdiag.py")] + args
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    out = (p.stdout or "").strip()
    if out:
        return p.returncode, out
    return p.returncode, (p.stderr or "").strip()


def truthy(v: str) -> bool:
    return v.lower() in {"1", "true", "yes", "on"}


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _send_text(self, status: int, text: str) -> None:
        self._send(status, (text or "").encode("utf-8"), "text/plain; charset=utf-8")

    def log_message(self, fmt: str, *args) -> None:
        # Keep server output clean.
        return

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/diagnose":
            qs = parse_qs(parsed.query or "")
            host = (qs.get("host", [""])[0] or "").strip()
            if not host:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "host is required"})
                return

            args: list[str] = ["--host", host, "--json"]

            # Map dashboard toggles to CLI flags
            if truthy((qs.get("ping", ["0"])[0] or "0").strip()):
                args.append("--ping")
            if truthy((qs.get("dns", ["0"])[0] or "0").strip()):
                args.append("--dns")
            if truthy((qs.get("scan", ["0"])[0] or "0").strip()):
                args.append("--scan")
            if truthy((qs.get("http", ["0"])[0] or "0").strip()):
                args.append("--http")
            if truthy((qs.get("https", ["0"])[0] or "0").strip()):
                args.append("--https")

            ports = (qs.get("ports", [""])[0] or "").strip()
            if ports:
                args += ["--ports", ports]

            concurrency = (qs.get("concurrency", [""])[0] or "").strip()
            if concurrency:
                args += ["--concurrency", concurrency]

            code, output = run_netdiag(args)
            if code != 0 and not output:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "netdiag failed"})
                return

            try:
                payload = json.loads(output) if output else {}
            except json.JSONDecodeError:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "error": "netdiag returned non-json output", "output": output},
                )
                return

            self._send_json(HTTPStatus.OK, payload)
            return

        if path in {"/", "/index.html"}:
            file_path = os.path.join(WEBUI_DIR, "index.html")
            try:
                with open(file_path, "rb") as f:
                    self._send(HTTPStatus.OK, f.read(), "text/html; charset=utf-8")
            except OSError:
                self._send_text(HTTPStatus.NOT_FOUND, "index.html not found")
            return

        if path == "/styles.css":
            file_path = os.path.join(WEBUI_DIR, "styles.css")
            try:
                with open(file_path, "rb") as f:
                    self._send(HTTPStatus.OK, f.read(), "text/css; charset=utf-8")
            except OSError:
                self._send_text(HTTPStatus.NOT_FOUND, "styles.css not found")
            return

        if path == "/app.js":
            file_path = os.path.join(WEBUI_DIR, "app.js")
            try:
                with open(file_path, "rb") as f:
                    self._send(HTTPStatus.OK, f.read(), "text/javascript; charset=utf-8")
            except OSError:
                self._send_text(HTTPStatus.NOT_FOUND, "app.js not found")
            return

        self._send_text(HTTPStatus.NOT_FOUND, "Not found")


def main(argv: list[str]) -> int:
    host = "127.0.0.1"
    port = 8787
    if len(argv) >= 2:
        port = int(argv[1])

    httpd = HTTPServer((host, port), Handler)
    print(f"NetDiag Dashboard running at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

