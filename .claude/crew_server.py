"""Local viewer server for the crew office page (coordinator tooling, not project code).

Serves exactly two things, on 127.0.0.1 only:
  GET /            -> dns_exfil_crew_office.html (repo root)
  GET /events?from=N -> Server-Sent Events, one per line of .claude/crew-events.jsonl,
                        starting after line N; each SSE id is the 1-based line number.

It runs nothing and accepts no input besides the `from` number. Requests whose Host
header is not localhost/127.0.0.1 are refused (blocks DNS-rebinding pages).

Run:  python .claude/crew_server.py            (port 8765)
      python .claude/crew_server.py --port 9000
"""
from __future__ import annotations

import argparse
import json
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "dns_exfil_crew_office.html"
EVENTS = ROOT / ".claude" / "crew-events.jsonl"
POLL_S = 0.5
KEEPALIVE_S = 15.0


def read_complete_lines(path: Path, offset: int) -> tuple[list[str], int, bool]:
    """Return (complete lines after byte `offset`, new offset, whether the file was reset).

    A partial last line is left for the next call.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return [], 0, offset > 0
    reset = size < offset  # truncated or replaced: start over
    if reset:
        offset = 0
    if size == offset:
        return [], offset, reset
    with path.open("rb") as f:
        f.seek(offset)
        chunk = f.read(size - offset)
    end = chunk.rfind(b"\n")
    if end < 0:
        return [], offset, reset
    body = chunk[: end + 1]
    lines = body.decode("utf-8", errors="replace").splitlines()
    return lines, offset + len(body), reset


class Handler(BaseHTTPRequestHandler):
    server_version = "CrewOffice/1"

    def log_message(self, fmt: str, *args: object) -> None:  # keep the console quiet
        pass

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in ("127.0.0.1", "localhost", "::1")

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        if not self._host_ok():
            self.send_error(HTTPStatus.FORBIDDEN, "Host not allowed")
            return
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            self._serve_page()
        elif url.path == "/events":
            self._serve_events(url.query)
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def _serve_page(self) -> None:
        data = PAGE.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _serve_events(self, query: str) -> None:
        start_after = 0
        raw = self.headers.get("Last-Event-ID") or (parse_qs(query).get("from") or ["0"])[0]
        if raw.isdigit():
            start_after = int(raw)

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        line_no, offset, last_send = 0, 0, time.monotonic()
        try:
            self.wfile.write(b"retry: 2000\n\n")
            while True:
                lines, offset, reset = read_complete_lines(EVENTS, offset)
                if reset:
                    line_no = start_after = 0
                    self.wfile.write(b"event: reset\ndata: {}\n\n")
                for line in lines:
                    line_no += 1
                    if line_no <= start_after or not line.strip():
                        continue
                    try:
                        json.loads(line)
                    except ValueError:
                        continue
                    self.wfile.write(f"id: {line_no}\ndata: {line}\n\n".encode("utf-8"))
                    last_send = time.monotonic()
                if line_no < start_after:  # cursor beyond the file (file was reset)
                    start_after = line_no
                if time.monotonic() - last_send > KEEPALIVE_S:
                    self.wfile.write(b": keepalive\n\n")
                    last_send = time.monotonic()
                self.wfile.flush()
                time.sleep(POLL_S)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.daemon_threads = True
    print(f"crew office -> http://127.0.0.1:{args.port}/   (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
