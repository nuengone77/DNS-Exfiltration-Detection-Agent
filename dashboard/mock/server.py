"""Mock of the dashboard API, for building the pages without the real server (UI-1).

    python dashboard/mock/server.py        then open http://127.0.0.1:8100

Data: contract/fixtures/api/*.json, moved in time so that the newest alert is about a minute old.
Made-up data, on this computer only. Any username of the fixtures' style works: `alice` is an
admin, every other name an analyst, and the password is anything except "wrong".
Triage works but is forgotten when the mock stops. The routes follow contract section 5; the
time filter `since` is applied to alerts, incidents and the counts of the summary. Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "dashboard" / "static"
FIXTURES = ROOT / "contract" / "fixtures" / "api"
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".svg": "image/svg+xml"}
# The same headers as server/app.py, so that a page which breaks them fails here too.
HEADERS = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
           "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}
STATUSES = ("new", "ack", "false_positive", "true_positive")
_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
_TIME = re.compile(r'"(20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z)"')


def _text(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        self.status, self.code, self.message = status, code, message


class MockData:
    """What the routes answer. No network code, so tests can call it."""

    def __init__(self, now: datetime | None = None) -> None:
        raw = {p.stem: p.read_text(encoding="utf-8") for p in FIXTURES.glob("*.json")}
        then = datetime.strptime(json.loads(raw["summary"])["server_time_utc"], _FORMAT).replace(tzinfo=timezone.utc)
        shift: timedelta = (now or datetime.now(timezone.utc)) - then

        def moved(match: re.Match[str]) -> str:
            old = datetime.strptime(match[1], _FORMAT).replace(tzinfo=timezone.utc)
            return f'"{_text(old + shift)}"'
        self.data = {name: json.loads(_TIME.sub(moved, text)) for name, text in raw.items()}
        self.alerts = self.data["alerts"]["alerts"]
        self.sessions: dict[str, str] = {}

    def login(self, form: Any) -> tuple[str, dict[str, str]]:
        if not isinstance(form, dict) or form.keys() != {"username", "password"}:
            raise Refused(400, "schema_invalid", "Send exactly these fields: password, username.")
        if form["password"] == "wrong" or not re.fullmatch(r"[a-z][a-z0-9_-]{2,31}", str(form["username"])):
            raise Refused(401, "login_failed", "Wrong username or password.")
        token = secrets.token_urlsafe(32)
        self.sessions[token] = form["username"]
        return token, {"username": form["username"], "role": self.role(form["username"])}

    @staticmethod
    def role(username: str) -> str:
        return "admin" if username == "alice" else "analyst"

    def get(self, path: str, query: dict[str, str], username: str) -> dict[str, Any]:
        name = path.removeprefix("/api/v1/")
        if name == "alerts":
            wanted = {k: query[k] for k in ("severity", "agent_id", "status", "registered_domain") if k in query}
            found = [a for a in self.alerts if all(a[k] == v for k, v in wanted.items())
                     and a["created_utc"] >= query.get("since", "")]
            return self._page("alerts", found, query, lambda a: int(a["alert_id"][2:]))
        if name.startswith("alerts/"):
            return self._detail(name.removeprefix("alerts/"))
        if name == "incidents":
            found = [i for i in self.data["incidents"]["incidents"] if i["last_utc"] >= query.get("since", "")]
            return self._page("incidents", found, query, lambda i: int(i["incident_id"][2:]))
        if name == "audit":
            if self.role(username) != "admin":
                raise Refused(403, "admin_only", "This needs the admin role.")
            return self._page("entries", self.data["audit"]["entries"], query, lambda e: e["id"])
        if name == "summary":
            return self._summary(query.get("since"))
        if name in ("agents", "model"):
            return self.data[name]
        raise Refused(404, "http_404", "Request refused.")

    def _summary(self, since: str | None) -> dict[str, Any]:
        """The fixture's answer with the alerts counted per hour since then, like the real server."""
        now = datetime.now(timezone.utc)
        since = since or _text(now - timedelta(days=1))
        hour = datetime.strptime(since, _FORMAT).replace(minute=0, second=0, microsecond=0, tzinfo=timezone.utc)
        buckets = []
        while hour <= now and len(buckets) < 24 * 31:
            buckets.append({"start_utc": _text(hour), "HIGH": 0, "MEDIUM": 0, "INFO": 0})
            hour += timedelta(hours=1)
        total = {"HIGH": 0, "MEDIUM": 0, "INFO": 0}
        for alert in self.alerts:
            if alert["created_utc"] >= since:
                total[alert["severity"]] += 1
                for bucket in reversed(buckets):
                    if bucket["start_utc"] <= alert["created_utc"]:
                        bucket[alert["severity"]] += 1
                        break
        return {**self.data["summary"], "since": since, "server_time_utc": _text(now),
                "alerts_by_severity": total, "alerts_over_time": buckets}

    def triage(self, alert_id: str, form: Any, username: str) -> dict[str, Any]:
        alert = self._alert(alert_id)
        if not isinstance(form, dict) or form.keys() != {"status", "note"} or form["status"] not in STATUSES:
            raise Refused(400, "schema_invalid", "Send status and note.")
        if form["note"] is not None and (not isinstance(form["note"], str) or len(form["note"]) > 2000):
            raise Refused(400, "schema_invalid", "note must be null or text of at most 2000 characters.")
        alert.update(status=form["status"], triage={
            "by": username, "at": _text(datetime.now(timezone.utc)), "note": form["note"]})
        return alert

    def _alert(self, alert_id: str) -> dict[str, Any]:
        for alert in self.alerts:
            if alert["alert_id"] == alert_id:
                return alert
        raise Refused(404, "not_found", "No such alert.")

    def _detail(self, alert_id: str) -> dict[str, Any]:
        alert = self._alert(alert_id)
        for name in ("alert_detail", "alert_detail_window"):
            if self.data[name]["alert"]["alert_id"] == alert_id:
                return {**self.data[name], "alert": alert}
        return {"alert": alert, "event": None, "related_alert_ids": []}  # no fixture has its event

    @staticmethod
    def _page(name: str, found: list[Any], query: dict[str, str], number: Any) -> dict[str, Any]:
        limit, cursor = query.get("limit", "50"), query.get("cursor", "9" * 15)
        if not limit.isdigit() or not 1 <= int(limit) <= 200 or not cursor.isdigit():
            raise Refused(400, "bad_parameters", "Invalid query parameters.")
        found = [x for x in found if number(x) < int(cursor)]
        page = found[:int(limit)]
        return {name: page, "next_cursor": str(number(page[-1])) if len(found) > len(page) else None}


class Handler(BaseHTTPRequestHandler):
    server: "MockServer"

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if url.path.startswith(("/api/", "/auth/")):
            query = {k: v[-1] for k, v in parse_qs(url.query).items()}
            self._answer(lambda: self.server.data.get(url.path, query, self._user()[1]))
        else:
            self._file("index.html" if url.path == "/" else url.path.lstrip("/"))

    def do_POST(self) -> None:
        body = self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 16 * 1024))
        data, path = self.server.data, urlsplit(self.path).path
        if path == "/auth/logout":
            data.sessions.pop(self._token(), None)
            return self._send(200, {"status": "ok"}, {"Set-Cookie": "session=; Max-Age=0; Path=/; HttpOnly; SameSite=strict"})
        if path == "/auth/login":
            try:
                token, user = data.login(self._form(body))
            except Refused as e:
                return self._refuse(e)
            return self._send(200, user, {"Set-Cookie": f"session={token}; Path=/; HttpOnly; SameSite=strict"})
        match = re.fullmatch(r"/api/v1/alerts/([^/]+)/triage", path)
        self._answer(lambda: data.triage(match[1], self._form(body), self._user()[1]) if match else data.get(path, {}, ""))

    def _token(self) -> str:
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("session")
        return cookie.value if cookie else ""

    def _user(self) -> tuple[str, str]:
        token = self._token()
        if token not in self.server.data.sessions:
            raise Refused(401, "not_logged_in", "Log in first.")
        return token, self.server.data.sessions[token]

    @staticmethod
    def _form(body: bytes) -> Any:
        try:
            return json.loads(body)
        except ValueError:
            raise Refused(400, "invalid_json", "Body is not valid JSON.") from None

    def _answer(self, make: Any) -> None:
        try:
            self._send(200, make())
        except Refused as e:
            self._refuse(e)

    def _refuse(self, e: Refused) -> None:
        self._send(e.status, {"error": {"code": e.code, "message": e.message}})

    def _file(self, name: str) -> None:
        path = (STATIC / name).resolve()
        if not path.is_relative_to(STATIC) or not path.is_file() or path.suffix not in TYPES:
            return self._refuse(Refused(404, "http_404", "Request refused."))
        self._reply(200, path.read_bytes(), TYPES[path.suffix], {})

    def _send(self, status: int, data: Any, headers: dict[str, str] | None = None) -> None:
        self._reply(status, json.dumps(data).encode(), "application/json", headers or {})

    def _reply(self, status: int, body: bytes, kind: str, headers: dict[str, str]) -> None:
        self.send_response(status)
        for name, value in {**HEADERS, **headers, "Content-Type": kind, "Content-Length": str(len(body))}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: Any) -> None:
        pass


class MockServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)  # never reachable from the network
        self.data = MockData()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mock dashboard API (made-up data)")
    parser.add_argument("--port", type=int, default=8100)
    port = parser.parse_args().port
    print(f"Mock dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)", flush=True)
    MockServer(port).serve_forever()
