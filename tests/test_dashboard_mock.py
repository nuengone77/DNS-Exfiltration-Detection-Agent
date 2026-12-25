"""UI-1: the mock API answers like the contract says, and the pages keep the display rules.

Run: .venv/Scripts/python -m unittest tests.test_dashboard_mock -v
"""
import http.client
import json
import re
import shutil
import subprocess
import threading
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone

from common.schema import first_error, parse_utc
from dashboard.mock.server import HEADERS, STATIC, MockServer
from server.accounts import IDLE
from tests.e2e.harness import ServerCase

SCHEMAS = {"summary": "summary", "alerts": "alerts", "alerts/a-000001": "alert_detail", "alerts/a-000002": "alert_detail",
           "alerts/a-000004": "alert_detail", "incidents": "incidents", "agents": "agents", "model": "model", "audit": "audit"}


class TestMock(unittest.TestCase):
    def setUp(self):
        self.server = MockServer(0)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.cookie = {}

    def call(self, method, path, form=None):
        with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)) as c:
            c.request(method, path, None if form is None else json.dumps(form), self.cookie)
            reply = c.getresponse()
            self.headers, body = reply.headers, reply.read()
            data = json.loads(body) if reply.headers["Content-Type"] == "application/json" else body
            if reply.status != 200:
                self.assertIsNone(first_error("api#error", data))
            return reply.status, data

    def login(self, username="alice"):
        status, data = self.call("POST", "/auth/login", {"username": username, "password": "anything"})
        self.assertEqual((status, first_error("api#login_response", data)), (200, None))
        self.cookie = {"Cookie": self.headers["Set-Cookie"].split(";")[0]}

    def test_every_route_needs_a_login_and_follows_the_schema(self):
        for path in SCHEMAS:
            self.assertEqual(self.call("GET", "/api/v1/" + path)[0], 401)
        self.login()
        for path, schema in SCHEMAS.items():
            with self.subTest(path):
                status, data = self.call("GET", "/api/v1/" + path)
                self.assertEqual((status, first_error(f"api#{schema}", data)), (200, None))
        self.call("POST", "/auth/logout")
        self.assertEqual(self.call("GET", "/api/v1/alerts")[0], 401)

    def test_login_failure_and_roles(self):
        self.assertEqual(self.call("POST", "/auth/login", {"username": "alice", "password": "wrong"})[0], 401)
        self.login("bob")
        self.assertEqual(self.call("GET", "/api/v1/audit")[0], 403)

    def test_filters_pages_and_recent_times(self):
        self.login()
        _, page = self.call("GET", "/api/v1/alerts?limit=3")
        _, rest = self.call("GET", "/api/v1/alerts?limit=3&cursor=" + page["next_cursor"])
        self.assertEqual([len(page["alerts"]), len(rest["alerts"]), rest["next_cursor"]], [3, 1, None])
        _, high = self.call("GET", "/api/v1/alerts?severity=HIGH")
        self.assertEqual([a["alert_id"] for a in high["alerts"]], ["a-000001"])
        age = datetime.now(timezone.utc) - parse_utc(page["alerts"][0]["created_utc"])
        self.assertLess(abs(age), timedelta(minutes=5))
        self.assertEqual(self.call("GET", "/api/v1/alerts?limit=0")[0], 400)

    def test_triage_is_remembered(self):
        self.login()
        path = "/api/v1/alerts/a-000001"
        status, alert = self.call("POST", path + "/triage", {"status": "ack", "note": "<b>x</b>"})
        self.assertEqual((status, first_error("alert", alert)), (200, None))
        self.assertEqual(self.call("GET", path)[1]["alert"], alert)
        self.assertEqual(self.call("POST", path + "/triage", {"status": "closed", "note": None})[0], 400)
        self.assertEqual(self.call("POST", "/api/v1/alerts/a-000099/triage", {"status": "ack", "note": None})[0], 404)

    def test_only_page_files_are_served(self):
        self.assertIn(b"<!doctype html>", self.call("GET", "/")[1])
        for path in ("/../mock/server.py", "/..%2fmock/server.py", "/C:/Windows/win.ini", "/missing.js", "/api/v1/x"):
            with self.subTest(path):
                self.assertIn(self.call("GET", path)[0], (401, 404))


class TestPages(unittest.TestCase):
    def test_no_html_injection_storage_or_outside_address(self):
        banned = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|"
                            r"localStorage|sessionStorage|\bstyle=|\bon[a-z]+=|https?://(?!www\.w3\.org/2000/svg)|url\(")
        files = [p for p in STATIC.rglob("*") if p.is_file()]
        self.assertGreaterEqual(len(files), 5)
        for path in files:
            with self.subTest(path.name):
                self.assertIsNone(banned.search(path.read_text(encoding="utf-8")))

    @unittest.skipUnless(shutil.which("node"), "needs Node.js")
    def test_text_functions(self):
        script = f"""
            import {{ ago, bytes, defang, ratio, shorten, utcTime, visible }} from {json.dumps((STATIC / "text.js").as_uri())};
            console.log(JSON.stringify([defang("a.b.test"), visible("evil\\u202egpj.exe\\n"), shorten("x".repeat(60) + ".test", 20),
              shorten("short"), utcTime("2026-12-07T10:15:31.400Z"), utcTime(null),
              [0, 0.0001, 0.0098, 0.9999, 1, null].map(ratio), ago(0, 119000), ago(5000, 0), bytes(120394)]))"""
        out = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True,
                             encoding="utf-8", check=True, timeout=30).stdout
        self.assertEqual(json.loads(out), ["a[.]b[.]test", "evil\\u202egpj.exe\\u000a", "xxxxxxxxxxxxx…x.test", "short",
                                           "2026-12-07 10:15:31", "–",
                                           ["0.000", "<0.001", "0.010", ">0.999", "1.000", "–"], "1 นาทีก่อน", "0 วินาทีก่อน", "117.6 KB"])

    @unittest.skipUnless(shutil.which("node"), "needs Node.js")
    def test_filters_in_the_address(self):
        script = f"""
            import {{ cleanDomain, listAddress, overviewAddress, readAddress, since }} from {json.dumps((STATIC / "filters.js").as_uri())};
            const full = "#/alerts?range=7d&severity=HIGH&status=new&agent_id=win-vm-01&registered_domain=a%26b.test";
            console.log(JSON.stringify([listAddress(readAddress(full).filters) === full, readAddress(full).filters.registered_domain,
              readAddress("#/overview?range=all"), listAddress(readAddress("#/alerts?severity=x&range=constructor").filters),
              readAddress("#/alerts/a-000001"), readAddress("#/alerts/a-1/../x").view,
              ["#/model", "#/agents", "#/x", "", "#/alertsx"].map((a) => readAddress(a).view), overviewAddress("7d"),
              since("1h", Date.UTC(2026, 11, 22, 12)), since("all", 0) === undefined, cleanDomain(" Evil-Lab[.]test. ")]))"""
        out = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True,
                             encoding="utf-8", check=True, timeout=30).stdout
        self.assertEqual(json.loads(out), [True, "a&b.test", {"view": "overview", "range": "24h"}, "#/alerts", {"view": "detail", "id": "a-000001"},
                                           "list", ["model", "agents", "overview", "overview", "overview"], "#/overview?range=7d",
                                           "2026-12-22T11:00:00.000Z", True, "evil-lab.test"])

    @unittest.skipUnless(shutil.which("node"), "needs Node.js")
    def test_chart_arithmetic(self):
        """No alert is lost when buckets are joined, and columns start at round times."""
        script = f"""
            import {{ axisValues, period, tickLabel, timeTicks, toColumns }} from {json.dumps((STATIC / "chart.js").as_uri())};
            const start = Date.UTC(2026, 11, 21, 12, 15);
            const buckets = Array.from({{ length: 97 }}, (_, i) => ({{
              start_utc: new Date(start + i * 900000).toISOString(), HIGH: i % 2, MEDIUM: 1, INFO: i }}));
            const columns = toColumns(buckets);
            const sum = (k) => columns.reduce((a, c) => a + c[k], 0);
            console.log(JSON.stringify([columns.length, columns.every((c) => c.start % c.seconds === 0), columns[0].seconds,
              sum("HIGH"), sum("MEDIUM"), sum("INFO"), sum("total"), period(columns[0]),
              [0, 1, 4, 5, 9, 131, 1000].map((n) => axisValues(n)),
              timeTicks(columns[0].start, columns.at(-1).start + 3600, 5).map(tickLabel), toColumns(buckets.slice(0, 1)).length]))"""
        out = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True,
                             encoding="utf-8", check=True, timeout=30).stdout
        self.assertEqual(json.loads(out), [
            25, True, 3600, 48, 97, 4656, 4801, "2026-12-21 12:00–13:00",
            [[0, 1], [0, 1], [0, 1, 2, 3, 4], [0, 2, 4, 6], [0, 5, 10], [0, 50, 100, 150], [0, 500, 1000]],
            ["12:00", "18:00", "12-22", "06:00", "12:00"], 1])

    @unittest.skipUnless(shutil.which("node"), "needs Node.js")
    def test_idle_time_matches_the_server(self):
        minutes = IDLE.total_seconds() / 60
        script = f"""
            import {{ isIdle }} from {json.dumps((STATIC / "session.js").as_uri())};
            const end = 5 + {minutes} * 60000;
            console.log(JSON.stringify([isIdle(5, end - 1), isIdle(5, end), isIdle(null, end)]))"""
        out = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True,
                             encoding="utf-8", check=True, timeout=30).stdout
        self.assertEqual(json.loads(out), [False, True, False])

    def test_every_element_a_script_uses_exists(self):
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        ids = re.findall(r'\bid="([^"]+)"', page)
        self.assertEqual(len(ids), len(set(ids)))
        used = {i for p in STATIC.glob("*.js") for i in re.findall(r'\$\("([^"]+)"\)', p.read_text(encoding="utf-8"))}
        self.assertEqual(used - set(ids), set())


class TestRealServerServesThePages(ServerCase):
    def test_files_types_and_headers(self):
        kinds = {"/": "text/html", "/app.js": "text/javascript", "/detail.js": "text/javascript", "/style.css": "text/css", "/icon.svg": "image/svg+xml"}
        for path, kind in kinds.items():
            with self.subTest(path), closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)) as c:
                c.request("GET", path)
                reply = c.getresponse()
                reply.read()
                self.assertEqual((reply.status, reply.headers["Content-Type"].split(";")[0]), (200, kind))
                for name, value in HEADERS.items():  # the mock must not be more permissive
                    self.assertEqual(reply.headers[name], value)
        for path in ("/missing", "/../mock/server.py", "/..%2f..%2fserver/app.py"):
            self.assertEqual(self.call("GET", path)[0], 404)


if __name__ == "__main__":
    unittest.main()
