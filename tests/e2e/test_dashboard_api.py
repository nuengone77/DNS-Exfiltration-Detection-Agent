"""V-6: accounts, login, sessions and the dashboard routes (S14, contract section 5). Toy model.

Run: .venv/Scripts/python -m unittest tests.e2e.test_dashboard_api -v
"""
import contextlib
import io
import json
import secrets
import unittest
import unittest.mock
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from fastapi.routing import APIRoute

from common.schema import first_error, format_utc
from server import accounts
from server.app import SUMMARY_BUCKETS, bucket_seconds
from server.ratelimit import RateLimiter
from tests.e2e.harness import ServerCase, fixture_event

T0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
CODED = "mfrggzdfmztwq2lk"
JSON = {"Content-Type": "application/json"}
PASSWORD = secrets.token_urlsafe(16)
HOSTILE = "<img src=x onerror=alert(1)>\"'; DROP TABLE alerts;--"


class DashboardCase(ServerCase):
    def setUp(self):
        self.clock, self.seq = T0, 0
        super().setUp()

    def start(self, **options):
        super().start(**{"now": lambda: self.clock, "burst": 1000, "agent_silent_after_s": 10**6, **options})

    def send_names(self, *names, process="keep"):
        events = []
        for name in names:
            self.seq += 1
            e = fixture_event("encoded_name")
            if process != "keep":
                e["process"] = process and {**e["process"], "name": process}
            events.append({**e, "event_id": str(uuid.uuid4()), "seq": self.seq, "ts_utc": format_utc(self.clock),
                           "dns": {**e["dns"], "qname": name}})
        self.assertEqual(self.send(self.agent.body(events, sent=self.clock))[1]["accepted"], len(names))
        self.wait_scored()
        return events

    def get(self, path, name=None, **options):
        status, data = self.call("GET", path, **options)
        self.assertEqual(status, 200, data)
        if name:
            self.assertIsNone(first_error(f"api#{name}", data))
        return data

    def post(self, path, form, headers):
        return self.call("POST", path, json.dumps(form), {**JSON, **headers})

    def audit(self, *actions):
        return [(who, action, json.loads(d)) for who, action, d in
                self.rows("SELECT actor, action, detail FROM audit_log ORDER BY id") if action in actions]


class TestLogin(DashboardCase):
    def setUp(self):
        super().setUp()
        self.app.state.accounts._store.add_account("alice", "analyst", accounts.hash_password(PASSWORD), format_utc(T0))

    def login(self, username="alice", password=PASSWORD, **headers):
        return self.post("/auth/login", {"username": username, "password": password}, headers)

    def cookie(self):
        self.assertEqual(self.login()[0], 200)
        return {"Cookie": self.reply_headers["Set-Cookie"].split(";")[0]}

    def works(self, cookie):
        return self.call("GET", "/api/v1/agents", headers=cookie)[0] == 200

    def test_s14_every_route_refuses_without_a_session(self):
        open_routes = {"/v1/events", "/v1/heartbeat", "/v1/health", "/auth/login", "/auth/logout"}
        routes = [(m, r.path) for r in self.app.routes if isinstance(r, APIRoute) for m in r.methods]
        checked = 0
        for method, path in routes:
            if path in open_routes:
                continue
            for headers in ({}, {"Cookie": "session="}, {"Cookie": "session=" + secrets.token_urlsafe(32)}):
                with self.subTest(path=path, headers=headers):
                    status, data = self.call(method, path.replace("{alert_id}", "a-000001"), headers=headers)
                    self.assertEqual((status, data["error"]["code"]), (401, "not_logged_in"))
                    checked += 1
        self.assertEqual(checked, 3 * 8)

    def test_login_cookie_and_logout(self):
        status, data = self.login()
        self.assertEqual((status, data), (200, {"username": "alice", "role": "analyst"}))
        self.assertIsNone(first_error("api#login_response", data))
        cookie = self.reply_headers["Set-Cookie"]
        for part in ("HttpOnly", "SameSite=strict", "Path=/", "Max-Age=28800"):
            self.assertIn(part, cookie)
        cookie = {"Cookie": cookie.split(";")[0]}
        self.assertTrue(self.works(cookie))
        token = cookie["Cookie"].removeprefix("session=")
        self.assertNotIn(token, str(self.rows("SELECT * FROM sessions")))
        self.assertNotIn(PASSWORD, str(self.rows("SELECT * FROM users")) + str(self.rows("SELECT * FROM audit_log")))
        status, data = self.call("POST", "/auth/logout", headers=cookie)
        self.assertEqual((status, first_error("api#logout_response", data)), (200, None))
        self.assertFalse(self.works(cookie))
        self.assertEqual(self.audit("login", "logout"), [("user:alice", "login", {}), ("user:alice", "logout", {})])

    def test_wrong_login_looks_the_same_for_every_reason(self):
        replies = [self.login(*pair) for pair in
                   (("alice", "wrong"), ("nobody", PASSWORD), (PASSWORD, "x"), ("alice", "\ud800"))]
        self.assertEqual(replies, [replies[0]] * 4)
        self.assertEqual(replies[0][0], 401)
        self.assertNotIn("Set-Cookie", self.reply_headers)
        # An unknown name may be a mistyped password, so it is not written down.
        self.assertEqual([d["username"] for _, _, d in self.audit("login_failed")], ["alice", None, None, "alice"])

    def test_unknown_name_costs_a_password_check_too(self):
        with unittest.mock.patch("server.accounts._scrypt", wraps=accounts._scrypt) as work:
            self.login("nobody")
            self.login("alice", "wrong")
        self.assertEqual(work.call_count, 2)

    def test_guessing_is_slowed_down(self):
        codes = [self.login(password="wrong")[0] for _ in range(6)]
        self.assertEqual(codes, [401] * 5 + [429])
        self.assertGreaterEqual(int(self.reply_headers["Retry-After"]), 1)
        self.assertEqual(self.login()[0], 429)  # also with the right password
        self.assertEqual(self.send(self.agent.body([fixture_event("normal")], sent=self.clock))[0], 200)

    def test_session_ends_when_idle_and_after_eight_hours(self):
        idle = self.cookie()
        self.clock += timedelta(minutes=29)
        self.assertTrue(self.works(idle))
        self.clock += timedelta(minutes=29)
        self.assertTrue(self.works(idle))  # it was used, so the idle time starts again
        self.clock += timedelta(minutes=31)
        self.assertFalse(self.works(idle))
        busy, start = self.cookie(), self.clock
        while self.clock < start + timedelta(hours=8):
            self.assertTrue(self.works(busy))
            self.clock += timedelta(minutes=20)
        self.clock += timedelta(minutes=1)
        self.assertFalse(self.works(busy))

    def test_changed_password_or_removed_account_ends_sessions(self):
        store = self.app.state.accounts._store
        first = self.cookie()
        store.change_password("alice", accounts.hash_password(PASSWORD + "2"), format_utc(T0))
        self.assertFalse(self.works(first))
        self.assertEqual(self.login()[0], 401)
        self.assertEqual(self.login(password=PASSWORD + "2")[0], 200)
        second = {"Cookie": self.reply_headers["Set-Cookie"].split(";")[0]}
        self.assertTrue(self.works(second))
        store.remove_account("alice", format_utc(T0))
        self.assertFalse(self.works(second))

    def test_password_changed_during_login_gives_no_session(self):
        store, old = self.app.state.accounts._store, self.app.state.accounts._store.account("alice")[1]
        store.change_password("alice", accounts.hash_password(PASSWORD + "2"), format_utc(T0))
        self.assertFalse(store.open_session("0" * 64, "alice", old, format_utc(T0), ""))

    def test_other_web_pages_cannot_act(self):
        own = f"http://127.0.0.1:{self.port}"
        self.assertEqual(self.login(Origin="http://evil.test")[0], 403)
        self.assertEqual(self.login(Origin="null")[0], 403)
        self.assertEqual(self.login(Origin=own)[0], 200)
        cookie = {"Cookie": self.reply_headers["Set-Cookie"].split(";")[0]}
        self.send_names(CODED + ".x.test")
        form = {"status": "ack", "note": None}
        path = "/api/v1/alerts/a-000001/triage"
        for origin in ("http://evil.test", f"http://127.0.0.1:{self.port + 1}"):
            self.assertEqual(self.post(path, form, {**cookie, "Origin": origin})[0], 403)
            self.assertEqual(self.call("POST", "/auth/logout", headers={**cookie, "Origin": origin})[0], 403)
        # A plain HTML form cannot send JSON.
        self.assertEqual(self.call("POST", path, json.dumps(form), {**cookie, "Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.get("/api/v1/alerts/a-000001")["alert"]["status"], "new")
        self.assertEqual(self.post(path, form, {**cookie, "Origin": own})[0], 200)

    def test_bad_login_bodies(self):
        self.app.state.accounts.login = lambda *_: self.fail("must not be reached")
        for body in (b"", b"[]", b"{}", b'{"username":1,"password":"x"}', b'{"username":"a","password":"b","c":1}'):
            with self.subTest(body):
                self.assertEqual(self.call("POST", "/auth/login", body, JSON)[0], 400)

    def test_large_login_body(self):
        self.assertEqual(self.login(password="x" * 20_000)[0], 413)

    def test_security_headers(self):
        for method, path in (("GET", "/v1/health"), ("GET", "/api/v1/agents"), ("GET", "/missing")):
            self.call(method, path, headers={})
            self.assertIn("default-src 'self'", self.reply_headers["Content-Security-Policy"])
            self.assertEqual(self.reply_headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(self.reply_headers["Cache-Control"], "no-store")


class TestRoutes(DashboardCase):
    def test_roles(self):
        analyst, admin = self.session("ann", "analyst"), self.session("root-user", "admin")
        self.assertEqual(self.call("GET", "/api/v1/audit", headers=analyst)[1]["error"]["code"], "admin_only")
        page = self.get("/api/v1/audit?limit=2", "audit", headers=admin)
        self.assertEqual([e["action"] for e in page["entries"]], ["login", "account_added"])
        rest = self.get("/api/v1/audit?cursor=" + page["next_cursor"], headers=admin)
        self.assertEqual({e["action"] for e in rest["entries"]}, {"login", "account_added", "detection_started", "server_started"})
        self.assertIsNone(rest["next_cursor"])

    def test_alert_detail(self):
        event, *_ = self.send_names(CODED + ".x.test", CODED + "2.x.test", CODED + ".y.test")
        data = self.get("/api/v1/alerts/a-000001", "alert_detail")
        self.assertEqual((data["event"], data["related_alert_ids"]), (event, ["a-000002"]))
        for bad in ("a-000009", "a-1", "a-0000001", "1", "a-", "a-%D9%A1", "a-" + "9" * 30, "a--00001", "a-000000"):
            with self.subTest(bad):
                self.assertEqual(self.call("GET", "/api/v1/alerts/" + bad)[0], 404)

    def test_window_alert_detail(self):
        self.send_names(*[f"w{i:04d}.example.com" for i in range(160)])
        data = self.get("/api/v1/alerts/a-000001", "alert_detail")
        self.assertEqual((data["alert"]["kind"], data["event"], data["related_alert_ids"]), ("window", None, ["a-000002"]))

    def test_triage_is_saved_and_audited(self):
        self.send_names(CODED + ".x.test")
        path, ann, ben = "/api/v1/alerts/a-000001/triage", self.session("ann", "analyst"), self.session("ben", "analyst")
        status, alert = self.post(path, {"status": "ack", "note": HOSTILE}, ann)
        self.assertEqual((status, first_error("alert", alert)), (200, None))
        self.assertEqual((alert["status"], alert["triage"]), ("ack", {"by": "ann", "at": format_utc(T0), "note": HOSTILE}))
        self.assertEqual(self.get("/api/v1/alerts/a-000001")["alert"], alert)
        self.assertEqual(self.alerts("?status=ack")["alerts"], [alert])
        self.assertEqual(self.alerts("?status=new")["alerts"], [])
        self.assertEqual(self.post(path, {"status": "true_positive", "note": None}, ben)[0], 200)
        self.assertEqual(self.audit("triage"), [
            ("user:ann", "triage", {"alert_id": "a-000001", "from": "new", "to": "ack", "note": HOSTILE}),
            ("user:ben", "triage", {"alert_id": "a-000001", "from": "ack", "to": "true_positive", "note": None})])
        self.assertEqual(self.post("/api/v1/alerts/a-000002/triage", {"status": "ack", "note": None}, ann)[0], 404)

    def test_bad_triage_changes_nothing(self):
        self.send_names(CODED + ".x.test")
        cookie = self.session()
        for form in ({"status": "closed", "note": None}, {"status": ["ack"], "note": None}, {"status": "ack"}, [],
                     {"status": "ack", "note": 5}, {"status": "ack", "note": "x" * 2001}, {"status": "ack", "note": "\ud800"},
                     {"status": "ack", "note": None, "severity": "INFO"}):
            with self.subTest(str(form)[:50]):
                self.assertEqual(self.post("/api/v1/alerts/a-000001/triage", form, cookie)[0], 400)
                if "\\ud800" not in json.dumps(form):  # JSON Schema cannot express this rule
                    self.assertIsNotNone(first_error("api#triage_request", form))
        self.assertEqual(self.alerts()["alerts"][0]["status"], "new")
        self.assertEqual(self.audit("triage"), [])

    def test_incidents(self):
        self.send_names(CODED + ".x.test", CODED + ".trusted-zone.test", process="a.exe")
        self.clock += timedelta(seconds=120)
        self.send_names(CODED + "2.x.test", CODED + "3.x.test", process="b.exe")
        self.clock += timedelta(seconds=121)
        self.send_names(CODED + "4.x.test", process=None)
        data = self.get("/api/v1/incidents", "incidents")
        shown = [(i["incident_id"], i["registered_domain"], i["alert_count"], i["max_severity"], i["processes"])
                 for i in data["incidents"]]
        self.assertEqual(shown, [("i-000003", "x.test", 1, "HIGH", []),
                                 ("i-000002", "trusted-zone.test", 1, "INFO", ["a.exe"]),
                                 ("i-000001", "x.test", 3, "HIGH", ["a.exe", "b.exe"])])
        self.assertEqual((data["incidents"][2]["first_utc"], data["incidents"][2]["last_utc"]),
                         (format_utc(T0), format_utc(T0 + timedelta(seconds=120))))
        page = self.get("/api/v1/incidents?limit=2")
        self.assertEqual(self.get("/api/v1/incidents?limit=2&cursor=" + page["next_cursor"])["incidents"],
                         data["incidents"][2:])
        since = format_utc(T0 + timedelta(seconds=1))
        self.assertEqual(len(self.get("/api/v1/incidents?since=" + since)["incidents"]), 2)
        self.assertEqual(self.get("/api/v1/alerts/a-000003")["related_alert_ids"], ["a-000004", "a-000001"])

    def test_incident_keeps_its_highest_severity(self):
        self.send_names(CODED + ".x.test")
        store = self.app.state.accounts._store
        alert = self.alerts()["alerts"][0]
        store.add_scores([], [{**alert, "severity": "MEDIUM"}])
        (incident,) = self.get("/api/v1/incidents", "incidents")["incidents"]
        self.assertEqual((incident["alert_count"], incident["max_severity"]), (2, "HIGH"))

    def test_summary(self):
        self.send_names(CODED + ".x.test", CODED + ".trusted-zone.test", "www.example.com")
        self.beat(self.agent.heartbeat(sent=self.clock))
        self.clock += timedelta(minutes=16)
        self.send_names(CODED + "2.x.test")
        data = self.get("/api/v1/summary?since=" + format_utc(T0), "summary")
        self.assertEqual(data["alerts_by_severity"], {"HIGH": 2, "MEDIUM": 0, "INFO": 1})
        self.assertEqual((data["events"], data["agents_online"], data["agents_silent"]), (4, 1, 1))
        self.assertTrue(data["scoring_available"])
        self.assertEqual(data["model"]["model_id"], "toy")
        times = data["alerts_over_time"]
        self.assertEqual(len(times), 17)  # 12:00 to 12:16, one per minute, empty ones included
        self.assertEqual(times[0], {"start_utc": format_utc(T0), "HIGH": 1, "MEDIUM": 0, "INFO": 1})
        self.assertEqual((times[5]["HIGH"], times[16]["HIGH"]), (0, 1))
        later = self.get("/api/v1/summary?since=" + format_utc(T0 + timedelta(minutes=1)))
        self.assertEqual((later["alerts_by_severity"]["HIGH"], later["events"]), (1, 1))

    def test_summary_with_extreme_start_times(self):
        self.send_names(CODED + ".x.test")
        for since, alerts in (("0001-01-01T00:00:00.000Z", 1), ("9999-12-31T23:59:59.999Z", 0)):
            data = self.get("/api/v1/summary?since=" + since, "summary")
            self.assertEqual(data["alerts_by_severity"]["HIGH"], alerts)
            self.assertLessEqual(len(data["alerts_over_time"]), SUMMARY_BUCKETS + 1)
        self.assertEqual([bucket_seconds(s) for s in (0, 5760, 5761, 86400, 86400 * 96, 86400 * 97)],
                         [60, 60, 300, 900, 86400, 172800])

    def test_model_page(self):
        data = self.get("/api/v1/model", "model")
        self.assertEqual(data["known_limitations"], ["toy warning", "toy limit"])
        self.assertEqual(data["validation"]["recall_at_t_high"], 0.5)

    def test_without_a_model(self):
        self.stop_all()
        with self.assertLogs("server.scoring"):
            self.start(detector=None)
            self.assertEqual(self.call("GET", "/api/v1/model")[0], 503)
            data = self.get("/api/v1/summary", "summary")
        self.assertEqual((data["scoring_available"], data["model"]), (False, None))

    def test_bad_parameters(self):
        for query in ("alerts?severity=high", "alerts?status=x", "alerts?limit=201", "alerts?cursor=-1", "alerts?since=today",
                      "summary?since=2026-02-30T00:00:00.000Z", "incidents?since=x", "audit?limit=0"):
            with self.subTest(query):
                self.assertEqual(self.call("GET", "/api/v1/" + query)[0], 400)


class TestCommandLine(DashboardCase):
    def setUp(self):
        super().setUp()
        self.answers = []
        (self.root / "agent.key").write_text(self.agent.key.hex(), encoding="ascii")
        (self.root / "agent.key").chmod(0o600)
        self.settings = self.root / "server.yaml"
        self.settings.write_text(yaml.safe_dump({
            "bind_ip": "127.0.0.1", "port": 8000, "db_path": str(self.db), "detection_config": "unused",
            "max_body_bytes": 1048576, "replay_window_s": 300, "rate_limit": {"requests_per_s": 5, "burst": 20},
            "agent_silent_after_s": 120, "scoring_timeout_s": 10,
            "agents": [{"agent_id": "win-vm-01", "token_sha256": self.agent.credential.token_sha256,
                        "hmac_key_file": str(self.root / "agent.key")}]}), encoding="utf-8")

    def run_command(self, *arguments, answers=()):
        out = io.StringIO()
        with unittest.mock.patch("getpass.getpass", side_effect=list(answers)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = accounts.main(["--config", str(self.settings), *arguments])
        self.assertNotIn(PASSWORD, out.getvalue())
        return code, out.getvalue()

    def test_account_life_while_the_server_runs(self):
        self.assertEqual(self.rows("SELECT COUNT(*) FROM users"), [(0,)])  # no default account
        form = {"username": "alice", "password": PASSWORD}
        self.assertEqual(self.run_command("add", "alice", "--role", "admin", answers=[PASSWORD] * 2)[0], 0)
        self.assertEqual(self.post("/auth/login", form, {}), (200, {"username": "alice", "role": "admin"}))
        self.assertEqual(self.run_command("list"), (0, "alice admin\n"))
        self.assertEqual(self.run_command("add", "alice", answers=[PASSWORD] * 2)[0], 2)
        self.assertEqual(self.run_command("password", "alice", answers=[PASSWORD + "2"] * 2)[0], 0)
        self.assertEqual(self.post("/auth/login", form, {})[0], 401)
        self.assertEqual(self.run_command("remove", "alice")[0], 0)
        self.assertEqual(self.run_command("remove", "alice")[0], 2)
        self.assertEqual([a for _, a, _ in self.audit("account_added", "password_changed", "account_removed")],
                         ["account_added", "password_changed", "account_removed"])

    def test_bad_accounts_are_refused(self):
        self.assertEqual(self.run_command("add", "bob", answers=["short"])[0], 2)
        self.assertEqual(self.run_command("add", "bob", answers=[PASSWORD, PASSWORD + "x"])[0], 2)
        for name in ("Bob", "b", "1bob", "bob smith", "x" * 33, "bob\n"):
            self.assertEqual(self.run_command("add", name, answers=[PASSWORD] * 2)[0], 2)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM users"), [(0,)])


class TestLimiterMemory(unittest.TestCase):
    def test_old_addresses_are_forgotten_but_blocked_ones_are_not(self):
        now = [0.0]
        limiter = RateLimiter(0.01, 2, clock=lambda: now[0])
        for i in range(1100):
            limiter.retry_after(str(i))
        now[0] = 150
        self.assertEqual([limiter.retry_after("blocked") for _ in range(3)][:2], [0, 0])
        self.assertLess(len(limiter._buckets), 10)
        self.assertGreater(limiter.retry_after("blocked"), 0)


if __name__ == "__main__":
    unittest.main()
