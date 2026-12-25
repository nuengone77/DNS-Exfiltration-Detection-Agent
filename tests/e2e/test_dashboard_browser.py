"""UI-5: the dashboard in a real, headless browser against the real server on 127.0.0.1.

Hostile text in agent data must stay text, the page must talk to its own server only, and the
pages must fit on a narrow screen. Made-up data and a toy model.

Run: .venv/Scripts/python -m unittest tests.e2e.test_dashboard_browser -v
Set DASHBOARD_SCREENSHOTS to a folder to save pictures of every page.
"""
import json
import os
import random
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from common.schema import format_utc
from server.accounts import IDLE, hash_password
from tests.e2e.harness import ServerCase, fixture_event

try:
    from playwright.sync_api import Error as BrowserError
    from playwright.sync_api import expect, sync_playwright
except ImportError:
    raise unittest.SkipTest("needs Playwright: pip install -r requirements-test.txt") from None

IMG = '<img src=x onerror=__ran=1>'
SCRIPT = '"><script>__ran=1</script>'
PAGES = {"overview": "#/overview", "list": "#/alerts", "agents": "#/agents", "model": "#/model"}
PASSWORD = "made-up test password"
# Everything the page itself may contain. Anything else in the body was injected.
FOREIGN = "img, script, iframe, object, embed, base, link, style, [onerror], [onload], [onclick], a[href^='http'], a[href^='javascript']"
FIXED_WORDS = {"severity", "status", "kind", "level", "alert_id", "forward_mode", "scorer", "next_cursor", "related_alert_ids"}


def poison(value, key=""):
    """The same answer with hostile text in every free-text field, whatever the server would let in."""
    if isinstance(value, dict):
        return {k: poison(v, k) for k, v in value.items()}
    if key in FIXED_WORDS or key.endswith("_utc") or key == "at":
        return value
    if isinstance(value, list):
        return [poison(v, key) for v in value]
    return f"{IMG}{SCRIPT}" if isinstance(value, str) else value


class TestInBrowser(ServerCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        for options in ({"channel": "msedge"}, {}):
            try:
                cls.browser = playwright.chromium.launch(**options)
                break
            except BrowserError:
                continue
        else:
            raise unittest.SkipTest("needs Microsoft Edge, or: python -m playwright install chromium")
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        super().setUp()
        self.requests, self.console = [], []

    def events(self, names, process=None):
        """Sends names like an agent does, and waits until they are scored."""
        now = datetime.now(timezone.utc)
        events = []
        for i, name in enumerate(names):
            event = fixture_event("encoded_name")
            events.append({**event, "event_id": str(uuid.uuid4()), "seq": self.sent + i + 1,
                           "ts_utc": format_utc(now - timedelta(seconds=len(names) - i)),
                           "dns": {**event["dns"], "qname": name}, "process": {**event["process"], **(process or {})}})
        self.sent += len(names)
        status, answer = self.send(self.agent.body(events))
        self.assertEqual((status, answer.get("rejected", [])), (200, []), answer)
        self.wait_scored()

    sent = 0

    def many(self, count=60):
        rng = random.Random(3)
        self.events(["".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=30)) + ".exfil-lab.test" for _ in range(count)])
        self.assertEqual(self.beat(self.agent.heartbeat())[0], 200)

    def open(self, address="", logged_in=True, **options):
        self.context = self.browser.new_context(base_url=f"http://127.0.0.1:{self.port}", **options)
        self.addCleanup(self.context.close)
        self.context.on("request", lambda r: self.requests.append(r.url))
        self.context.set_default_timeout(8000)
        if logged_in:
            token = self.session()["Cookie"].split("=", 1)[1]
            self.context.add_cookies([{"name": "session", "value": token, "url": f"http://127.0.0.1:{self.port}",
                                       "httpOnly": True, "sameSite": "Strict"}])
        page = self.context.new_page()
        page.on("console", lambda m: self.console.append(m.text))
        page.on("pageerror", lambda e: self.console.append(f"uncaught: {e}"))
        page.goto("/" + address)
        return page

    def show(self, page, view, address=None):
        page.evaluate("(a) => { location.hash = a; }", address or PAGES[view])
        expect(page.locator(f"#{view}")).to_be_visible()

    def check_harmless(self, page):
        page.wait_for_timeout(150)  # an injected image would need a moment to fail
        self.assertIsNone(page.evaluate("window.__ran ?? null"), "injected script ran")
        self.assertEqual(page.locator("body").locator(FOREIGN).count(), 0, "injected element")

    def tearDown(self):
        # For every test: nothing left this server, no script error, no blocked content.
        for url in self.requests:
            self.assertEqual(urlsplit(url).netloc, f"127.0.0.1:{self.port}", url)
        for text in self.console:
            self.assertNotRegex(text, r"uncaught|Content Security Policy|Refused to")
        super().tearDown()

    def test_hostile_agent_data_stays_text(self):
        """Through the whole system: signed batch, database, scoring, API, page. S11."""
        self.events([f"mfrggzdfmztwq2lk7a{IMG}.evil.test", f"mfrggzdfmztwq2lk7b.{SCRIPT}.test"],
                    {"name": IMG, "image_path": f"C:\\{SCRIPT}\\x.exe"})
        # Without the server's CSP, so that only the page's own handling protects it.
        page = self.open("#/alerts", bypass_csp=True)
        expect(page.locator("#rows tr")).to_have_count(2)
        self.check_harmless(page)
        for row in range(2):
            page.locator("#rows a").nth(row).click()
            expect(page.locator("#detail")).to_be_visible()
            self.check_harmless(page)
            text = page.locator("#detail-boxes").inner_text()
            self.assertIn(IMG, text)
            self.assertIn(SCRIPT, text)
            page.locator("#note").fill(f"{IMG}\n{SCRIPT}")
            page.locator("#triage-save").click()
            expect(page.locator("#triage-shown")).to_have_text(f"{IMG}\n{SCRIPT}")
            self.check_harmless(page)
            page.locator("#back").click()
            expect(page.locator("#list")).to_be_visible()

    def test_hostile_text_in_every_field_of_every_page(self):
        """Also in fields the server checks today, such as versions and the model card."""
        self.many(40)
        page = self.open("", logged_in=True, bypass_csp=True)
        expect(page.locator("#overview")).to_be_visible()
        alerts = self.alerts()["alerts"]
        kinds = {a["kind"]: a["alert_id"] for a in alerts}
        self.assertEqual(set(kinds), {"query", "window"})

        def answer(route):
            reply = route.fetch()
            route.fulfill(response=reply, body=json.dumps(poison(reply.json())))
        page.route("**/api/**", answer)
        for view in ("list", "agents", "model", "overview"):
            with self.subTest(view):
                self.show(page, view)
                self.check_harmless(page)
                self.assertIn("<img", page.locator(f"#{view}").inner_text())
        for kind, alert_id in kinds.items():
            with self.subTest(kind):
                self.show(page, "detail", f"#/alerts/{alert_id}")
                expect(page.locator("#detail-title")).to_contain_text(alert_id)
                self.check_harmless(page)
                self.assertIn(IMG, page.locator("#detail").inner_text())

    def test_names_are_defanged_and_never_links(self):
        self.many(3)
        page = self.open("#/alerts")
        expect(page.locator("#rows tr").first).to_be_visible()
        self.assertNotIn("exfil-lab.test", page.locator("#rows").inner_text())
        page.locator("#rows a").first.click()
        expect(page.locator("#detail")).to_be_visible()
        self.assertIn("exfil-lab[.]test", page.locator("#detail").inner_text())
        self.assertNotIn("exfil-lab.test", page.locator("#detail").inner_text())
        for href in page.locator("a").evaluate_all("(links) => links.map((a) => a.getAttribute('href'))"):
            self.assertRegex(href, r"^#/")

    def test_login_is_needed_and_leaves_no_secret_in_the_page(self):
        self.many(2)
        self.app.state.accounts._store.add_account("alice", "analyst", hash_password(PASSWORD), format_utc(self.app.state.now()))
        page = self.open("#/alerts", logged_in=False)
        for address in (*PAGES.values(), "#/alerts/a-000001"):  # S14
            page.goto("/" + address)
            page.reload()
            expect(page.locator("#login")).to_be_visible()
            self.assertNotIn("[.]test", page.content())
        page.locator("#username").fill("alice")
        page.locator("#password").fill("wrong password")
        page.locator("#login-button").click()
        expect(page.locator("#login-problem")).not_to_be_empty()
        page.locator("#password").fill(PASSWORD)
        page.keyboard.press("Enter")
        expect(page.locator("#detail-title")).to_contain_text("a-000001")  # the address asked for
        stored = page.evaluate("[document.cookie, localStorage.length, sessionStorage.length, document.getElementById('password').value]")
        self.assertEqual(stored, ["", 0, 0, ""])
        self.assertNotIn(PASSWORD, " ".join(self.requests))
        page.locator("#logout").click()
        expect(page.locator("#login")).to_be_visible()
        self.assertNotIn("[.]test", page.content())
        page.go_back()
        page.wait_for_timeout(300)
        expect(page.locator("#login")).to_be_visible()

    def test_filters_pages_and_triage(self):
        self.many()
        self.events(["mfrggzdfmztwq2lk7amfrggzdf.other.test"])
        total = len(self.alerts("?limit=200")["alerts"])
        page = self.open("#/alerts")
        rows = page.locator("#rows tr")
        expect(rows).to_have_count(50)
        page.locator("#more").click()
        expect(rows).to_have_count(total)
        expect(page.locator("#more")).to_be_hidden()
        page.locator("#filter-registered_domain").fill("Other[.]test")
        page.keyboard.press("Enter")
        expect(rows).to_have_count(1)
        rows.first.locator("a").click()
        page.get_by_label("ภัยจริง").check()
        page.locator("#note").fill("checked")
        page.locator("#triage-save").click()
        expect(page.locator("#detail-status")).to_have_text("ภัยจริง")
        page.go_back()
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text("ภัยจริง")
        saved = self.alerts("?status=true_positive")["alerts"]
        self.assertEqual([(a["registered_domain"], a["triage"]["note"], a["triage"]["by"]) for a in saved],
                         [("other.test", "checked", "tester")])
        page.locator("#filter-status").select_option("new")
        expect(page.locator("#empty")).to_be_visible()

    def test_lost_session_keeps_the_note(self):
        self.many(2)
        store = self.app.state.accounts._store
        store.add_account("alice", "analyst", hash_password(PASSWORD), format_utc(self.app.state.now()))
        page = self.open("#/alerts/a-000001")
        page.locator("#note").fill("half written")
        self.context.clear_cookies()
        page.locator("#triage-save").click()
        expect(page.locator("#login-why")).to_contain_text("หมดอายุ")
        self.assertNotIn("[.]test", page.content())
        page.locator("#username").fill("alice")
        page.locator("#password").fill(PASSWORD)
        page.locator("#login-button").click()
        expect(page.locator("#note")).to_have_value("half written")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM alerts WHERE status <> 'new'"), [(0,)])

    def test_idle_page_is_cleared(self):
        self.many(2)
        page = self.open("", logged_in=True)
        page.clock.install()
        page.goto("/#/alerts")
        page.reload()
        expect(page.locator("#rows tr").first).to_be_visible()
        page.clock.fast_forward(int(IDLE.total_seconds() * 1000) - 60_000)
        expect(page.locator("#list")).to_be_visible()
        page.clock.fast_forward(90_000)
        expect(page.locator("#login-why")).to_contain_text("หมดอายุ")
        self.assertNotIn("[.]test", page.content())

    def test_logout_reaches_the_other_tab(self):
        self.many(2)
        first = self.open("#/alerts")
        second = self.context.new_page()
        second.goto("/#/alerts/a-000001")
        expect(second.locator("#detail")).to_be_visible()
        first.locator("#logout").click()
        expect(second.locator("#login")).to_be_visible()
        self.assertNotIn("[.]test", second.content())

    def test_server_down_is_said(self):
        self.many(2)
        page = self.open("#/alerts")
        expect(page.locator("#rows tr").first).to_be_visible()
        self.context.set_offline(True)  # the same to the page as a stopped server
        page.locator("#refresh").click()
        expect(page.locator("#problem-text")).to_contain_text("ติดต่อ server ไม่ได้")
        self.context.set_offline(False)
        page.locator("#retry").click()
        expect(page.locator("#problem")).to_be_hidden()

    def test_every_page_fits_its_screen(self):
        self.many()
        self.events([f"mfrggzdfmztwq2lk7a{IMG}.evil.test"], {"name": IMG, "image_path": "C:\\" + "long-folder-name\\" * 12 + SCRIPT})
        window = next(a["alert_id"] for a in self.alerts("?limit=200")["alerts"] if a["kind"] == "window")
        hostile = self.alerts("?registered_domain=evil.test")["alerts"][0]["alert_id"]
        pages = {**PAGES, "detail-hostile": f"#/alerts/{hostile}", "detail-window": f"#/alerts/{window}"}
        folder = os.environ.get("DASHBOARD_SCREENSHOTS")
        for width, height in ((1280, 800), (390, 844)):
            for scheme in ("light", "dark"):
                page = self.open("", viewport={"width": width, "height": height}, color_scheme=scheme)
                for name, address in pages.items():
                    with self.subTest(page=name, width=width, scheme=scheme):
                        self.show(page, name.split("-")[0], address)
                        page.wait_for_load_state("networkidle")
                        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), width)
                        if folder:
                            Path(folder).mkdir(parents=True, exist_ok=True)
                            page.screenshot(path=Path(folder) / f"{name}_{width}_{scheme}.png", full_page=True)
                self.context.close()


if __name__ == "__main__":
    unittest.main()
