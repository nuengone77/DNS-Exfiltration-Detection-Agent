"""ml/lab_benign.py on a tiny hand-written UTF-16 LE (BOM) Sysmon XML created in a temp dir.

Run: .venv/Scripts/python -m unittest tests.test_ml_lab_benign -v
No real lab data is used.
"""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from ml import lab_benign as L

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def ev(utc, qname, status="0", image=r"C:\Users\someone\AppData\x\msedge.exe", eid=22):
    return (f"<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>{eid}</EventID>"
            f"<Computer>HOST</Computer></System><EventData><Data Name='RuleName'>-</Data>"
            f"<Data Name='UtcTime'>{utc}</Data><Data Name='ProcessGuid'>{{abc}}</Data><Data Name='ProcessId'>1</Data>"
            f"<Data Name='QueryName'>{qname}</Data><Data Name='QueryStatus'>{status}</Data>"
            f"<Data Name='QueryResults'>::ffff:10.0.0.1;</Data><Data Name='Image'>{image}</Data>"
            f"<Data Name='User'>HOST\\someone</Data></EventData></Event>")


SESSIONS = (
    "start 2026-12-07T12:00:00.0000000+07:00 \u00bf\u00bf\u00bf1-xx\n"   # garbled label (non-ASCII)
    "end   2026-12-07T12:10:00.1234567+07:00 x\n"
    "start 2026-12-07T13:00:00.0000000+07:00 round2 auto-browse sites=3\n"
    "end   2026-12-07T13:10:00.0000000+07:00 round2 visited=3\n"
)
# Session 1 = 05:00:00 .. 05:10:00.123 UTC ; session 2 = 06:00:00 .. 06:10:00 UTC
EVENTS = [
    ev("2026-12-07 05:01:00.000", "api.example.com"),                 # s1, usable
    ev("2026-12-07 04:59:56.000", "early.example.com"),               # 4 s before start -> inside pad, s1
    ev("2026-12-07 04:59:50.000", "tooearly.example.com"),            # 10 s before -> background
    ev("2026-12-07 05:10:25.000", "late.example.com"),                # 25 s after end -> s1
    ev("2026-12-07 05:30:00.000", "between.example.com"),             # background
    ev("2026-12-07 06:05:00.000", "example.com"),                     # empty sub -> drop
    ev("2026-12-07 06:05:01.000", "printer.local"),                   # local suffix -> drop
    ev("2026-12-07 06:05:02.000", "wpad"),                            # no dot -> drop
    ev("2026-12-07 06:05:03.000", "API.Example.COM.", status="9003"),  # duplicate after normalize
    ev("2026-12-07 06:05:04.000", "cdn.site.co.uk", status="1460", image="&lt;unknown process&gt;"),
    ev("2026-12-07 06:05:05.000", "x.example.com", eid=1),            # not EID 22 -> ignored
]


def write_fixture(d: Path):
    xml = "<Events>\n" + "\n".join(EVENTS) + "\n</Events>"
    p = d / "fixture.xml"
    p.write_bytes(b"\xff\xfe" + xml.encode("utf-16-le"))
    return p


class TestLabBenign(unittest.TestCase):
    def test_sessions(self):
        ss = L.parse_sessions(SESSIONS)
        self.assertEqual([s.label for s in ss], ["session01_unlabeled", "round2"])
        self.assertEqual(ss[0].start_utc, datetime(2026, 12, 7, 5, 0, tzinfo=timezone.utc))
        self.assertEqual(ss[0].end_utc, datetime(2026, 12, 7, 5, 10, 0, 123456, tzinfo=timezone.utc))
        with self.assertRaises(ValueError):
            L.parse_sessions("end 2026-12-07T12:00:00+07:00 x\n")

    def test_stream_and_table(self):
        with tempfile.TemporaryDirectory() as td:
            p = write_fixture(Path(td))
            evs = list(L.iter_events(p))
            self.assertEqual(len(evs), 10)                   # EID 1 skipped
            self.assertEqual(evs[0].image_name, "msedge.exe")  # folder (user name) dropped
            df, st = L.build_table(p, L.parse_sessions(SESSIONS))
        self.assertEqual(st["events_total"], 11)
        self.assertEqual(st["events_not_eid22"], 1)
        self.assertEqual(st["events_outside_sessions_background_excluded"], 2)
        self.assertEqual(st["events_in_sessions"], 8)
        self.assertEqual(st["in_session_events_dropped_by_reason"],
                         {"empty_sub": 1, "local_suffix": 1, "no_dot": 1})
        self.assertEqual(sorted(df.qname), ["api.example.com", "cdn.site.co.uk",
                                            "early.example.com", "late.example.com"])
        api = df.set_index("qname").loc["api.example.com"]
        self.assertEqual(api["n_events"], 2)
        self.assertEqual(api["statuses"], "0,9003")
        self.assertEqual(api["meta_session"], "session01_unlabeled")
        self.assertEqual(api["sub"], "api")
        cdn = df.set_index("qname").loc["cdn.site.co.uk"]
        self.assertEqual((cdn["registered_domain"], cdn["sub"], cdn["meta_session"]), ("site.co.uk", "cdn", "round2"))
        self.assertEqual(st["query_status_in_sessions"], {"0": 6, "9003": 1, "1460": 1})
        # never read: QueryResults, User, Computer
        self.assertFalse(any("10.0.0.1" in str(v) or "someone" in str(v) for v in df.to_numpy().ravel()))
        self.assertEqual(set(df.label), {0})


if __name__ == "__main__":
    unittest.main()
