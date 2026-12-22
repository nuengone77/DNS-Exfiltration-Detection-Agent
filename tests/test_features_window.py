"""Tests for features/window.py (M2 fixed rule, docs/M2_design.md).

Run: .venv/Scripts/python -m unittest tests.test_features_window -v
"""
import random
import unittest
from collections import defaultdict

from features.window import HIGH, INFO, MEDIUM, WindowConfig, WindowTracker

T = 0.5  # toy t_med
ZONE = "lab.test"


def cfg(**kw):
    base = dict(t_med=T, windows_s=(600,), v_min=20, f_min=2,
                max_names_per_window=100, max_names_per_agent=200)
    return WindowConfig(**{**base, **kw})


def only(tracker):
    (stats,) = tracker.stats()
    return stats


class TestSignals(unittest.TestCase):
    def test_hand_computed_window(self):
        t = WindowTracker(cfg(v_min=100))
        t.add("a", "aaaa." + ZONE, 0, 0.9)      # V 4, F 1
        t.add("a", "bbbbbb." + ZONE, 10, 0.1)   # V 10
        t.add("a", "cc.dd." + ZONE, 20, 0.5)    # V 15 (the inner dot counts), F 2: >= t_med
        t.add("a", "AAAA.Lab.Test.", 30, 0.9)   # same name after normalizing
        s = only(t)
        self.assertEqual((s.volume, s.flagged, s.level), (15, 2, None))
        self.assertEqual((s.registered_domain, s.window_start), (ZONE, 0))

    def test_repeated_name_does_not_add_up(self):
        t = WindowTracker(cfg())
        for i in range(500):  # B7-style heartbeat
            self.assertEqual(t.add("a", "beacon." + ZONE, i, 0.9), [])
        self.assertEqual((only(t).volume, only(t).flagged), (6, 1))

    def test_empty_sub_is_ignored(self):
        t = WindowTracker(cfg())
        self.assertEqual(t.add("a", ZONE, 0, 0.9), [])
        self.assertEqual(list(t.stats()), [])

    def test_agents_and_domains_are_separate(self):
        t = WindowTracker(cfg())
        for agent, zone in (("a", "x.test"), ("b", "x.test"), ("a", "y.test")):
            self.assertEqual(t.add(agent, "k" * 19 + "." + zone, 0, 0.9), [])
        self.assertEqual(sorted(s.volume for s in t.stats()), [19, 19, 19])


class TestWindows(unittest.TestCase):
    def test_boundary_splits(self):
        t = WindowTracker(cfg())
        self.assertEqual(t.add("a", "a" * 15 + "." + ZONE, 599.999, 0), [])
        self.assertEqual(t.add("a", "b" * 15 + "." + ZONE, 600.0, 0), [])
        self.assertEqual(sorted((s.window_start, s.volume) for s in t.stats()), [(0, 15), (600, 15)])

    def test_long_window_catches_what_the_short_one_misses(self):
        t = WindowTracker(cfg(windows_s=(600, 3600)))
        t.add("a", "a" * 15 + "." + ZONE, 100, 0)
        (alert,) = t.add("a", "b" * 15 + "." + ZONE, 700, 0)
        self.assertEqual((alert.stats.window_s, alert.stats.volume), (3600, 30))

    def test_late_event_is_placed_by_event_time(self):
        t = WindowTracker(cfg())
        t.add("a", "a" * 15 + "." + ZONE, 100, 0)
        t.add("a", "b" * 15 + "." + ZONE, 5000, 0)
        (alert,) = t.add("a", "c" * 15 + "." + ZONE, 200, 0, now=6000)
        self.assertEqual((alert.stats.window_start, alert.event_ts), (0, 200))


class TestVerdict(unittest.TestCase):
    def test_exact_limit(self):
        t = WindowTracker(cfg())
        self.assertEqual(t.add("a", "a" * 19 + "." + ZONE, 0, 0), [])
        (alert,) = t.add("a", "b." + ZONE, 1, 0)  # V = 20 = v_min
        self.assertEqual((alert.severity, alert.stats.volume), (MEDIUM, 20))

    def test_flagged_names_alone_do_not_alert(self):
        t = WindowTracker(cfg())
        for i in range(9):
            self.assertEqual(t.add("a", f"{i}x.{ZONE}", i, 0.9), [])  # V 18, F 9

    def _escalate(self, **kw):
        t = WindowTracker(cfg(**kw))
        out = []
        for i, score in enumerate((0, 0, 0.9, 0.9, 0.9)):
            out += [a.severity for a in t.add("a", str(i) * 10 + "." + ZONE, i, score)]
        return out, only(t).level

    def test_one_alert_per_level(self):
        self.assertEqual(self._escalate(high_enabled=True), ([MEDIUM, HIGH], HIGH))

    def test_high_is_reported_as_medium_until_enabled(self):
        self.assertFalse(WindowConfig(t_med=T).high_enabled)
        self.assertEqual(self._escalate(), ([MEDIUM], HIGH))  # level still visible for evaluation

    def test_allowlisted_is_info_and_keeps_its_level(self):
        t = WindowTracker(cfg(high_enabled=True), allowlist=[ZONE])
        got = [a for i in range(5) for a in t.add("a", str(i) * 10 + "." + ZONE, i, 0.9)]
        self.assertEqual([a.severity for a in got], [INFO])
        self.assertEqual((only(t).level, only(t).allowlisted), (HIGH, True))
        # Exact registered domain only: a look-alike is not covered.
        (alert,) = t.add("a", "z" * 25 + ".notlab.test", 0, 0)
        self.assertEqual(alert.severity, MEDIUM)

    def test_alert_details(self):
        t = WindowTracker(cfg(v_min=70))
        for i in range(6):
            t.add("a", f"{i}{'n' * 9}.{ZONE}", i, 0, process="chrome.exe")
        (alert,) = t.add("a", "f" * 10 + "." + ZONE, 9, 0.9, process="helper.exe")
        self.assertEqual(len(alert.example_qnames), 5)
        self.assertEqual(alert.example_qnames[0], "f" * 10 + "." + ZONE)  # flagged names first
        self.assertEqual(alert.processes, ("chrome.exe", "helper.exe"))

    def test_process_does_not_affect_the_verdict(self):
        runs = []
        for proc in (None, "helper.exe"):
            t = WindowTracker(cfg())
            runs.append([a.severity for i in range(4)
                         for a in t.add("a", str(i) * 10 + "." + ZONE, i, 0.9, process=proc)])
        self.assertEqual(runs[0], runs[1])


class TestAgainstBruteForce(unittest.TestCase):
    def test_random_events_any_order_with_resends(self):
        rng = random.Random(7)
        c = cfg(windows_s=(600, 3600), v_min=60, f_min=3,
                max_names_per_window=None, max_names_per_agent=None)
        subs = ["".join(rng.choices("abc123", k=rng.randint(1, 20))) for _ in range(120)]
        score = {s: rng.random() for s in subs}
        events = [(rng.choice("ab"), rng.choice(subs), rng.choice(("x.test", "y.test")),
                   rng.uniform(0, 9000)) for _ in range(600)]
        names = defaultdict(set)
        for agent, sub, zone, ts in events:
            for w in c.windows_s:
                names[agent, zone, w, int(ts // w) * w].add(sub)
        expected = {}
        for key, group in names.items():
            v, f = sum(map(len, group)), sum(score[s] >= T for s in group)
            expected[key] = (v, f, None if v < 60 else HIGH if f >= 3 else MEDIUM)
        self.assertEqual({lv for *_, lv in expected.values()}, {None, MEDIUM, HIGH})
        for seed in range(3):
            stream = events + rng.sample(events, 200)  # re-sent events
            random.Random(seed).shuffle(stream)
            t = WindowTracker(c)
            alerts = [a for ag, s, z, ts in stream for a in t.add(ag, f"{s}.{z}", ts, score[s])]
            got = {(s.agent_id, s.registered_domain, s.window_s, s.window_start):
                   (s.volume, s.flagged, s.level) for s in t.stats()}
            self.assertEqual(got, expected)
            self.assertEqual(len(alerts), sum(lv is not None for *_, lv in expected.values()))


class TestMemoryBounds(unittest.TestCase):
    def test_window_cap_keeps_the_level(self):
        t = WindowTracker(cfg(max_names_per_window=20, max_names_per_agent=40, high_enabled=True))
        got = []
        for i in range(1000):  # flood of harmless names first
            got += t.add("a", f"n{i}.{ZONE}", 0, 0)
        for i in range(2):  # then flagged names, after the cap is full
            got += t.add("a", f"bad{i}.{ZONE}", 1, 0.9)
        self.assertEqual([a.severity for a in got], [MEDIUM, HIGH])
        self.assertTrue(only(t).truncated)
        self.assertEqual(only(t).flagged, 2)

    def test_agent_cap_evicts_only_its_own_oldest_windows(self):
        t = WindowTracker(cfg(max_names_per_window=20, max_names_per_agent=40))
        t.add("quiet", "keep." + ZONE, 0, 0)
        for i in range(100):
            t.add("noisy", f"x.d{i}.test", 0, 0)
        held = defaultdict(list)
        for s in t.stats():
            held[s.agent_id].append(s.registered_domain)
        self.assertEqual(held["quiet"], [ZONE])
        self.assertEqual(held["noisy"], [f"d{i}.test" for i in range(60, 100)])
        self.assertEqual(t.evicted_windows, {"noisy": 60})

    def test_future_timestamp_does_not_drop_state(self):
        t = WindowTracker(cfg())
        t.add("a", "a" * 15 + "." + ZONE, 100, 0, now=100)
        t.add("a", "far." + ZONE, 10**10, 0, now=101)
        self.assertEqual(t.expire(now=102, idle_s=600), 0)
        self.assertEqual(len(t.add("a", "b" * 15 + "." + ZONE, 103, 0, now=103)), 1)

    def test_expire_uses_the_callers_clock(self):
        t = WindowTracker(cfg())
        t.add("a", "old." + ZONE, 100, 0, now=5000)  # a spooled event, received late
        self.assertEqual(t.expire(now=5600, idle_s=600), 0)
        self.assertEqual(t.expire(now=5601, idle_s=600), 1)
        self.assertEqual(list(t.stats()), [])
        t.add("a", "new." + ZONE, 100, 0, now=5700)  # works again after a full expiry
        self.assertEqual(only(t).volume, 3)
        with self.assertRaises(ValueError):
            t.expire(now=0, idle_s=599)


class TestBadInput(unittest.TestCase):
    def test_config(self):
        for bad in (dict(t_med=0), dict(windows_s=()), dict(windows_s=(600, 600)),
                    dict(windows_s=(0,)), dict(v_min=0), dict(f_min=0),
                    dict(max_names_per_window=19), dict(max_names_per_agent=199),
                    dict(max_names_per_window=None)):
            with self.subTest(bad), self.assertRaises(ValueError):
                cfg(**bad)

    def test_event_values(self):
        t = WindowTracker(cfg())
        nan = float("nan")
        for ts, score in ((nan, 0), (float("inf"), 0), (0, nan), (0, 1.1), (0, -0.1)):
            with self.subTest(ts=ts, score=score), self.assertRaises(ValueError):
                t.add("a", "x." + ZONE, ts, score)
        self.assertEqual(list(t.stats()), [])


if __name__ == "__main__":
    unittest.main()
