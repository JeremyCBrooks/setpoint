"""Offline storage limits and replay across a retention boundary."""
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import alert_history as history
import backtest
import setpoint as sa
import source_report
from .test_identity import A, B, RULES, URL, initial
from .test_rules import NOW, conf, days_ago


class Storage(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.db = self.root / "history.db"
        self.cfg = {**conf(RULES), "base": self.root, "state_path": self.root / "state.json",
                    "log_path": self.root / "alerts.jsonl",
                    "cfg": {"history_path": "history.db", "sources": {
                        "lab": {"type": "catalog", "url": URL}, "score": {"max_age_days": 2}}}}
        self.state = {**initial(), "polled": ["lab"], "coverage": {}}

    def record(self, age, *facts):
        when = days_ago(age)
        with sa.clock_set(when):
            found, alerts = sa.judge(self.cfg, self.state, facts, when, False)
            journal = sa.DeliveryJournal(self.cfg["state_path"], {"cycle": "test", "seen": {}}, lambda: None)
            if alerts:
                journal.attempted("local", alerts, when.isoformat(), when.isoformat())
            journal.log(self.cfg, self.state, found, [], when.isoformat())
            self.assertEqual(journal.errors, [])

    def test_resume_reuses_product_evidence_and_preserves_prior_tiers(self):
        self.record(2, dict(sa.fact("lab", A, [("Acme", "Widget")]),
                            advisory_source="lab", advised_at=days_ago(2)))
        memory = {}
        backtest.replay_observed(self.db, self.cfg, memory=memory)
        # An unchanged poll and an escalation without product details, both at the same time.
        self.record(1)
        self.record(1, sa.fact("lab", A, [], exploited_sources=["lab"]))
        with patch.object(sa, "judge", wraps=sa.judge) as judge:
            result = backtest.replay_observed(self.db, self.cfg, after=1,
                                              memory=json.loads(json.dumps(memory)))
        self.assertEqual(judge.call_count, 2)
        self.assertEqual([(a["tier"], a["when"]) for a in result[A]],
                         [("patch_soon", days_ago(2)), ("act_now", days_ago(1))])
        self.assertEqual(result, backtest.replay_observed(self.db, self.cfg))
        # The same history replayed in saved parts gives the same answer as one pass.
        parts = {}
        backtest.replay_observed(self.db, self.cfg, memory=parts, until=2)
        self.assertEqual(parts["state"]["last_run"], json.loads(json.dumps(parts))["state"]["last_run"])
        with patch.object(sa, "judge", wraps=sa.judge) as judge:
            rest = backtest.replay_observed(self.db, self.cfg, after=2, until=3, memory=json.loads(json.dumps(parts)))
        self.assertEqual(judge.call_count, 1)
        self.assertEqual(rest, result)

    def test_retention_keeps_reused_revisions_and_permanent_delivery_records(self):
        self.cfg["cfg"]["history_retention_days"] = 2
        row = sa.fact("lab", A, [("Acme", "Widget")])
        self.record(3, row, sa.fact("lab", B, [("Acme", "Widget")], exploited_sources=["lab"]))
        self.record(2, row)
        self.record(0)
        cycles = list(history.cycles(self.db))
        self.assertEqual([[r["id"] for r in rows] for _, rows in cycles], [[A], []])
        self.assertEqual(cycles[0][1][0]["observed_at"], days_ago(3).isoformat())
        self.assertEqual([r["id"] for r in history.observations(self.db)], [A])
        self.assertEqual(history.source_counts(self.db, days_ago(4), NOW), {"lab": (2, 0)})
        self.assertEqual(history.summary(self.db), (1, 0, days_ago(3).isoformat()))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            backtest.replay_observed(self.db, self.cfg)
        self.assertIn("incomplete", output.getvalue().lower())
        self.assertIn(days_ago(2).date().isoformat(), output.getvalue())

    def test_default_window_and_invalid_retention(self):
        self.record(91, sa.fact("lab", A, []))
        self.record(90)
        self.record(0)
        self.assertEqual([ctx["at"] for ctx, _ in history.cycles(self.db)],
                         [days_ago(90).isoformat(), NOW.isoformat()])
        for bad in (0, -1, True, 1.5, "30"):
            with self.assertRaisesRegex(sa.ConfigError, "history_retention_days"):
                sa.check_settings({"history_retention_days": bad})

    def test_poll_only_expiry_marks_the_reliability_report_partial(self):
        with contextlib.closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE source_runs(started_at, source, status, records, last_success)")
            db.execute("INSERT INTO source_runs VALUES (?, 'lab', 'incomplete', NULL, NULL)",
                       (days_ago(99).isoformat(),))
        self.record(0)
        report = source_report.report(self.cfg, {}, {}, {}, days_ago(120), NOW)
        self.assertIn("| lab | 1 | 0 |", report)
        self.assertIn("Partial history", report)
        self.assertIn(days_ago(90).date().isoformat(), report)
        recent = source_report.report(self.cfg, {}, {}, {}, days_ago(10), NOW)
        self.assertNotIn("Partial history", recent)

    def test_migration_deduplicates_large_bodies_without_indexing_a_second_copy(self):
        large = sa.fact("lab", A, [], description="x" * 200000)
        with sa.clock_set(NOW):
            sa.judge(self.cfg, self.state, [large], NOW, False)
        with contextlib.closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE observations(revision INTEGER PRIMARY KEY, id, source, "
                       "observed_at, body, UNIQUE(id,source,observed_at,body))")
            db.execute("INSERT INTO observations VALUES (17,?,?,?,?)",
                       history.original_observation(self.state["_inputs"][0]))
        self.record(0, large)
        self.record(0, dict(large, description="y" * 200000))
        self.assertEqual([r["description"][0] for r in history.observations(self.db)], ["x", "y"])
        self.assertEqual([rows[0]["description"][0] for _, rows in history.cycles(self.db)], ["x", "x", "y"])
        with contextlib.closing(history.read(self.db)) as db:
            pages = db.execute("PRAGMA page_count").fetchone()[0] - db.execute("PRAGMA freelist_count").fetchone()[0]
            self.assertLess(pages * db.execute("PRAGMA page_size").fetchone()[0], 600000)

    def test_new_revisions_never_reappear_as_legacy_after_expiry(self):
        self.cfg["cfg"]["history_retention_days"] = 1
        with sa.clock_set(days_ago(4)):
            sa.judge(self.cfg, self.state, [sa.fact("lab", A, [])], days_ago(4), False)
        with contextlib.closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE observations(id, source, observed_at, body)")
            db.execute("INSERT INTO observations VALUES (?,?,?,?)",
                       history.original_observation(self.state["_inputs"][0]))
        self.record(1)
        self.record(0, sa.fact("lab", B, []))
        self.assertEqual([[row["id"] for row in rows] for _, rows in history.cycles(self.db)], [[], [B]])

    def test_expired_daily_scores_retire_without_forgetting_late_escalations(self):
        stale = dict(sa.fact("score", A, [], epss=.98, updated=days_ago(3)), daily_score=True)
        fresh = dict(sa.fact("score", B, [], epss=.99, updated=days_ago(2)), daily_score=True)
        self.record(3, sa.fact("lab", A, [("Acme", "Widget")]), stale)
        self.state["seen"]["patch_soon|" + A] = days_ago(3).isoformat()
        self.state["pending"]["offline"] = [{"id": A, "tier": "patch_soon"}]
        self.record(0, fresh)
        rows = self.state["evidence"]
        self.assertEqual([r["sources"][0] for r in rows[A]], ["lab"])
        self.assertEqual(rows[B][0]["epss"], .99)
        self.assertIn("patch_soon|" + A, self.state["seen"])
        self.assertEqual(self.state["pending"]["offline"][0]["id"], A)
        with sa.clock_set(NOW):
            _, alerts = sa.judge(self.cfg, self.state, [sa.fact("lab2", A, [], exploited_sources=["list"])], NOW, False)
        self.assertEqual([a["tier"] for a in alerts], ["act_now"])

    def test_alert_log_keeps_five_files_and_whole_records(self):
        path = self.cfg["log_path"]
        with patch.object(sa, "LOG_BYTES", 100, create=True):
            for n in range(7):
                self.assertIsNone(sa.write_log(path, [{"id": n}], NOW.isoformat(), ["local"]))
        self.assertEqual(len(list(self.root.glob("alerts.jsonl*"))), 5)
        self.assertEqual([json.loads(p.read_text())["id"] for p in sorted(self.root.glob("alerts.jsonl*"))],
                         [6, 5, 4, 3, 2])

    def test_watcher_reopens_log_after_rotation(self):
        log = self.root / "watch.log"
        log.write_text("previous cycle\n")
        def cycle(*args, **kwargs):
            print("new cycle")
            return 2
        with patch.dict(os.environ, SETPOINT_WATCH_LOG=str(log)), patch.object(sa, "main", cycle), \
                patch.object(sa, "LOG_BYTES", 10, create=True):
            self.assertEqual(sa.watch([], 15), 2)
        self.assertEqual(log.read_text(), "new cycle\n")
        self.assertEqual((self.root / "watch.log.1").read_text(), "previous cycle\n")

    def test_watcher_finishes_cycle_when_log_fills_after_open(self):
        class FullLog(io.StringIO):
            def write(self, text):
                if self.tell():
                    raise OSError("disk full")
                return super().write(text)

        def cycle(*args, **kwargs):
            sys.stdout.write("start\n")
            print("first batch")
            print("source warning", file=sys.stderr)
            print("finished")
            return 2

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, SETPOINT_WATCH_LOG=str(self.root / "watch.log")), \
                patch.object(Path, "open", return_value=FullLog()), patch.object(sa, "main", cycle), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(sa.watch([], 15), 2)
        self.assertEqual(stdout.getvalue(), "first batch\nfinished\n")
        self.assertIn("source warning", stderr.getvalue())

    def test_watcher_keeps_running_when_service_output_shares_the_full_disk(self):
        class FullDisk:
            def write(self, text):
                raise OSError("disk full")

            def close(self):
                raise OSError("flush failed")

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        completed = []
        def cycle(*args, **kwargs):
            print("batch")
            completed.append("done")
            return 0

        with patch.dict(os.environ, SETPOINT_WATCH_LOG=str(self.root / "watch.log")), \
                patch.object(Path, "open", side_effect=lambda *a, **kw: FullDisk()), patch.object(sa, "main", cycle), \
                patch.object(sa.time, "sleep", side_effect=[None, KeyboardInterrupt]), \
                contextlib.redirect_stdout(FullDisk()), contextlib.redirect_stderr(FullDisk()):
            self.assertEqual(sa.watch([], 15), 0)
        self.assertEqual(completed, ["done", "done"])
