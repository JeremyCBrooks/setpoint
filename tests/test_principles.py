"""Acceptance tests for collection, input validation and delivery boundaries."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import backtest as bt
import setpoint as sa
from .test_rules import NOW, RunHarness, TIERS, WIDGET, T, alert, days_ago


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


class Boundaries(unittest.TestCase):
    def test_requests_are_independent_of_inventory_and_score(self):
        def fetch(vendor):
            urls = []
            def get(url, timeout):
                urls.append(url)
                return {"items": []}
            with patch.object(sa, "http_json", get), sa.clock_set(NOW):
                sa.src_euvd({"pause_seconds": 0}, [{"euvd_vendor": vendor}], NOW, 3)
            return urls
        urls = fetch("Private vendor")
        self.assertEqual(urls, fetch("Other"))
        self.assertEqual(set(parse_qs(urlsplit(urls[0]).query)), {"fromUpdatedDate", "toUpdatedDate", "page", "size"})

    def test_source_labels_are_data_and_never_affect_query(self):
        item = {"ghsa_id":"GHSA-test", "updated_at":NOW.isoformat()}
        with patch.object(sa, "http_json", return_value=[item]) as fetch:
            row, = sa.src_php_advisories({"vendor":"Local Vendor", "product":"Local Runtime"}, [], NOW, 1)
        self.assertEqual(row["pairs"], [("Local Vendor","Local Runtime")])
        self.assertNotIn("Local", str(fetch.call_args))
        monthly = {"Vulnerability":[{"CVE":"CVE-2026-1234","RevisionHistory":[{"Date":NOW.isoformat()}]}]}
        index = {"value":[{"CvrfUrl":"https://example.test/month", "CurrentReleaseDate":NOW.isoformat()}]}
        with patch.object(sa,"http_json",side_effect=[index,monthly]):
            row, = sa.src_msrc({"vendor":"Platform Vendor"}, [], NOW, 1)
        self.assertEqual(row["pairs"], [("Platform Vendor","")])

    def test_direct_evaluation_and_explanation_agree_on_related_sources(self):
        from .test_rules import conf
        cfg = conf([{"name":"two", "tier":"act_now", "when":T("exploited_source_count",">=",2)}])
        cfg["evidence_groups"] = {"copy":"origin"}
        row = sa.fact("provider", "CVE-2026-1234", [("Acme","Widget")],
                      exploited_sources=["origin","copy"], exploited_at=NOW)
        findings = sa.combine([row])
        self.assertFalse(sa.apply_rules(findings, cfg))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            sa.explain(row["id"], findings, cfg)
        self.assertNotIn("FIRES", out.getvalue())
        self.assertIn('"exploited_source_count": 1', out.getvalue())

    def test_delivery_stops_if_another_process_owns_the_lock(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"lock"
            with sa.run_lock(path, 60) as lock:
                path.write_text("different process")
                with self.assertRaises(sa.AlreadyRunning):
                    lock.refresh()

    def test_partial_microsoft_document_preserves_good_rows(self):
        doc = {"Vulnerability":[None, {"CVE":"CVE-2026-1234", "RevisionHistory":[{"Date":NOW.isoformat()}],
                                     "CVSSScoreSets":[{"BaseScore":9.3}]}]}
        index = {"value":[{"CvrfUrl":"https://example.test/month", "CurrentReleaseDate":NOW.isoformat()}]}
        with patch.object(sa, "http_json", side_effect=[index, doc]), self.assertRaises(sa.PartialSourceError) as caught:
            sa.src_msrc({}, [], days_ago(1), 1)
        self.assertEqual([row["id"] for row in caught.exception.facts], ["CVE-2026-1234"])

    def test_invalid_scores_cannot_trigger_critical_rules(self):
        for value in [True, "Inf", "NaN", 200, -1]:
            with self.subTest(value=value):
                self.assertIsNone(sa.fact("feed", "id", [], cvss=value)["cvss"])

    def test_malformed_cached_evidence_is_reported_before_delivery(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"state.json"
            path.write_text(json.dumps({"pending":{"teams":[{"id":"unreadable"}]}}))
            with self.assertRaises(sa.StateError):
                sa.load_state(path)

    def test_a_broken_feed_does_not_hit_every_day_during_a_long_outage(self):
        with patch.object(sa,"http_json",side_effect=OSError("offline")) as get, self.assertRaises(sa.PartialSourceError):
            sa.src_euvd({"pause_seconds":0}, [], days_ago(60), 1)
        self.assertLess(get.call_count, 5)

    def test_no_network_side_effect_when_dry_run_combined_with_test(self):
        with patch.object(sa, "deliver") as send, patch.object(sa, "load_config") as load, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sa.main(["--dry-run","--test"]), 2)
            send.assert_not_called()
            load.assert_not_called()

    def test_malformed_config_returns_diagnostic_without_collecting(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(sa, "collect") as collect:
            path = Path(folder)/"config.json"
            for stack, rules in [([], {}), ({}, []), ({}, {"tiers": {"x": []}}),
                                 ({"delivery": {"email": "x"}}, {"tiers": TIERS}),
                                 ({"products": 42}, {"tiers": TIERS}),
                                 ({"sources": {"euvd": {"fetch_min_cvss": 8}}}, {"tiers": TIERS}),
                                 ({"delivery": {"teams": {"enabled": "no"}}}, {"tiers": TIERS}),
                                 ({"sources":{"circl_kev":{"max_pages":0}}}, {"tiers": TIERS})]:
                if isinstance(stack, dict):
                    stack = {"products":[WIDGET], **stack}
                if isinstance(rules, dict):
                    rules = {"rules":[{"name":"priority", "tier":"act_now", "when":T("cvss",">=",9)}], **rules}
                path.write_text(json.dumps(stack))
                path.with_name("rules.json").write_text(json.dumps(rules))
                with self.subTest(stack=stack, rules=rules), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(sa.main([str(path), "--check"]), 2)
                    self.assertIn("Configuration problem", out.getvalue())
            collect.assert_not_called()

    def test_unrecognized_backtest_mode_never_fetches_or_writes(self):
        with patch.object(bt.sys, "argv", ["backtest.py", "--refreshh"]), \
                patch.object(bt, "load_or_fetch", side_effect=AssertionError("unexpected fetch")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bt.main(), 2)

    def test_incomplete_cache_metadata_is_not_a_success(self):
        need = {"days": 1, "vendors": [], "overrides": {}, "max_age_days": 2}
        for data in ({**need, "fetched_at":"invalid"}, {**need, "fetched_at":days_ago(-2).isoformat()}):
            self.assertFalse(bt.cache_covers(data, need, now=NOW)[0])

    def test_unexpected_cache_types_are_refused(self):
        import pickle
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"cache.pkl"
            path.write_bytes(pickle.dumps({"meta": {"unexpected": Path("unexpected")}}))
            with self.assertRaises(bt.IncompleteFetch):
                bt.load_or_fetch({"cfg":{}, "products":[]}, {}, path, NOW, False)

    def test_errors_never_print_channel_secrets(self):
        with patch.dict(sa.SENDERS, {"teams": unittest.mock.Mock(side_effect=OSError("url/token-secret"))}), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            pending, failures = sa.deliver({"teams": {}}, [alert(7,"act_now")], [], {}, TIERS, 5, 1)
        self.assertTrue(pending and failures)
        self.assertNotIn("token-secret", out.getvalue() + str(failures))

    def test_unknown_pending_tier_is_never_silently_dropped(self):
        queued = {"teams":[alert(8, "retired")]}
        with patch.dict(sa.SENDERS, {"teams": unittest.mock.Mock()}) as senders:
            remaining, failures = sa.deliver({"teams": {}}, [], [], queued, TIERS, 1, 1)
            self.assertEqual(remaining, queued)
            self.assertTrue(failures)
            senders["teams"].assert_not_called()


class DeliveryOrder(RunHarness, unittest.TestCase):
    def test_restart_waits_for_live_owner_then_delivers_once_after_owner_dies(self):
        import os
        from types import SimpleNamespace

        # Use the real lock format and alert pipeline. Simulate process liveness even on Windows.
        system = SimpleNamespace(**vars(os))
        system.name = "posix"
        alive = True

        def probe(pid, signal):
            if signal != 0:
                self.fail("the watcher must never signal the owner")
            if not alive or pid != os.getpid():
                raise ProcessLookupError

        system.kill = probe
        path = self.dir / "state.json.lock"
        with patch.object(sa, "os", system), sa.run_lock(path, 60) as owner:
            old = path.stat().st_mtime - 7200
            os.utime(path, (old, old))
            self.assertEqual(self.go(), 0)
            self.assertFalse(self.state.exists())
            self.assertEqual(self.sent, [])
            owner.refresh()
            alive = False
            self.assertEqual(self.go(), 0)
            self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], [])])
        self.assertFalse(path.exists())
        self.assertEqual(self.go(), 0)
        self.assertEqual(len(self.sent), 1)

    def test_a_dead_watchers_process_number_given_to_another_program_does_not_hold_alerts_back(self):
        import os
        from types import SimpleNamespace

        system = SimpleNamespace(**vars(os))
        system.name, system.kill = "posix", lambda pid, signal: None  # some process has that number
        path = self.dir / "state.json.lock"
        started = sa.clock() - sa.timedelta(hours=5)
        path.write_text(f"token pid 4242 started {started.isoformat()}", encoding="utf-8")

        def alerts(lock_age_minutes, ps):
            refreshed = sa.time.time() - lock_age_minutes * 60
            os.utime(path, (refreshed, refreshed))
            answer = {"side_effect": ps} if isinstance(ps, Exception) else {"return_value": SimpleNamespace(returncode=0, stdout=ps)}
            with patch.object(sa, "os", system), patch.object(sa.subprocess, "run", **answer):
                self.assertEqual(self.go(), 0)
            return len(self.sent)

        self.assertEqual(alerts(240, "   05:00:07\n"), 0)            # the owner itself: older than its lock
        self.assertEqual(alerts(240, "2-03:00:00\n"), 0)             # days are counted
        self.assertEqual(alerts(240, FileNotFoundError("ps")), 0)     # its age is unknown: the owner is respected
        self.assertEqual(alerts(240, "nonsense"), 0)
        self.assertEqual(alerts(5, "   03:00:00\n"), 0)              # a lock refreshed lately is in use, whatever ps says
        self.assertEqual(alerts(240, "   03:00:00\n"), 1)            # started two hours after the lock was written
        self.assertFalse(path.exists())

    def test_retry_in_a_second_channel_does_not_count_as_a_second_issue(self):
        import sqlite3
        channels = {name: {"webhook_url": "http://127.0.0.1:9/test"} for name in ("teams","slack")}
        self.configure(delivery=channels, history_path="test.sqlite3")
        self.broken_channels = {"slack"}
        self.assertEqual(self.go(), 1)
        self.broken_channels.clear()
        self.assertEqual(self.go(), 0)
        with contextlib.closing(sqlite3.connect(self.dir/"test.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM deliveries WHERE status='accepted'").fetchone()[0], 2)

    def test_health_reports_disabled_channels_even_after_a_recent_success(self):
        self.assertEqual(self.go(), 0)
        self.configure(delivery={})
        self.assertEqual(self.go("--health"), 1)
        self.assertIn("channel", self.output.lower())

    def test_failed_log_stays_visible_to_health(self):
        (self.dir/"alerts.jsonl").mkdir()
        self.assertEqual(self.go(), 1)
        self.assertEqual(self.go("--health"), 1)

    def test_only_accepted_alerts_are_marked_sent_and_logged(self):
        self.broken_channels = {"teams"}
        self.assertEqual(self.go(), 1)
        self.assertTrue(self.saved()["pending"]["teams"])
        self.assertNotIn("act_now|CVE-2026-1", self.saved()["seen"])
        log = self.dir/"alerts.jsonl"
        self.assertFalse(log.exists() and log.read_text())
        self.broken_channels.clear()
        self.facts.clear()
        self.assertEqual(self.go(), 0)
        self.assertIn("act_now|CVE-2026-1", self.saved()["seen"])
        self.assertEqual(json.loads(log.read_text())["channels"], ["teams"])
        self.assertEqual(self.go(), 0)
        self.assertEqual(len(self.sent), 1)

    def test_acceptance_survives_all_subsequent_state_write_failures(self):
        write = sa.write_state_file
        def fail_after_acceptance(path, state):
            if self.sent:
                raise PermissionError("locked")
            write(path, state)
        with patch.object(sa, "write_state_file", fail_after_acceptance), patch.object(sa.time, "sleep"):
            self.assertEqual(self.go(), 1)
        self.assertEqual(self.go(), 0)
        self.assertEqual(len(self.sent), 1)
