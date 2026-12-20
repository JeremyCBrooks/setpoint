"""Exercise the command and restart boundaries with local inputs only."""
import contextlib
import io
import json
import os
import sqlite3
from pathlib import Path
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

import setpoint as sa
from .test_rules import NOW, T, TIERS, WIDGET


class OperationalSafety(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "stack.json"
        self.state = self.root / "state.json"
        self.settings = {"products": [WIDGET], "state_path": "state.json",
                         "delivery": {"teams": {"webhook_url": "http://127.0.0.1:9/test"}}}
        self.rules = {"tiers": dict(TIERS), "rules": [
            {"name": "review", "tier": "patch_soon", "when": T("cvss", ">=", 9)}]}
        self.facts = []
        self.enterContext(patch.object(sa, "SOURCES", {"feed": lambda *args: self.facts}))
        self.posts = []
        self.post_json = sa.post_json
        self.enterContext(patch.object(sa, "post_json", lambda url, body, timeout: self.posts.append(body)))

    def invoke(self, *flags):
        self.path.write_text(json.dumps(self.settings), encoding="utf8")
        (self.root / "rules.json").write_text(json.dumps(self.rules), encoding="utf8")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = sa.main([str(self.path), *flags])
        self.output = out.getvalue()
        return code

    def test_unknown_keys_identify_the_offending_option(self):
        for container, key in [
            (self.settings, "source_dir"),
            (self.settings["delivery"], "heartbeet"),
            (self.settings["delivery"].setdefault("heartbeat", {}), "enabld"),
            (self.settings["delivery"]["teams"], "webhok_env"),
            (self.settings.setdefault("enrichment", {}), "max_per_rn"),
            (self.rules, "ignores"),
            (self.rules["rules"][0], "enabld"),
            (self.rules["rules"][0]["when"], "negate"),
        ]:
            with self.subTest(key=key):
                container[key] = False
                try:
                    self.assertEqual(self.invoke("--check"), 2, self.output)
                    self.assertIn(key, self.output)
                finally:
                    del container[key]

    def test_rejects_typos_in_catalog_and_nested_conditions(self):
        self.settings["products_path"] = "catalog.json"
        self.settings.pop("products")
        for product, key in [
            (dict(WIDGET, exclude_produts=["Other"]), "exclude_produts"),
            (dict(WIDGET, match={"not": dict(T("product", "==", "Other"), negate=True)}), "negate"),
        ]:
            (self.root / "catalog.json").write_text(json.dumps({"products": [product]}))
            self.assertEqual(self.invoke("--check"), 2, self.output)
            self.assertIn(key, self.output)

    def test_empty_disabled_and_product_filtered_sources_cannot_look_healthy(self):
        self.settings["include_default_sources"] = False
        self.settings["run"] = ["Widget"]
        self.settings["products"].append(dict(WIDGET, name="Other"))
        feed = {"type": "rss", "url": "https://example.test/news"}
        for sources in ({}, {"news": dict(feed, enabled=False)}, {"news": dict(feed, for_products=["Other"])}):
            self.settings["sources"] = sources
            for flags in (("--check",), ("--health",), ()):
                with self.subTest(sources=sources, flags=flags):
                    self.assertEqual(self.invoke(*flags), 2, self.output)
                    self.assertIn("source", self.output.lower())
                    self.assertFalse(self.state.exists())

    def test_not_due_is_different_from_no_sources(self):
        self.settings["poll_minutes"] = {"feed": 30}
        self.settings["delivery"]["heartbeat"] = {"enabled": True}
        self.state.write_text(json.dumps({"last_run": NOW.isoformat(), "reconciled_at": NOW.isoformat(),
                                          "coverage": {"feed": {"success": NOW.isoformat()}}}))
        self.assertEqual(self.invoke(), 0, self.output)
        self.assertIn("Setpoint is running", self.posts[0]["summary"])

    def test_unselected_subscription_still_validates_schedule_and_switch(self):
        self.settings.update(run=["Widget"], sources_dir="sources")
        self.settings["products"].append(dict(WIDGET, name="Other"))
        folder = self.root / "sources"
        folder.mkdir()
        for field, invalid in [("poll_minutes", 0), ("enabled", "yes")]:
            with self.subTest(field=field):
                (folder / "lab.json").write_text(json.dumps({
                    "type": "rss", "url": "https://example.test/news",
                    "for_products": ["Other"], field: invalid}))
                self.assertEqual(self.invoke("--check"), 2, self.output)
                self.assertIn("lab", self.output)
                self.assertIn(field, self.output)

    def test_watch_polls_each_source_when_due_across_mixed_intervals(self):
        self.settings["poll_minutes"] = {"fast": 10, "regular": 15}
        elapsed = 0
        polls = {"fast": [], "regular": []}

        def read(options, *_):
            polls[options["_name"]].append(elapsed)
            return []

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds
            if elapsed > 1800:
                raise KeyboardInterrupt

        with patch.object(sa, "SOURCES", dict.fromkeys(polls, read)), \
                patch.object(sa, "clock", lambda: NOW + timedelta(seconds=elapsed)), \
                patch.object(sa.time, "monotonic", lambda: elapsed), patch.object(sa.time, "sleep", sleep):
            self.assertEqual(self.invoke("--watch"), 0)
        self.assertEqual(polls["fast"], [0, 600, 1200, 1800])
        self.assertEqual(polls["regular"], [0, 900, 1800])

    def watch_burst(self, unavailable=()):
        from .test_publications import document
        self.settings.update(poll_minutes={"feed": 15, "changes": 10}, sources={"changes": {
            "type": "cve_changes", "url": "https://example.org/log",
            "record_base": "https://example.org/cves/", "max_records": 2, "pause_seconds": 0.25}})
        keys = [f"CVE-2026-{n}" for n in range(1001, 1006)]
        batch = {"fetchTime": (NOW - timedelta(minutes=1)).isoformat(), "numberOfChanges": 5,
                 "new": [{"cveId": key, "dateUpdated": (NOW - timedelta(days=1)).isoformat()}
                         for key in keys], "updated": []}
        elapsed = 0
        polls, reads, other = [], [], []

        def log(*args):
            polls.append(elapsed)
            return [batch]

        def download(url, timeout):
            key = Path(url).stem
            reads.append((elapsed, key))
            if key in unavailable:
                raise OSError("unavailable")
            return json.dumps(document(key)).encode()

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds
            if elapsed > 900:
                raise KeyboardInterrupt

        with patch.object(sa.cve_changes, "log_entries", log), patch.object(sa.feed_io, "read_feed", download), \
                patch.object(sa, "SOURCES", {"feed": lambda *_: other.append(elapsed) or []}), \
                patch.object(sa, "clock", lambda: NOW + timedelta(seconds=elapsed)), \
                patch.object(sa.time, "monotonic", lambda: elapsed), patch.object(sa.time, "sleep", sleep):
            self.assertEqual(self.invoke("--watch"), 0, self.output)
        return polls, reads, other

    def test_watch_drains_full_batches_without_relaxing_limits_or_repolling_other_feeds(self):
        polls, reads, other = self.watch_burst()
        self.assertEqual(polls, [0, 60.25, 120.5, 720.5])
        self.assertEqual([at for at, key in reads], [0, 0.25, 60.25, 60.5, 120.5])
        self.assertEqual({key for at, key in reads}, {f"CVE-2026-{n}" for n in range(1001, 1006)})
        # The workers can start in either order during the first batch.
        first, second = other
        self.assertLessEqual(first, 0.25)
        self.assertEqual(second, 900)

    def test_watch_stops_fast_retries_when_the_next_batch_stalls(self):
        polls, reads, _ = self.watch_burst({"CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1005"})
        self.assertEqual(polls, [0, 60.25, 360.25])
        self.assertEqual(len(reads), 6)

    def test_delivery_timeline_labels_are_single_line_names(self):
        for labels in ({"feed": "Feed name"}, {"feed": ""}, {"feed": "line\nbreak"}, {"feed": 4}, []):
            self.settings["delivery"]["timeline_labels"] = labels
            if labels == {"feed": "Feed name"}:
                self.assertEqual(self.invoke("--check"), 0, self.output)
            else:
                self.assertEqual(self.invoke("--check"), 2, self.output)
                self.assertIn("timeline_labels", self.output)

    def test_timeline_dot_must_be_a_supported_colour(self):
        self.rules["tiers"]["watch"] = dict(TIERS["watch"], timeline_dot="yellow")
        self.assertEqual(self.invoke("--check"), 0, self.output)
        self.rules["tiers"]["watch"]["timeline_dot"] = "yelow"
        self.assertEqual(self.invoke("--check"), 2, self.output)
        self.assertIn("timeline_dot", self.output)
        self.assertIn("watch", self.output)

    def test_incident_io_priorities_accept_only_p1_through_p4(self):
        for value in ("P1", "P2", "P3", "P4", "P0", "P5", "p1", 1, None, []):
            with self.subTest(value=value):
                self.rules["tiers"]["watch"] = dict(TIERS["watch"], incident_io_priority=value)
                code = self.invoke("--check")
                if value in ("P1", "P2", "P3", "P4"):
                    self.assertEqual(code, 0, self.output)
                else:
                    self.assertEqual(code, 2, self.output)
                    self.assertIn("incident_io_priority", self.output)
                    self.assertIn("watch", self.output)

    def test_incident_io_delivery_test_uses_environment_without_saving_a_real_alert(self):
        self.settings["delivery"] = {"incident_io": {"webhook_env": "TEST_CUSTOM_HTTP", "token_env": "TEST_TOKEN",
                                                      "exploited_only": True}}
        with patch.dict(os.environ, TEST_CUSTOM_HTTP="https://api.incident.io/private", TEST_TOKEN="fake-token"), \
                patch.object(sa, "post_json", self.post_json), patch.object(sa.urllib.request, "build_opener") as opener:
            self.assertEqual(self.invoke("--test"), 0, self.output)
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer fake-token")
        event = json.loads(request.data)
        self.assertIn("TEST-0000", event["title"])
        self.assertEqual(event["status"], "firing")
        self.assertTrue(event["metadata"]["test"])
        self.assertNotIn("private", self.output + json.dumps(event))
        self.assertNotIn("fake-token", self.output + json.dumps(event))
        self.assertFalse(self.state.exists())

    def test_incident_io_exploitation_filter_preserves_slack_and_escalations(self):
        self.settings["delivery"] = {
            "slack": {"webhook_url": "https://example.org/slack"},
            "incident_io": {"webhook_url": "https://api.incident.io/events", "token_env": "TEST_TOKEN",
                            "exploited_only": True}}
        self.rules["rules"].append({"name": "exploited", "tier": "act_now", "when": T("exploited", "==", True)})
        self.facts = [self.fact(1234)]
        with patch.dict(os.environ, TEST_TOKEN="fake"), patch.object(sa, "post_json") as post:
            self.assertEqual(self.invoke(), 0, self.output)
            self.assertEqual([c.args[0] for c in post.call_args_list], ["https://example.org/slack"])
            self.assertIn("CVE-2026-1234", json.dumps(post.call_args.args[1]))
            self.assertFalse(json.loads(self.state.read_text())["pending"])
            self.facts = [sa.fact("catalog", "CVE-2026-1234", [], exploited_sources=["kev"], exploited_at=NOW)]
            self.assertEqual(self.invoke(), 0, self.output)
            self.assertEqual(self.invoke(), 0, self.output)
            events = [c.args[1] for c in post.call_args_list if c.args[0].endswith("/events")]
            self.assertEqual([e["deduplication_key"] for e in events], ["setpoint:act_now|CVE-2026-1234"])
            self.assertEqual(post.call_count, 3)

    def test_incident_io_filter_checks_evidence_even_for_queued_alerts_in_the_same_tier(self):
        channel = {"webhook_url": "https://api.incident.io/events", "token_env": "TEST_TOKEN"}
        self.settings["delivery"]["incident_io"] = channel
        self.facts = [self.fact(1234), self.fact(1235),
                      sa.fact("catalog", "CVE-2026-1235", [], exploited_sources=["kev"], exploited_at=NOW)]
        with patch.dict(os.environ, TEST_TOKEN="fake"), patch.object(sa, "post_json") as post:
            post.side_effect = [200, OSError("offline")]
            self.assertEqual(self.invoke(), 1, self.output)
            # Older installations queued alerts without an exploitation flag.
            state = json.loads(self.state.read_text())
            for alert in state["pending"]["incident_io"]:
                alert.pop("exploited", None)
            self.state.write_text(json.dumps(state))
            channel["exploited_only"] = True
            post.reset_mock(side_effect=True)
            self.facts = []
            self.assertEqual(self.invoke(), 0, self.output)
            self.assertEqual([c.args[1]["deduplication_key"] for c in post.call_args_list],
                             ["setpoint:patch_soon|CVE-2026-1235"])
            self.assertFalse(json.loads(self.state.read_text())["pending"])

    def test_incident_io_exploited_only_requires_boolean(self):
        self.settings["delivery"]["incident_io"] = {"exploited_only": "false"}
        self.assertEqual(self.invoke("--check"), 2)
        self.assertIn("exploited_only", self.output)
        self.assertIn("boolean", self.output)

    def test_incident_io_exploited_only_keeps_outage_notices_on_chat(self):
        self.settings["delivery"]["incident_io"] = {
            "webhook_url": "https://api.incident.io/events", "token_env": "TEST_TOKEN", "exploited_only": True}
        with patch.dict(os.environ, TEST_TOKEN="fake"), patch.object(sa, "post_json") as post:
            for rows in ([], [self.fact(1234)]):
                with patch.object(sa, "polling_batches", return_value=[(rows, ["feed: timeout"], ["feed"], True)]):
                    self.assertEqual(self.invoke(), 1, self.output)
            self.assertEqual([c.args[0] for c in post.call_args_list], ["http://127.0.0.1:9/test"] * 2)
            self.assertIn("timeout", json.dumps(post.call_args.args[1]))

    def test_incident_io_without_token_or_with_wrong_host_cannot_receive_alerts(self):
        channel = {"webhook_url": "https://api.incident.io/example", "token_env": "TEST_TOKEN"}
        self.settings["delivery"]["incident_io"] = channel
        with patch.dict(os.environ, TEST_TOKEN=""):
            self.assertFalse(sa.active_channels({"incident_io": channel}))
            self.assertEqual(self.invoke("--check"), 0)
            self.assertIn("incident_io inactive", self.output)
            self.assertNotIn(channel["webhook_url"], self.output)
        with patch.dict(os.environ, TEST_TOKEN="fake-token"):
            for url in ("http://api.incident.io/example", "https://api.incident.io.example.org/"):
                self.assertFalse(sa.active_channels({"incident_io": dict(channel, webhook_url=url)}))

    def test_incident_io_sources_open_and_resolve_independently(self):
        self.settings["delivery"].update(error_grace_minutes=30, incident_io={
            "webhook_url": "https://api.incident.io/events", "token_env": "TEST_TOKEN"})
        events = []

        def post(url, body, timeout, **kwargs):
            if not url.endswith("/events"):
                self.posts.append(body)
                return
            events.append(body)
            if len(events) == 3:
                raise OSError("recovery delivery failed")

        def poll(minutes, errors):
            with sa.clock_set(NOW + timedelta(minutes=minutes)), patch.object(
                    sa, "polling_batches", return_value=[([], errors, ["feed", "other"], True)]):
                return self.invoke()

        failures = ["feed: timeout", "other: offline"]
        with patch.dict(os.environ, TEST_TOKEN="fake"), patch.object(sa, "post_json", post):
            poll(0, failures)
            self.assertFalse(events)
            poll(30, failures)
            self.assertEqual(len(events), 2)
            self.assertEqual(len(self.posts), 1)
            poll(31, failures[1:])
            poll(32, failures[1:])
            self.assertEqual(poll(33, []), 0, self.output)
            self.assertEqual(poll(34, []), 0, self.output)
        self.assertEqual([(e["deduplication_key"], e["status"]) for e in events], [
            ("setpoint:sources:feed", "firing"), ("setpoint:sources:other", "firing"),
            ("setpoint:sources:feed", "resolved"), ("setpoint:sources:feed", "resolved"),
            ("setpoint:sources:other", "resolved")])
        self.assertIn("timeout", events[0]["description"])
        self.assertNotIn("offline", events[0]["description"])
        self.assertEqual(len(self.posts), 1)

    def test_failed_incident_io_source_retries_even_if_chat_succeeded(self):
        self.settings["delivery"]["incident_io"] = {
            "webhook_url": "https://api.incident.io/events", "token_env": "TEST_TOKEN"}
        with patch.dict(os.environ, TEST_TOKEN="fake"), patch.object(
                sa, "polling_batches", return_value=[([], ["feed: timeout"], ["feed"], True)]), \
                patch.object(sa, "post_json", side_effect=[200, OSError("offline"), 200]) as post:
            self.invoke()
            self.invoke()
            self.invoke()
        self.assertEqual(post.call_count, 3)
        self.assertEqual(post.call_args_list[1].args[1], post.call_args_list[2].args[1])

    def test_retry_cannot_move_the_first_recorded_level_even_after_receipt_recovery(self):
        self.settings["delivery"]["slack"] = {"webhook_url": "https://example.org/slack"}
        self.rules["tiers"]["patch_soon"] = dict(TIERS["patch_soon"], timeline_dot="yellow")
        self.rules["rules"].append({"name":"urgent", "tier":"act_now", "when":T("exploited", "==", True)})
        self.facts = [self.fact(1234)]
        with patch.object(sa, "post_json", side_effect=[200, OSError("offline")]):
            self.assertEqual(self.invoke(), 1)
        with sa.clock_set(NOW + timedelta(days=1)):
            self.assertEqual(self.invoke(), 0, self.output)
        key = "patch_soon|CVE-2026-1234"
        saved = json.loads(self.state.read_text())
        with self.subTest(stage="normal checkpoint"):
            self.assertEqual(saved["seen"][key], NOW.isoformat())
        # Reload the acceptance receipt against a checkpoint retaining the first acceptance.
        saved["seen"][key] = NOW.isoformat()
        self.state.write_text(json.dumps(saved))
        self.facts = [sa.fact("feed", "CVE-2026-1234", [("Acme", "Widget")],
                              exploited_sources=["catalog"], exploited_at=NOW + timedelta(days=2))]
        with sa.clock_set(NOW + timedelta(days=2)):
            self.assertEqual(self.invoke(), 0, self.output)
        self.assertIn("🟡 2026-12-13 12:00  Recorded PATCH SOON", self.posts[-1]["blocks"][2]["text"]["text"])

    def test_incident_io_retries_only_the_unaccepted_event(self):
        self.settings["delivery"]["incident_io"] = {"webhook_url": "https://api.incident.io/events",
                                                     "token_env": "TEST_TOKEN"}
        self.facts = [self.fact(1234), self.fact(1235)]
        events = []

        def post(url, body, timeout, **kwargs):
            if url.endswith("/events"):
                events.append(body)
                if len(events) == 2:
                    raise OSError("busy")
            else:
                self.posts.append(body)

        with patch.dict(os.environ, TEST_TOKEN="fake-token"), patch.object(sa, "post_json", post):
            self.assertEqual(self.invoke(), 1, self.output)
            self.assertEqual(self.invoke(), 0, self.output)
        self.assertEqual(len(self.posts), 1)
        first, failed, retry = events
        self.assertNotEqual(first["deduplication_key"], failed["deduplication_key"])
        self.assertEqual(failed, retry)
        self.assertEqual({e["metadata"]["id"] for e in events}, {"CVE-2026-1234", "CVE-2026-1235"})
        self.assertIn("Problem", first["description"])

    def test_dry_run_reports_first_run_rule_exception(self):
        self.rules["tiers"]["patch_soon"] = dict(TIERS["patch_soon"], first_run="record")
        self.rules["rules"][0]["send_on_first_run"] = True
        self.facts = [self.fact(1234)]
        self.assertEqual(self.invoke("--dry-run"), 0)
        self.assertIn("CVE-2026-1234", self.output)
        self.assertIn("send_on_first_run", self.output)
        self.assertFalse(self.state.exists())

    def test_failed_delivery_test_does_not_promise_a_retry(self):
        with patch.object(sa, "post_json", side_effect=OSError("offline")):
            self.assertEqual(self.invoke("--test"), 1)
        self.assertIn("FAILED", self.output)
        self.assertNotIn("Will retry", self.output)
        self.assertFalse(self.state.exists())

    def test_check_distinguishes_first_heartbeat_from_daily_schedule(self):
        self.settings["delivery"]["heartbeat"] = {"enabled": True, "hour": 17}
        self.assertEqual(self.invoke("--check"), 0)
        self.assertIn("first run", self.output.lower())
        self.assertIn("17:00", self.output)

    def test_partial_email_test_reports_refusal_without_promising_retry(self):
        self.smtp()
        self.assertEqual(self.invoke("--test"), 1)
        self.assertIn("refused", self.output)
        self.assertNotIn("Will retry", self.output)
        self.assertFalse(self.state.exists())

    def test_repeated_explain_cannot_silently_discard_an_id(self):
        self.assertEqual(self.invoke("--explain", "CVE-2026-1111", "--explain", "CVE-2026-2222"), 2)
        self.assertIn("--explain", self.output)

    def test_misspelled_schedule_cannot_hide_a_reader_configuration_error(self):
        self.settings["poll_minutes"] = {"feeed": 10}
        self.assertEqual(self.invoke("--check"), 2, self.output)
        self.assertIn("poll_minutes.feeed", self.output)

    def test_duplicate_option_cannot_replace_the_requested_policy(self):
        self.path.write_text('{"run": ["Widget"], "run": "*", "products": [' + json.dumps(WIDGET) + ']}')
        (self.root / "rules.json").write_text(json.dumps(self.rules))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(sa.main([str(self.path), "--check"]), 2)
        self.assertIn("duplicate", out.getvalue().lower())
        self.assertIn("run", out.getvalue())

    def fact(self, number, source="feed"):
        return sa.fact(source, f"CVE-2026-{number}", [("Acme", "Widget")], "Problem", cvss=9.5)

    def test_restart_finishes_baseline_without_suppressing_exception_or_resending(self):
        self.rules["tiers"]["patch_soon"] = dict(TIERS["patch_soon"], first_run="record")
        self.rules["rules"].append({"name": "priority", "tier": "patch_soon", "send_on_first_run": True,
                                    "when": T("sources", "contains", "priority")})

        def interrupted(*args):
            yield [self.fact(1001), self.fact(1002, "priority")], [], ["feed", "priority"], False
            raise InterruptedError

        with patch.object(sa, "polling_batches", interrupted), self.assertRaises(InterruptedError):
            self.invoke()
        self.assertEqual(len(self.posts), 1)
        self.assertIn("CVE-2026-1002", self.posts[0]["text"])
        self.facts = [self.fact(1001, "priority"), self.fact(1002, "priority")]
        self.assertEqual(self.invoke(), 0, self.output)
        self.assertEqual(self.invoke(), 0, self.output)
        self.assertEqual(len(self.posts), 2)
        self.assertIn("CVE-2026-1001", self.posts[1]["text"])
        self.assertNotIn("CVE-2026-1002", self.posts[1]["text"])

    def smtp(self):
        self.settings["delivery"] = {"email": {"smtp_host": "smtp.example.test", "security": "none",
            "from": "alarm@example.test", "to": ["a@example.test", "B <b@example.test>"]}}
        smtp = self.enterContext(patch.object(sa.smtplib, "SMTP")).return_value
        sent = []

        def submit(msg):
            recipients = [address.addr_spec for address in msg["To"].addresses]
            sent.append((recipients, msg.get_body(("plain",)).get_content()))
            return {"b@example.test": (450, b"temporarily unavailable")} if len(sent) == 1 else {}

        smtp.send_message.side_effect = submit
        return sent

    def test_retry_only_refused_recipient_and_keep_new_alert_separate(self):
        sent = self.smtp()
        self.settings["history_path"] = "history.db"
        self.facts = [self.fact(1001)]
        self.assertEqual(self.invoke(), 1, self.output)
        self.assertIn("refused", self.output.lower())
        self.assertEqual(self.invoke("--health"), 1)
        self.facts.append(self.fact(1002))
        self.assertEqual(self.invoke(), 0, self.output)
        self.assertEqual(self.invoke(), 0, self.output)
        for alert, expected in [("1001", ["a@example.test", "b@example.test", "b@example.test"]),
                                ("1002", ["a@example.test", "b@example.test"])]:
            self.assertCountEqual([recipient for to, body in sent if alert in body for recipient in to], expected)
        self.assertEqual(self.invoke("--health"), 0)
        with contextlib.closing(sqlite3.connect(self.root / "history.db")) as db:
            self.assertEqual(db.execute("SELECT status FROM deliveries WHERE id=? ORDER BY rowid",
                                        ("CVE-2026-1001",)).fetchall(), [("partial",), ("accepted",)])
        self.assertNotIn("example.test", self.state.read_text())

    def test_partial_receipt_survives_lost_checkpoint(self):
        sent = self.smtp()
        self.facts = [self.fact(1001)]
        write = sa.write_state_file

        def fail_after_send(path, record):
            if sent:
                raise OSError("checkpoint unavailable")
            write(path, record)

        with patch.object(sa, "write_state_file", fail_after_send), patch.object(sa.time, "sleep"):
            self.assertEqual(self.invoke(), 1)
        self.facts.clear()
        self.assertEqual(self.invoke(), 0, self.output)
        self.assertEqual([to for to, _ in sent], [["a@example.test", "b@example.test"], ["b@example.test"]])

    def test_partial_heartbeat_retries_missing_recipient_only(self):
        sent = self.smtp()
        self.settings["delivery"]["heartbeat"] = {"enabled": True, "channel": "email"}
        self.assertEqual(self.invoke(), 1, self.output)
        self.assertEqual(self.invoke(), 0, self.output)
        self.assertEqual(self.invoke(), 0, self.output)
        self.assertEqual([to for to, _ in sent], [["a@example.test", "b@example.test"], ["b@example.test"]])

    def test_yesterdays_partial_heartbeat_cannot_suppress_todays_message(self):
        sent = self.smtp()
        self.settings["delivery"]["heartbeat"] = {"enabled": True, "channel": "email", "hour": 0}
        self.assertEqual(self.invoke(), 1)
        with sa.clock_set(NOW + timedelta(days=1)):
            self.assertEqual(self.invoke(), 0)
        self.assertEqual(sent[-1][0], ["a@example.test", "b@example.test"])

    def test_failed_recipient_does_not_block_new_alerts_for_other_recipients(self):
        sent = self.smtp()
        self.facts = [self.fact(1001)]
        self.invoke()
        self.facts = [self.fact(1002)]
        with patch.object(sa.smtplib.SMTP.return_value, "send_message") as send:
            send.side_effect = [sa.smtplib.SMTPRecipientsRefused({"b@example.test": (450, b"retry")}), {}]
            self.assertEqual(self.invoke(), 1)
            self.assertEqual(len(send.call_args_list), 2)
            self.assertIn("CVE-2026-1002", send.call_args_list[1].args[0].get_body(("plain",)).get_content())
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(sent[-1][0], ["b@example.test"])
        self.assertIn("CVE-2026-1001", sent[-1][1])
