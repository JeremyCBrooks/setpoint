"""Exercise the command and restart boundaries with local inputs only."""
import contextlib
import io
import json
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
