"""Offline CLI cycles with Farpoint-shaped exports, RSS and intercepted Slack posts."""
import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import backtest
import setpoint as sa
from .test_rules import NOW

ISSUE = "CVE-2026-12345"


class InventoryCycles(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "stack.json"
        self.state = self.root / "state.json"
        self.assets = self.root / "assets.json"
        self.enterContext(sa.clock_set(NOW))
        self.posts = []
        self.enterContext(patch.object(sa, "post_json", side_effect=self.post))
        self.feed = self.enterContext(patch.object(sa.feed_io, "read_feed", return_value=self.rss()))
        rules = {"tiers": {"notice": {"label": "Notice", "rank": 2, "first_run": "record"},
                           "urgent": {"label": "Urgent", "rank": 1}},
                 "rules": [{"name": "update", "tier": "notice",
                            "when": {"field": "id", "op": "exists", "value": True}},
                           {"name": "priority", "tier": "urgent",
                            "when": {"field": "title", "op": "matches", "value": "Priority"}}]}
        (self.root / "rules.json").write_text(json.dumps(rules))
        self.cfg = {
            "run": ["Manual"], "products": [
                {"name": name, "match": {"field": "product", "op": "==", "value": name}}
                for name in ("Manual", "IIS", "Windows", "PHP")],
            "include_default_sources": False,
            "sources": {"bulletin": {"type": "rss", "url": "https://example.invalid/feed",
                        "products": [{"pattern": "IIS", "vendor": "Example", "product": "IIS"}]}},
            "poll_minutes": {"bulletin": 30}, "history_path": "history.db", "state_path": "state.json",
            "delivery": {"slack": {"webhook_url": "https://example.invalid/hook"}}}
        self.cfg["products"][1]["includes"] = ["Windows"]

    def post(self, url, payload, timeout):
        self.posts.append(json.dumps(payload))

    def rss(self, title="IIS update", issue=ISSUE):
        return f"""<rss><channel><item><title>{title} {issue}</title>
        <link>https://example.invalid/news</link><description>Fix for {issue}</description>
        <pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>"""

    def cli(self, *flags, status=0):
        self.path.write_text(json.dumps(self.cfg))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = sa.main([str(self.path), *flags])
        self.assertEqual(result, status, out.getvalue())
        return out.getvalue()

    def test_product_swap_rejudges_stored_issue_without_refresh_or_second_baseline(self):
        self.cli()
        self.assertEqual(self.posts, [])
        self.cfg["run"] = ["IIS"]
        with sa.clock_set(NOW + timedelta(minutes=1)):
            self.cli()
            self.cli()
        self.assertEqual(self.feed.call_count, 1)
        self.assertEqual(len(self.posts), 1)
        self.assertIn(ISSUE, self.posts[0])
        with contextlib.closing(sqlite3.connect(self.root / "history.db")) as db:
            self.assertEqual(db.execute("SELECT observed_at FROM observations").fetchall(), [(NOW.isoformat(),)])
            self.assertEqual(db.execute("SELECT id, last_seen FROM vulnerabilities").fetchall(),
                             [(ISSUE, NOW.isoformat())])
            contexts = [json.loads(row[0]) for row in db.execute("SELECT context FROM decision_cycles")]
        self.assertEqual(contexts[1]["selection_added"], ["IIS", "Windows"])
        self.assertEqual(contexts[2]["watched"], ["IIS", "Windows"])
        self.assertNotIn("selection_added", contexts[2])

    def test_expansion_after_interrupted_startup_keeps_first_run_policy(self):
        quiet = "CVE-2026-55555"
        rows = [sa.fact("bulletin", vid, [("Example", "IIS")], title=title)
                for vid, title in ((ISSUE, "Priority IIS update"), (quiet, "IIS update"))]

        def interrupted(*args):
            yield rows, [], ["bulletin"], False
            raise sa.LostLock()

        with patch.object(sa, "polling_batches", side_effect=interrupted):
            self.cli(status=1)
        self.assertEqual(self.posts, [])
        self.cfg["run"] = ["IIS"]
        self.feed.return_value = self.rss("Other", "CVE-2026-33333")
        self.cli()
        self.cli()
        self.assertEqual(len(self.posts), 1)
        self.assertIn(ISSUE, self.posts[0])
        self.assertNotIn(quiet, self.posts[0])
        self.assertIn("notice|" + quiet, sa.load_state(self.state)["seen"])

    def test_expansion_matches_stored_advisories_at_the_catch_up_clock(self):
        product = self.cfg["products"][1]
        product["match"] = {"all": [product["match"], {"field": "advised_at", "op": "within_days", "value": 1}]}
        self.cli()
        self.cfg["run"] = ["IIS"]
        self.feed.return_value = self.rss("Other update", "CVE-2026-56789")
        with sa.clock_set(NOW + timedelta(days=3)):
            self.assertIn("FIRES", self.cli("--explain", ISSUE))
            preview = self.cli("--dry-run")
            self.cli()
        self.assertIn(ISSUE, preview)
        self.assertEqual(len(self.posts), 1)
        self.assertIn(ISSUE, self.posts[0])
        with contextlib.closing(sqlite3.connect(self.root / "history.db")) as db:
            self.assertEqual(db.execute("SELECT id, product FROM product_matches").fetchall(), [(ISSUE, "IIS")])

    def test_expansion_matches_the_observed_listing_date_despite_a_backdated_claim(self):
        product = self.cfg["products"][1]
        product["match"] = {"all": [product["match"], {"field": "exploited_listed_at", "op": "within_days", "value": 1}]}
        self.cfg["sources"]["bulletin"] = {"type": "cisa", "url": "https://example.invalid/catalog"}
        old = {"vendorProject": "Example", "product": "IIS", "dateAdded": "2025-01-01"}
        rows = [{**old, "cveID": "CVE-2025-12345"}]
        self.feed.return_value = json.dumps({"vulnerabilities": rows}).encode()
        self.cli()
        rows.append({**old, "cveID": ISSUE})
        self.feed.return_value = json.dumps({"vulnerabilities": rows}).encode()
        with sa.clock_set(NOW + timedelta(hours=1)):
            self.cli()
            self.cfg["run"] = ["IIS"]
            self.cli()
        self.assertEqual(len(self.posts), 1)
        self.assertIn(ISSUE, self.posts[0])
        self.assertNotIn("CVE-2025-12345", self.posts[0])

    def test_expansion_checkpoint_failure_then_failed_delivery_resumes_once(self):
        self.cli()
        self.cfg["run"] = ["Windows"]
        self.cli()
        self.cfg["run"] = ["IIS"]
        with patch.object(sa, "save_state", return_value="disk full"):
            self.cli(status=1)
        self.assertEqual(self.posts, [])
        with patch.object(sa, "post_json", side_effect=OSError("down")):
            self.cli(status=1)
        self.cli()
        self.cfg["run"] = ["Manual"]
        self.cli()
        self.cfg["run"] = ["IIS"]
        self.cli()
        self.assertEqual(len(self.posts), 1)
        self.assertIn(ISSUE, self.posts[0])

    def inventory(self, **options):
        self.source = {"kind": "farpoint", "path": "assets.json", "max_age_days": 30, **options}
        self.cfg["inventory"] = {"inputs": {"perimeter": self.source}}

    def export(self, *rows):
        self.assets.write_text(json.dumps({"fingerprints": rows}))

    @staticmethod
    def row(*names, age=0):
        return {"ip": "192.0.2.8", "last_seen": (NOW - timedelta(days=age)).isoformat(),
                "tech": [{"name": name, "version": "private-version"} for name in names]}

    def test_duplicate_inventory_keys_are_isolated_to_the_ambiguous_object(self):
        self.inventory()
        good = json.dumps(self.row("Microsoft IIS"))
        bad = '{"last_seen":"' + NOW.isoformat() + '","tech":[],"tech":[{"name":"PHP"}]}'
        self.assets.write_text('{"fingerprints":[' + good + ',' + bad + ']}')
        output = self.cli("--check")
        self.assertIn("on  IIS", output)
        self.assertIn("off PHP", output)
        self.assertIn("incomplete read, invalid=1", output)
        self.assets.write_text('{"fingerprints":[],"fingerprints":[' + good + ']}')
        output = self.cli("--check")
        self.assertIn("unreadable", output)
        self.assertIn("off IIS", output)

    def test_fresh_direct_only_and_partial_data_reaches_alert_and_health(self):
        self.cli()
        self.inventory()
        self.export({**self.row("Microsoft IIS", "Unknown"), "archived": {"tech": [{"name": "PHP"}]}},
                    self.row("PHP", age=31), self.row("PHP", age=-1), {"tech": [{"name": "PHP"}]},
                    {"last_seen": "invalid", "tech": []}, None)
        output = self.cli("--check")
        self.assertIn("on  Windows", output)
        self.assertIn("off PHP", output)
        for detail in ("Unknown", "archived=1", "too old=1", "invalid=4", "future=1"):
            self.assertIn(detail, output)
        self.cli(status=1)
        self.assertIn(ISSUE, self.posts[0])
        self.assertIn("inventory", self.posts[0])
        self.assertIn("invalid=4", self.cli("--health", status=1))
        self.cli(status=1)
        self.assertEqual(len(self.posts), 1)
        for private in ("192.0.2.8", "private-version", "Unknown", "assets.json"):
            self.assertNotIn(private, self.state.read_text() + str(self.posts))

    def test_read_only_projection_activates_reader_and_explains_without_persistence(self):
        self.inventory()
        self.cfg["sources"]["bulletin"]["for_products"] = ["Windows"]
        self.export(self.row("Microsoft IIS"))
        self.feed.return_value = self.rss("Priority IIS update")
        self.assertIn("Advisory feed: bulletin", self.cli("--check"))
        self.assertIn(ISSUE, self.cli("--dry-run"))
        why = self.cli("--explain", ISSUE)
        self.assertIn("Microsoft IIS", why)
        self.assertIn("FIRES", why)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.posts, [])
        self.cli()
        self.assertIn("Urgent", self.posts[0])
        self.assertNotIn("Microsoft IIS", self.posts[0])

    def test_quiet_expansion_outage_retention_and_escalation(self):
        self.cli()
        self.inventory()
        self.export(self.row("Microsoft IIS"))
        self.cli()
        self.assertEqual(len(self.posts), 1)
        self.assertIn("Notice", self.posts[0])
        self.export(self.row())
        self.cli()
        self.assets.unlink()
        self.feed.return_value = self.rss("Priority IIS update")
        with sa.clock_set(NOW + timedelta(hours=1)):
            self.cli(status=1)
            self.cli(status=1)
            self.assertIn("unreadable", self.cli("--health", status=1))
        self.assertEqual(len(self.posts), 2)
        self.assertIn("Urgent", self.posts[-1])
        self.assertIn("inventory", self.posts[-1])
        self.assertIn("retained=1", self.cli("--check"))

    def test_review_uses_monotonic_row_gap_across_names_and_excludes_manual_products(self):
        self.inventory(review_after_days=7, technologies={"Old": "IIS"})
        self.cfg["delivery"]["heartbeat"] = {"enabled": True}
        self.export(self.row("Old", age=10), self.row("Microsoft IIS", age=12), self.row())
        self.cli()
        self.assertIn("review", self.posts[0])
        self.assertNotIn("IIS", self.posts[0])
        self.assertIn("review=1", self.cli("--health"))
        self.export(self.row("Old", age=15))
        report = self.cli("--check")
        self.assertIn("Review monitoring: IIS", report)
        self.assertIn("2026-12-03", report)
        self.assertIn("2026-12-13", report)
        self.cfg["run"].append("Windows")
        self.assertIn("Review monitoring: IIS", self.cli("--check"))
        self.cfg["run"].append("IIS")
        self.assertIn("Review monitoring: none", self.cli("--check"))
        self.cfg["run"] = ["Manual"]
        self.export(self.row("Microsoft IIS", age=7))
        self.assertIn("Review monitoring: none", self.cli("--check"))
        self.assertIn("review=1", self.cli("--health"))

    def test_remap_block_and_unblock_need_fresh_admission(self):
        self.cli()  # Start before admission so this tier isn't silently baselined.
        self.inventory()
        self.export(self.row("Microsoft IIS", age=30))
        self.cli()
        self.assertEqual(len(self.posts), 1)
        self.export(self.row())
        self.source["technologies"] = {"Microsoft IIS": "PHP"}
        self.assertIn("on  PHP", self.cli("--check"))
        self.source["technologies"]["Microsoft IIS"] = None
        self.cli()
        self.source.pop("technologies")
        self.assertIn("off IIS", self.cli("--check"))
        self.export(self.row("Microsoft IIS"))
        self.cli()
        self.assertIn("on  IIS", self.cli("--check"))
        self.assertEqual(len(self.posts), 1)
        self.cfg.pop("inventory")
        self.assertIn("off IIS", self.cli("--check"))

    def test_bad_input_names_setting_and_unavailable_inventory_never_hides_heartbeat(self):
        for key, bad in (("max_age_days", False), ("review_after_days", -1), ("path", ""),
                         ("technologies", {"Other": "Not defined"}), ("kind", "unknown")):
            self.inventory(**{key: bad})
            self.assertIn(key, self.cli("--check", status=2))
        self.inventory()
        self.cfg["delivery"]["heartbeat"] = {"enabled": True}
        self.export()
        self.cli(status=1)
        self.assertIn("unknown freshness", self.cli("--health", status=1))
        self.assertIn("Setpoint is running", self.posts[-1])
        self.assertNotIn("review", self.posts[-1])

    def test_health_ages_last_applied_file_without_replacing_it(self):
        self.inventory()
        self.export(self.row("Microsoft IIS", age=30))
        self.cli()
        with sa.clock_set(NOW + timedelta(minutes=1)):
            self.export(self.row(age=-1/1440))
            self.assertIn("stale", self.cli("--health", status=1))
            self.cli()
            self.assertIn("review=1", self.cli("--health"))

    def test_health_reports_incomplete_saved_inventory_as_a_state_problem(self):
        self.inventory()
        self.export(self.row("Microsoft IIS"))
        self.cli()
        saved = self.state.read_text()
        for field in ("file_date", "review"):
            with self.subTest(field=field):
                state = json.loads(saved)
                del state["inventory"][field]
                self.state.write_text(json.dumps(state))
                with self.assertRaisesRegex(sa.StateError, "inventory"):
                    sa.load_state(self.state)
                self.assertIn("State file problem", self.cli("--health", status=2))

    def test_replay_uses_manual_list_even_with_inventory_enabled(self):
        self.inventory()
        self.export(self.row("Microsoft IIS"))
        self.cli("--check")
        self.assertEqual([p["name"] for p in sa.load_config(self.path)["products"]], ["Manual"])

    def test_stored_explanation_and_original_observation_survive_product_addition(self):
        self.cli()
        self.inventory()
        self.export(self.row("Microsoft IIS"))
        with sa.clock_set(NOW + timedelta(minutes=10)):
            self.cli()
            self.feed.return_value = self.rss("Other update", "CVE-2026-56789")
            explanation = self.cli("--explain", ISSUE)
        self.assertIn("stored evidence", explanation)
        self.assertIn("Microsoft IIS", explanation)
        self.assertIn(f'"first_seen_at": "{NOW.isoformat()}"', explanation)

    def test_older_evidence_cannot_satisfy_a_new_first_seen_window(self):
        rules_path = self.root / "rules.json"
        rules = json.loads(rules_path.read_text())
        rules["rules"][0]["when"] = {"field": "first_seen_at", "op": "within_days", "value": 0.002}
        rules_path.write_text(json.dumps(rules))
        self.cli()
        with sa.clock_set(NOW + timedelta(minutes=10)):
            self.cli()  # Advance the previous-cycle rule clock past the first observation.
            self.inventory()
            self.export(self.row("Microsoft IIS"))
            self.cli()
        self.assertEqual(self.posts, [])

    def test_revision_before_subscription_does_not_restart_first_seen_window(self):
        path = self.root / "rules.json"
        rules = json.loads(path.read_text())
        rules["rules"][0]["when"] = {"field": "first_seen_at", "op": "within_days", "value": 1}
        path.write_text(json.dumps(rules))
        self.cli()
        self.feed.return_value = self.rss("Revised IIS update")
        later = NOW + timedelta(days=3)
        with sa.clock_set(later):
            self.cli()
            self.cfg["run"] = ["IIS"]
            self.cli()
            explanation = self.cli("--explain", ISSUE)
        self.assertEqual(self.posts, [])
        self.assertIn(f'"first_seen_at": "{NOW.isoformat()}"', explanation)
        self.assertIn(f'"observed_at": "{later.isoformat()}"', explanation)

    def save_unwatched_snapshot_without_observation_history(self):
        self.cfg["sources"]["bulletin"] = {"type": "github_advisories", "vendor": "Example",
                                           "product": "IIS", "url": "https://example.invalid/repo"}
        self.feed.return_value = json.dumps([{"cve_id": ISSUE, "cvss": {"score": 4.1}}]).encode()
        self.cli()
        state = json.loads(self.state.read_text())
        for key in ("judged_selection", "first_observed", "flaws"):
            state.pop(key, None)
        self.state.write_text(json.dumps(state))

    def test_saved_snapshot_supplies_the_prior_score_on_the_first_revision(self):
        self.save_unwatched_snapshot_without_observation_history()
        path = self.root / "rules.json"
        rules = json.loads(path.read_text())
        rules["rules"][0]["when"] = {"field": "cvss_changed_at", "op": "within_days", "value": 2}
        path.write_text(json.dumps(rules))
        self.cfg["run"] = ["IIS"]
        with sa.clock_set(NOW + timedelta(days=1)):
            self.feed.return_value = json.dumps([{"cve_id": ISSUE, "cvss": {"score": 9.5}}]).encode()
            self.cli()
        self.assertEqual(len(self.posts), 1)
        self.assertIn(ISSUE, self.posts[0])

    def test_older_snapshot_keeps_its_date_when_linked_to_a_newer_repository_id(self):
        self.save_unwatched_snapshot_without_observation_history()
        report = {"ghsa_id": "GHSA-p3m5-59mp-jv5r"}
        with sa.clock_set(NOW + timedelta(days=20)):
            self.feed.return_value = json.dumps([report]).encode()
            self.cli()
        with sa.clock_set(NOW + timedelta(days=21)):
            self.feed.return_value = json.dumps([{**report, "cve_id": ISSUE}]).encode()
            self.cli()
            self.cfg["run"] = ["IIS"]
            self.assertIn(f'"first_seen_at": "{NOW.isoformat()}"', self.cli("--explain", ISSUE))

    def observe_score_increase_while_unwatched(self):
        self.cfg["sources"]["bulletin"] = {"type": "github_advisories", "vendor": "Example",
                                           "product": "IIS", "url": "https://example.invalid/repo"}
        path = self.root / "rules.json"
        rules = json.loads(path.read_text())
        rules["rules"][0]["when"] = {"all": [{"field": "cvss", "op": ">=", "value": 9},
                                            {"field": "cvss_changed_at", "op": "within_days", "value": 14}]}
        path.write_text(json.dumps(rules))
        report = {"cve_id": ISSUE, "summary": "IIS fix", "published_at": (NOW - timedelta(days=60)).isoformat()}
        self.feed.return_value = json.dumps([{**report, "cvss": {"score": 4.1}}]).encode()
        self.cli()
        self.cfg["run"] = ["Manual"]
        with sa.clock_set(NOW + timedelta(days=1)):
            self.feed.return_value = json.dumps([{**report, "cvss": {"score": 9.5}}]).encode()
            self.cli()
        self.assertEqual(self.posts, [])

    def test_recent_score_increase_before_subscription_can_alert_between_polls(self):
        self.observe_score_increase_while_unwatched()
        self.cfg["run"] = ["IIS"]
        with sa.clock_set(NOW + timedelta(days=1, minutes=1)):
            self.cli()
        self.assertEqual(self.feed.call_count, 2)
        self.assertEqual(len(self.posts), 1)
        self.assertIn(ISSUE, self.posts[0])

    def test_resubscription_does_not_refresh_an_expired_score_increase(self):
        self.cfg["run"] = ["IIS"]
        self.observe_score_increase_while_unwatched()
        self.feed.return_value = b"[]"
        with sa.clock_set(NOW + timedelta(days=30)):
            self.cli()
            self.cfg["run"] = ["IIS"]
            self.cli()
            explanation = self.cli("--explain", ISSUE)
        self.assertEqual(self.posts, [])
        changed = (NOW + timedelta(days=1)).isoformat()
        self.assertIn(f'"cvss_changed_at": "{changed}"', explanation)

    def test_first_observation_follows_a_repository_id_replaced_by_a_cve(self):
        self.cfg["sources"]["bulletin"] = {"type": "github_advisories", "vendor": "Example",
                                           "product": "IIS", "url": "https://example.invalid/repo"}
        report = {"ghsa_id": "GHSA-p3m5-59mp-jv5r", "published_at": NOW.isoformat()}
        self.feed.return_value = json.dumps([report]).encode()
        self.cli()
        with sa.clock_set(NOW + timedelta(days=1)):
            self.feed.return_value = json.dumps([{**report, "cve_id": ISSUE}]).encode()
            self.cli()
            self.cfg["run"] = ["IIS"]
            self.cli()
            explanation = self.cli("--explain", ISSUE)
        self.assertIn(f'"first_seen_at": "{NOW.isoformat()}"', explanation)
        self.assertIn(ISSUE, self.posts[0])
        with contextlib.closing(sqlite3.connect(self.root / "history.db")) as db:
            self.assertEqual(db.execute("SELECT first_seen FROM vulnerabilities WHERE id=?", (ISSUE,)).fetchone(),
                             (NOW.isoformat(),))

    def test_check_names_projected_changes_and_help_links_inventory_guide(self):
        self.cli()
        self.inventory()
        self.export(self.row("Microsoft IIS"))
        self.assertIn("Would add: IIS, Windows", self.cli("--check"))
        self.cli()
        self.source["technologies"] = {"Microsoft IIS": None}
        self.assertIn("Would remove: IIS, Windows", self.cli("--check"))
        self.assertIn("docs/INVENTORY.md", self.cli("--help"))
        self.assertTrue((sa.project_layout.ROOT / "docs" / "INVENTORY.md").is_file())

    def test_removed_reader_evidence_stays_ineligible_on_expansion(self):
        self.cli()
        self.cfg["sources"]["replacement"] = self.cfg["sources"].pop("bulletin")
        self.cfg.pop("poll_minutes")
        self.feed.return_value = self.rss("Other update", "CVE-2026-56789")
        self.inventory()
        self.export(self.row("Microsoft IIS"))
        self.cli()
        self.assertEqual(self.posts, [])
        self.assertNotIn("FIRES", self.cli("--explain", ISSUE))

    def test_farpoint_warning_does_not_mask_failure_of_a_reader_named_inventory(self):
        self.inventory()
        self.cfg["sources"]["inventory"] = self.cfg["sources"].pop("bulletin")
        self.cfg.pop("poll_minutes")
        self.cli(status=1)
        self.assertIn("unreadable", self.posts[0])
        self.export(self.row())
        self.feed.side_effect = OSError("reader offline")
        self.cli(status=1)
        self.cli(status=1)
        self.assertEqual(len(self.posts), 2)
        self.assertIn("reader offline", self.posts[1])
        with contextlib.closing(sqlite3.connect(self.root / "history.db")) as db:
            runs = db.execute("SELECT status FROM source_runs WHERE source='inventory' ORDER BY rowid")
            self.assertEqual(list(runs), [("ok",), ("incomplete",), ("incomplete",)])

    def test_reader_names_cannot_collide_with_internal_sources(self):
        self.cfg["include_default_sources"] = True
        self.cfg.pop("poll_minutes")
        reader = self.cfg["sources"]["bulletin"]
        for name in ("cve_org", "Farpoint inventory"):
            with self.subTest(name=name):
                self.cfg["sources"] = {name: reader}
                self.assertIn(name, self.cli("--check", status=2))

    def test_implicit_defaults_do_not_reenable_a_removed_repository_reader(self):
        self.cfg["include_default_sources"] = True
        self.cfg["sources"].update({name: {"enabled": False} for name in sa.SOURCES if name != "php_advisories"})
        self.cfg["poll_minutes"]["php_advisories"] = 30
        self.cfg["sources"]["repo"] = {"type": "github_advisories", "vendor": "Example", "product": "IIS",
                                       "url": "https://example.invalid/repo"}
        original = self.rss("Other update", "CVE-2026-56789")
        repository = json.dumps([{"cve_id": ISSUE, "summary": "Priority IIS fix", "published_at": NOW.isoformat()}]).encode()
        other = "CVE-2026-11111"
        default = json.dumps([{"cve_id": other, "summary": "PHP fix", "published_at": NOW.isoformat()}]).encode()

        def read(url, *args, **kwargs):
            if url.startswith("https://example.invalid/"):
                return repository if "/repo" in url else original
            return default

        self.feed.side_effect = read
        self.cli()
        self.cfg["run"] = ["IIS"]
        self.assertIn("FIRES", self.cli("--explain", ISSUE))
        history = self.root / "history.db"
        self.assertIn(ISSUE, backtest.replay_observed(history, sa.load_config(self.path)))
        del self.cfg["sources"]["repo"]
        self.cfg["run"].append("PHP")
        self.cli()
        self.assertEqual(len(self.posts), 1)
        self.assertIn(other, self.posts[0])
        self.assertNotIn(ISSUE, self.posts[0])
        self.assertNotIn("FIRES", self.cli("--explain", ISSUE))
        self.assertNotIn(ISSUE, backtest.replay_observed(history, sa.load_config(self.path)))

    def test_stored_enrichment_requires_an_enabled_lookup(self):
        self.cfg["enrichment"] = {"enabled": True}
        self.path.write_text(json.dumps(self.cfg))
        conf = sa.load_config(self.path)
        state = sa.load_state(self.state)
        lookup = sa.fact("cve_org", ISSUE, [("Example", "IIS")])
        sa.judge(conf, state, [lookup], NOW, True, track_selection=True)
        state["last_run"] = NOW.isoformat()
        self.cfg["run"] = ["IIS"]
        self.cfg["enrichment"] = {"max_per_run": 10}
        self.path.write_text(json.dumps(self.cfg))
        conf = sa.load_config(self.path)
        _, alerts = sa.judge(conf, state, [], NOW, False, track_selection=True)
        self.assertEqual(alerts, [])

    def test_delivery_test_is_independent_of_inventory_and_alert_state(self):
        self.inventory()
        self.state.write_text("broken")
        self.cli("--test")
        self.assertIn("TEST-0000", self.posts[0])
        self.assertEqual(self.state.read_text(), "broken")
        self.assertFalse(self.feed.called)

    def test_uncertain_match_is_revisited_after_equal_size_swap(self):
        rules_path = self.root / "rules.json"
        rules = json.loads(rules_path.read_text())
        rules["rules"][0]["scope"] = "uncertain"
        rules_path.write_text(json.dumps(rules))
        self.cfg["products"][3]["possible"] = {"field": "product", "op": "==", "value": "IIS"}
        self.cli()
        self.cfg["run"] = ["PHP"]
        self.cli()
        self.assertEqual(len(self.posts), 1)
        self.assertIn("PHP", self.posts[0])
        self.assertIn(ISSUE, self.posts[0])
