"""Regression cases for collection, identity, delivery, and replay. Offline only."""
import contextlib
import io
import json
import tempfile
import unittest
from datetime import timedelta
from http.client import IncompleteRead
from pathlib import Path
from unittest.mock import patch

import alert_history
import setpoint as sa
import source_report as sr
import backtest as bt
from .test_identity import A, B, RULES, URL, feed, initial
from .test_rules import NOW, T, conf, days_ago, FIXTURES
from .test_registry import LAB, ITEM, body


class AlertRegressions(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.cfg = sa.load_config(FIXTURES / "stack.json")
        self.rules = {**conf(RULES), "cfg": {}}
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def bulletin(self, when=NOW):
        opts = {**LAB, "products": [{"pattern": "Windows", "vendor": "Microsoft", "product": "Windows"}]}
        item = {**ITEM, "title": "Windows Remote Code Execution Vulnerability",
                "date_published": when.isoformat()}
        return sa.advisory_facts("lab", opts, body(item), days_ago(2))

    def test_blank_explain_refuses_to_run(self):
        lock = contextlib.nullcontext(type("Lock", (), {"refresh": None})())
        with patch.object(sa, "active_channels", return_value={"fake": {}}), \
             patch.object(sa, "run_lock", return_value=lock), \
             patch.object(sa, "alert_run", return_value=77) as live, \
             patch.object(sa, "investigate", return_value=78):
            code = sa.main([str(FIXTURES / "stack.json"), "--explain", ""])
        self.assertEqual((code, live.call_count), (2, 0))

    def test_truncated_enrichment_keeps_other_results(self):
        state = {**initial(), "unresolved": {A: {}}}
        healthy = sa.fact("catalog", B, [("Microsoft", "Windows")],
                          exploited_sources=["cisa-kev"], exploited_at=NOW)
        cfg = {**self.cfg, "cfg": {"enrichment": {"enabled": True}}}
        with patch.object(sa, "http_json", side_effect=IncompleteRead(b"abc")), \
             patch.object(sa, "SOURCES", {"catalog": lambda *args: [healthy]}):
            rows, errors = sa.collect(cfg, 2, days_ago(14), False, state)
        self.assertEqual([r["id"] for r in rows], [B])
        self.assertIn("cve_org", str(errors))

    def test_partial_page_preserves_other_bulletins(self):
        rule = {"name": "signal", "tier": "patch_soon", "when": {"all": [
            T("advisory_text", "matches", "Critical"), T("exploited", "==", True)]}}
        cfg = {**conf([rule]), "cfg": {}}
        a, b = feed(ids=A)[0], feed(link=URL+"2", ids=A)[0]
        a["advisory_text"] = "Critical"
        proof = sa.fact("catalog", A, [("Acme", "Widget")], exploited_sources=["catalog"], exploited_at=NOW)
        def partial(*args):
            raise sa.PartialSourceError("page failed", [b])
        state = initial()
        sa.judge(cfg, state, [a, b], NOW, False)
        rows, *_ = sa.gather(lambda name: {}, [], days_ago(1), 1, readers={"bulletin": partial})
        sa.judge(cfg, state, rows, NOW, False)
        alerts = sa.judge(cfg, state, [proof], NOW, False)[1]
        self.assertEqual([(x["id"], x["tier"]) for x in alerts], [(A, "patch_soon")])

    def test_all_matching_labels_reach_the_rule(self):
        cfg = {**conf([{"name": "by label", "tier": "patch_soon",
                       "when": T("product", "==", "Widget 2")}]), "cfg": {}}
        cfg["products"] = [{"name": "Widget", "match": T("product", "matches", "Widget")}]
        pairs = [("Acme", "Widget 1"), ("Acme", "Widget 2")]
        def decide(labels):
            rows = [sa.fact("test", A, labels)]
            return [a["id"] for a in sa.judge(cfg, initial(), rows, NOW, False)[1]]
        self.assertEqual([decide(pairs), decide(pairs[::-1])], [[A], [A]])

    def test_new_listing_with_backdated_claim_is_visible_now(self):
        item = {"cveID": A, "dateAdded": days_ago(20).isoformat(),
                "vendorProject": "Microsoft", "product": "Windows"}
        state = {**initial(), "listings": {"cisa-kev": {B: days_ago(33).isoformat()}}}
        with patch.object(sa, "http_json", return_value={"vulnerabilities": [item]}):
            rows = sa.src_cisa({"url": "https://example.org/feed"}, [], days_ago(14), 2)
        hits = sa.judge(self.cfg, state, rows, NOW, False)[1]
        self.assertEqual([(a["id"], a["tier"]) for a in hits], [(A, "act_now")])

    def test_invalid_exploitation_flag_cannot_confirm_attacks(self):
        doc = {"status": {"exploited": "false"}, "timestamps": {"asserted_at": NOW.isoformat()},
               "evidence": [{"source": "cisa-kev", "details": {"vendor": "Microsoft", "product": "Windows"}}],
               "vulnerability": {"vulnId": A}}
        try:
            row = sa.circl_fact(doc)
        except ValueError:
            return
        hits = sa.judge(self.cfg, initial(), [row], NOW, False)[1]
        self.assertNotIn("act_now", [a["tier"] for a in hits])

    def test_future_date_cannot_trigger_a_fresh_publication(self):
        try:
            rows = self.bulletin(NOW+timedelta(days=365))
        except ValueError:
            return
        hits = sa.judge(self.cfg, initial(), rows, NOW, False)[1]
        self.assertNotIn("patch_soon", [a["tier"] for a in hits])

    def test_bulletin_dated_a_few_hours_ahead_is_kept_with_its_own_date(self):
        """A publisher east of UTC stamping local time is hours ahead, not wrong."""
        ahead = NOW + timedelta(hours=14)
        rows = self.bulletin(ahead)
        self.assertEqual([r["advised_at"] for r in rows], [ahead])
        self.assertEqual(rows, self.bulletin(ahead), "the record must not change between polls")

    def test_bulletin_dated_more_than_a_day_ahead_is_dropped_and_reported(self):
        with self.assertRaisesRegex(ValueError, "1 future-dated advisory record"):
            self.bulletin(NOW + timedelta(hours=25))

    def test_structured_dates_get_the_same_day_of_tolerance(self):
        near = [sa.fact("test", A, [], updated=NOW + timedelta(seconds=30)),
                sa.fact("test", B, [], published=NOW + timedelta(hours=23))]
        sa.check_health(near, {})
        far = sa.fact("test", "CVE-2026-3333", [], published=NOW + timedelta(hours=25))
        claim = sa.fact("test", "CVE-2026-4444", [], exploited_sources=["catalog"], exploited_at=NOW,
                        exploited_since={"catalog": NOW + timedelta(days=3)})
        with self.assertRaisesRegex(sa.PartialSourceError, "2 record") as err:
            sa.check_health(near + [far, claim], {})
        self.assertEqual([r["id"] for r in err.exception.facts], [A, B])

    def test_listing_claimed_ahead_of_the_clock_is_remembered_as_seen_now(self):
        """A claim a few hours ahead must not keep a listing 'new' for longer than one seen now."""
        row = sa.fact("catalog", A, [("Acme", "Widget")], exploited_sources=["catalog"], exploited_at=NOW,
                      exploited_since={"catalog": NOW + timedelta(hours=20)}, listing_complete=True)
        memory = {"listings": {}, "flaws": {}}
        found = sa.observe(sa.combine([row]), memory, NOW, True, [])
        self.assertEqual(found[A]["exploited_since"], {"catalog": NOW})
        self.assertEqual(memory["listings"], {"catalog": {A: NOW.isoformat()}})

    def test_alias_merge_removes_superseded_queued_alert(self):
        s = initial()
        low = sa.judge(self.rules, s, feed(), NOW, False)[1]
        proof = sa.fact("catalog", A, [("Acme", "Widget")], exploited_sources=["catalog"], exploited_at=NOW)
        high = sa.judge(self.rules, s, [proof], NOW, False)[1]
        s["pending"] = {"teams": low + high}
        new = sa.judge(self.rules, s, feed(ids=A), NOW, False)[1]
        queue = sa.queue_for({"teams": {}}, new, s["pending"], self.rules["tiers"])["teams"]
        self.assertEqual([(a["id"], a["tier"]) for a in queue], [(A, "act_now")])

    def test_observed_replay_respects_empty_baseline(self):
        db = self.tmp / "history.db"
        state = {**initial(), "polled": ["lab"], "coverage": {}, "aliases": {}}
        alert_history.record(db, state, {}, lambda f: [], [], [], days_ago(1).isoformat())
        found, alerts = sa.judge(self.cfg, state, self.bulletin(), days_ago(1), False)
        self.assertEqual([a["tier"] for a in alerts], ["patch_soon"])
        alert_history.record(db, state, found, lambda f: [], alerts, [], NOW.isoformat())
        self.cfg["cfg"]["sources"] = {"lab": LAB}
        replay = bt.replay_observed(db, self.cfg)
        self.assertEqual([a["tier"] for group in replay.values() for a in group], ["patch_soon"])

    def test_typo_in_inline_source_is_refused(self):
        with self.assertRaisesRegex(sa.ConfigError, "enabld"):
            sa.check_settings({"sources": {"lab": {"type": "rss", "url": "https://example.org", "enabld": False}}})

    def test_bad_heartbeat_state_is_rejected_before_sending(self):
        path = self.tmp / "state.json"
        path.write_text(json.dumps({"heartbeat": {"runs": "one"}}), encoding="utf8")
        with self.assertRaisesRegex(sa.StateError, "heartbeat"):
            sa.load_state(path)

    def test_two_earlier_articles_cited_for_one_cve(self):
        rows = [{"id": A, "link": URL+str(i), "advised_at": days_ago(i)} for i in (1, 2)]
        stats = sr.publication_stats(rows, {A: NOW}, {URL+"1": {A}, URL+"2": {A}})
        self.assertEqual(stats["early_articles"], 2)

    def test_incomplete_pending_alert_stops_before_delivery(self):
        path = self.tmp / "state.json"
        path.write_text(json.dumps({"pending": {"teams": [{"id": A, "tier": "patch_soon"}]}}))
        with self.assertRaisesRegex(sa.StateError, "pending"):
            sa.load_state(path)

    def test_removed_inline_source_cannot_supply_a_later_rule(self):
        cfg = {**self.rules, "cfg": {"sources": {"lab": LAB}}}
        state = initial()
        rows = sa.advisory_facts("lab", LAB, body({**ITEM, "title": "Widget " + A}), days_ago(2))
        sa.judge(cfg, state, rows, NOW, False)
        cfg["cfg"]["sources"].clear()
        other = sa.fact("independent", A, [("Acme", "Widget")])
        self.assertEqual(sa.judge(cfg, state, [other], NOW, False)[1], [])

    def test_detail_budget_progress_survives_restart(self):
        opts = {**LAB, "article_selector": "main.post", "max_articles": 1, "issue_links": False}
        def read(url, timeout):
            if url == LAB["url"]:
                return body(ITEM, {**ITEM, "url": URL + "2"})
            return f'<main class="post">{A if url == URL else B}</main>'.encode()
        cfg = {"cfg": {"sources": {"lab": opts}}, "products": []}
        state = initial()
        seen = []
        with patch.object(sa, "SOURCES", {}), patch.object(sa.feed_io, "read_feed", side_effect=read):
            for _ in range(2):
                rows, errors = sa.collect(cfg, 2, days_ago(2), False, state)
                seen.extend(row["id"] for row in rows)
                state = json.loads(json.dumps(state))
        self.assertEqual(seen, [A, B])
        self.assertEqual(errors, [])
        self.assertNotIn("retry_from", state["coverage"]["lab"])

    def test_disabled_escalation_keeps_requested_tiers(self):
        cfg = {**self.rules, "escalate_only": False}
        state = initial()
        proof = sa.fact("catalog", A, [("Acme", "Widget")], exploited_sources=["catalog"], exploited_at=NOW)
        alerts = sa.judge(cfg, state, feed(ids=A) + [proof], NOW, False)[1]
        state["pending"] = {"teams": alerts}
        sa.judge(cfg, state, feed(ids=A), NOW, False)
        self.assertEqual([a["tier"] for a in state["pending"]["teams"]], ["act_now", "patch_soon"])

    def test_whitespace_explain_is_invalid(self):
        with self.assertRaises(sa.UsageError):
            sa.parse_args(["--explain", "  "])

    def test_future_dates_do_not_mask_a_stale_feed(self):
        stale = sa.fact("test", A, [], updated=days_ago(45))
        invalid = sa.fact("test", B, [], updated=NOW + timedelta(days=365))
        with self.assertRaises(sa.PartialSourceError) as err:
            sa.check_health([stale, invalid], {"max_age_days": 14})
        self.assertEqual([r["id"] for r in err.exception.facts], [A])

    def test_old_history_remains_readable_when_new_cycles_begin(self):
        import sqlite3
        self.rules["cfg"]["sources"] = {"bulletin": {"type": "rss", "url": URL},
                                        "catalog": {"type": "catalog", "url": URL}}
        path = self.tmp / "old.db"
        row = feed(ids=A)[0]
        old = initial()
        with sa.clock_set(days_ago(2)):
            row["advised_at"] = row["updated"] = days_ago(2)
            sa.judge(self.rules, old, [row], days_ago(2), True)
        with contextlib.closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE observations(id TEXT, source TEXT, observed_at TEXT, body TEXT,"
                       " UNIQUE(id,source,observed_at,body))")
            db.execute("INSERT INTO observations VALUES (?,?,?,?)",
                       alert_history.original_observation(old["evidence"][A][0]))
        self.assertEqual(list(bt.replay_observed(path, self.rules)), [A])
        proof = sa.fact("catalog", A, [("Acme", "Widget")], exploited_sources=["catalog"], exploited_at=NOW)
        found, hits = sa.judge(self.rules, old, [proof], days_ago(2), False)
        alert_history.record(path, old, found, lambda f: [], hits, [], NOW.isoformat())
        self.assertEqual([a["tier"] for a in bt.replay_observed(path, self.rules)[A]],
                         ["patch_soon", "act_now"])

    def test_replay_uses_recorded_source_recovery_time(self):
        self.rules["cfg"]["sources"] = {"bulletin": {"type": "rss", "url": URL}}
        db = self.tmp / "recovery.db"
        state = {**initial(), "aliases": {}}
        alert_history.record(db, state, {}, lambda f: [], [], [], days_ago(1).isoformat())
        row = feed(ids=A)[0]
        row.update(advised_at=days_ago(18), updated=days_ago(18), _rule_time=days_ago(10))
        found, hits = sa.judge(self.rules, state, [row], days_ago(1), False)
        alert_history.record(db, state, found, lambda f: [], hits, [], NOW.isoformat())
        self.assertEqual([a["tier"] for a in bt.replay_observed(db, self.rules)[A]], ["patch_soon"])

    def test_nested_product_typo_is_named(self):
        entry = {"pattern": "Widget", "vendor": "Acme", "product": "Widget", "version_patern": "(1)"}
        opts = {"type": "rss", "url": URL, "products": [entry]}
        with self.assertRaisesRegex(sa.ConfigError, "lab.*version_patern"):
            sa.check_settings({"sources": {"lab": opts}})

    def test_partial_results_still_validate_dates(self):
        def broken(*args):
            raise sa.PartialSourceError("page missing", [sa.fact("lab", A, [], updated=NOW),
                                        sa.fact("lab", B, [], updated=NOW+timedelta(days=3))])
        rows, failed, partial, *_ = sa.gather(lambda n: {}, [], days_ago(10), 5, readers={"lab": broken})
        self.assertFalse(failed)
        self.assertIn("page missing", partial["lab"])
        self.assertIn("future", partial["lab"])
        self.assertEqual([r["id"] for r in rows], [A])

    def test_failed_detail_remains_visible_when_scan_continues(self):
        opts = {**LAB, "article_selector": "main.post", "max_articles": 1, "issue_links": False}
        def read(url, timeout):
            if url == LAB["url"]:
                return body(ITEM, {**ITEM, "url": URL + "2"})
            if url == URL:
                raise OSError("unreachable article")
            return f'<main class="post">{B}</main>'.encode()
        cfg = {"cfg": {"sources": {"lab": opts}}, "products": []}
        state = initial()
        with patch.object(sa, "SOURCES", {}), patch.object(sa.feed_io, "read_feed", side_effect=read):
            sa.collect(cfg, 2, days_ago(2), False, state)
            rows, errors = sa.collect(cfg, 2, days_ago(2), False, state)
        self.assertEqual([r["id"] for r in rows], [B])
        self.assertIn("detail", str(errors))
        self.assertIn("retry_from", state["coverage"]["lab"])
