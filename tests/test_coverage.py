"""Cross-source regression cases. No live requests or real delivery."""
import json
import sqlite3
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_rules import NOW, days_ago, shipped, FIXTURES, T, conf

VID = "CVE-2026-1111"


def listing(vendor, product, source="cisa-kev", when=NOW):
    return sa.fact("circl_kev", VID, [(vendor, product)], exploited_sources=[source],
                   exploited_at=when, listing_complete=True)


def memory():
    return {"seen": {}, "flaws": {}, "listings": {}, "pending": {}, "coverage": {}}


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


class Coverage(unittest.TestCase):
    def setUp(self):
        self.cfg = shipped(["WordPress core", "FortiGate / FortiOS", "Windows"])

    def test_generic_vendor_is_narrowly_scoped_and_cannot_trigger_a_confirmed_rule(self):
        for pair, result in [(("Fortinet", "Multiple Products"), ["verify"]),
                             (("Fortinet", "FortiManager"), []), (("Microsoft", "Multiple Products"), []),
                             (("WordPress", "Core"), ["act_now"]), (("WordPress", "Core Plugin"), [])]:
            row = listing(*pair)
            row["cvss"] = 10
            row["published"] = NOW
            with self.subTest(pair=pair):
                self.assertEqual([a["tier"] for a in sa.apply_rules(sa.combine([row]), self.cfg)], result)

    def test_verify_then_cached_enrichment_escalates_once(self):
        state = memory()
        self.cfg["cfg"]["enrichment"] = {"enabled": True, "retry_minutes": 30}
        with sa.clock_set(NOW):
            _, first = sa.judge(self.cfg, state, [listing("Fortinet", "Multiple Products")], NOW, False)
            self.assertEqual([a["tier"] for a in first], ["verify"])
            state["seen"]["verify|" + VID] = NOW.isoformat()
        response = {"cveMetadata": {"cveId": VID}, "containers": {"cna": {
            "affected": [{"vendor": "Fortinet", "product": "FortiOS"}]}}}
        with patch.object(sa, "http_json", return_value=response) as get, sa.clock_set(NOW + timedelta(minutes=15)):
            rows, errors = sa.enrich(self.cfg, state, 5)
            self.assertFalse(errors)
            _, second = sa.judge(self.cfg, state, rows, NOW, False)
            self.assertEqual([a["tier"] for a in second], ["act_now"])
            self.assertEqual(sa.enrich(self.cfg, state, 5), ([], []))
            self.assertEqual(get.call_count, 1)

    def test_delayed_confirmation_replaces_pending_warning(self):
        state = memory()
        with sa.clock_set(NOW):
            _, first = sa.judge(self.cfg, state, [listing("Fortinet", "Multiple Products")], NOW, False)
            state["pending"]["teams"] = first
            state["seen"]["verify|" + VID] = NOW.isoformat()
        later = NOW + timedelta(days=40)
        with sa.clock_set(later):
            extra = sa.fact("cve_org", VID, [("Fortinet", "FortiOS")])
            _, second = sa.judge(self.cfg, state, [extra], later, False)
            queue = sa.queue_for({"teams": {}}, second, state["pending"], self.cfg["tiers"])
            self.assertEqual([a["tier"] for a in queue["teams"]], ["act_now"])

    def test_failed_enrichment_retries_and_suppresses_no_other_alert(self):
        state = memory()
        self.cfg["cfg"]["enrichment"] = {"enabled": True, "retry_minutes": 30}
        with sa.clock_set(NOW), patch.object(sa, "http_json", side_effect=OSError("offline")) as get:
            sa.judge(self.cfg, state, [listing("Fortinet", "Multiple Products")], NOW, False)
            self.assertTrue(sa.enrich(self.cfg, state, 2)[1])
            self.assertEqual(sa.enrich(self.cfg, state, 2), ([], []))
            with sa.clock_set(NOW + timedelta(minutes=31)):
                self.assertTrue(sa.enrich(self.cfg, state, 2)[1])
            self.assertEqual(get.call_count, 2)

    def test_unresolved_lookup_is_cached_and_failed_lookups_remain_visible(self):
        state = memory()
        self.cfg["cfg"]["enrichment"] = {"enabled": True, "retry_minutes": 30}
        with sa.clock_set(NOW), patch.object(sa, "http_json", side_effect=OSError("offline")):
            sa.judge(self.cfg, state, [listing("Fortinet", "Multiple Products")], NOW, False)
            self.assertTrue(sa.enrich(self.cfg, state, 2)[1])
        state["seen"]["verify|" + VID] = NOW.isoformat()
        with sa.clock_set(NOW + timedelta(minutes=10)), patch.dict(sa.SOURCES, {}, clear=True):
            _, errors = sa.collect(self.cfg, 2, days_ago(14), False, state)
            self.assertTrue(any("cve_org" in e for e in errors))
        later = NOW + timedelta(hours=1)
        response = {"cveMetadata": {"cveId": VID}, "containers": {"cna": {
            "affected": [{"vendor": "Fortinet", "product": "FortiMail"}]}}}
        with sa.clock_set(later), patch.object(sa, "http_json", return_value=response):
            rows, errors = sa.enrich(self.cfg, state, 2)
            self.assertFalse(errors)
            self.assertFalse(sa.judge(self.cfg, state, rows, later, False)[1])
        with sa.clock_set(later + timedelta(hours=1)), patch.object(sa, "http_json") as get:
            self.assertEqual(sa.enrich(self.cfg, state, 2), ([], []))
            get.assert_not_called()

    def test_configuration_contract_for_new_fields(self):
        here = Path(__file__).parent
        def schema(name):
            return json.loads((SCHEMAS/(name+".schema.json")).read_text(encoding="utf8"))
        for name in ["stack", "products"]:
            self.assertIn("possible", schema(name)["$defs"]["product"]["properties"])
        rules = schema("rules")
        self.assertIn("evidence_groups", rules["properties"])
        self.assertEqual(set(rules["$defs"]["rule"]["properties"]["scope"]["enum"]), {"confirmed","uncertain"})
        stack = schema("stack")["properties"]
        for key in ("health_minutes", "history_path", "available_from", "enrichment", "poll_minutes"):
            self.assertIn(key, stack)
        self.assertIn("refresh_minutes", stack["enrichment"]["properties"])
        feeds = stack["sources"]["additionalProperties"]["properties"]
        self.assertEqual(set(feeds["type"]["enum"]), {"rss", "html", "json", "text", "cisa", "cvrf",
                                                     "catalog", "euvd", "github_advisories", "cve_changes", "csaf",
                                                     "kev_backup", "epss_csv"})
        for key in ("id_pattern", "score_pattern", "match_description"):
            self.assertIn(key, feeds)
        with self.assertRaises(sa.ConfigError):
            sa.check_settings({"enrichment": {"refresh_minutes": 0}})

    def test_correlated_catalogs_count_once(self):
        rows = [listing("WordPress", "Core", name) for name in ("cisa-kev", "euvd", "previdian")]
        f = sa.judge(self.cfg, memory(), rows, NOW, False)[0][VID]
        self.assertEqual(f["exploited_source_count"], 1)
        self.assertEqual(len(f["exploited_sources"]), 3)

    def corroboration(self):
        """One catalog is a lead. A trusted catalog, or a second origin, confirms it."""
        recent = lambda field: T(field, "within_days", 14)
        cfg = {**conf([{"name": "lead", "tier": "watch", "when": recent("exploited_first_at")},
                       {"name": "confirmed", "tier": "act_now", "when": recent("exploited_confirmed_at")}]), "cfg": {}}
        cfg["evidence_groups"] = {"previdian": "cisa-kev", "euvd": "cisa-kev"}
        cfg["confirming_sources"] = ["cisa-kev"]
        state = memory()

        def report(source, day):
            with sa.clock_set(NOW + timedelta(days=day)):
                row = listing("Acme", "Widget", source, sa.clock())
                findings, alerts = sa.judge(cfg, state, [row], sa.clock(), False)
                state["seen"].update({sa.alert_key(a): sa.clock().isoformat() for a in alerts})
                confirmed = findings[VID]["exploited_confirmed_at"]
                self.confirmed_on = confirmed and (confirmed - NOW).days
                return [a["tier"] for a in alerts]
        self.policy = cfg
        return report

    def test_single_catalog_is_a_lead_until_a_trusted_catalog_lists_it_even_much_later(self):
        report = self.corroboration()
        self.assertEqual(report("previdian", 0), ["watch"])
        self.assertEqual(report("euvd", 1), [], "a related catalog is not a second opinion")
        self.assertIsNone(self.confirmed_on)
        self.assertEqual(report("cisa-kev", 40), ["act_now"])
        self.assertEqual(self.confirmed_on, 40)
        self.assertEqual(report("shadowserver", 90), [], "further listings of a confirmed flaw are not news")
        self.assertEqual(self.confirmed_on, 40)

    def test_second_independent_catalog_confirms_a_lead(self):
        report = self.corroboration()
        self.assertEqual(report("previdian", 0), ["watch"])
        self.assertEqual(report("shadowserver", 40), ["act_now"])
        self.assertEqual(self.confirmed_on, 40)

    def assessed(self, stamp):
        """A record read for the first time, whose assessment carries an older date."""
        return sa.fact("cve_records", VID, [("Acme", "Widget")], exploited_sources=["cisa-ssvc"], exploited_at=stamp)

    def follow(self, *steps):
        """Feed (day, row) pairs to one memory. Returns the tiers sent on each day."""
        state, sent = memory(), []
        for day, row in steps:
            with sa.clock_set(NOW + timedelta(days=day)):
                alerts = sa.judge(self.policy, state, [row], sa.clock(), False)[1]
                state["seen"].update({sa.alert_key(a): sa.clock().isoformat() for a in alerts})
                sent.append([a["tier"] for a in alerts])
        return sent

    def test_confirmation_read_late_with_an_old_date_still_escalates_a_lead_that_was_sent(self):
        self.corroboration()
        self.policy["confirming_sources"] = ["cisa-kev", "cisa-ssvc"]
        lead, old = listing("Acme", "Widget", "shadowserver"), self.assessed(days_ago(20))
        self.assertEqual(self.follow((0, lead), (3, old), (4, listing("Acme", "Widget", "cisa-kev"))),
                         [["watch"], ["act_now"], []])

    def test_late_confirmation_escalates_a_lead_still_waiting_for_delivery(self):
        self.corroboration()
        self.policy["confirming_sources"] = ["cisa-ssvc"]
        state = memory()
        lead = sa.judge(self.policy, state, [listing("Acme", "Widget", "shadowserver")], NOW, False)[1]
        state["pending"] = {"teams": lead}
        with sa.clock_set(NOW + timedelta(days=3)):
            alerts = sa.judge(self.policy, state, [self.assessed(days_ago(20))], sa.clock(), False)[1]
        self.assertEqual([a["tier"] for a in alerts], ["act_now"])

    def test_old_confirmation_of_a_flaw_never_sent_is_not_news(self):
        self.corroboration()
        self.policy["confirming_sources"] = ["cisa-kev", "cisa-ssvc"]
        lead = listing("Acme", "Widget", "shadowserver", days_ago(400))
        self.assertEqual(self.follow((0, sa.fact("other", VID, [])), (0, lead), (3, self.assessed(days_ago(300))))[-1], [])

    def test_trusting_another_catalog_does_not_date_old_leads_today(self):
        self.corroboration()
        state = memory()
        for day, trusted, expected in ((0, ["cisa-kev"], ["watch"]), (60, ["cisa-kev", "shadowserver"], [])):
            self.policy["confirming_sources"] = trusted
            with self.subTest(day=day), sa.clock_set(NOW + timedelta(days=day)):
                alerts = sa.judge(self.policy, state, [listing("Acme", "Widget", "shadowserver")], sa.clock(), False)[1]
                state["seen"].update({sa.alert_key(a): sa.clock().isoformat() for a in alerts})
                self.assertEqual([a["tier"] for a in alerts], expected)

    def sequence(self, *steps):
        """Feed (day read, catalog, date it gives) to one memory, where previdian can repeat shadowserver."""
        self.corroboration()
        self.policy["repeated_listings"] = {"previdian": "shadowserver"}
        return self.follow(*((day, listing("Acme", "Widget", source, claim)) for day, source, claim in steps))

    def test_same_day_listing_without_a_time_is_a_copy_whichever_is_read_first_or_how_late(self):
        reported = NOW.replace(hour=9, minute=30)
        original, copy = ("shadowserver", reported), ("previdian", reported.replace(hour=0, minute=0, second=0, microsecond=0))
        self.assertEqual(self.sequence((0, *original), (3, *copy)), [["watch"], []])
        self.assertEqual(self.sequence((0, *copy), (0, *original)), [["watch"], []])
        self.assertEqual(self.sequence((0, *original), (0, *copy), (5, "cisa-kev", NOW + timedelta(days=5)))[-1], ["act_now"])

    def test_listing_with_its_own_time_or_day_is_a_second_report(self):
        reported = NOW.replace(hour=9, minute=30)
        midnight = reported.replace(hour=0, minute=0, second=0, microsecond=0)
        for name, claim in (("own time", reported.replace(hour=7)), ("day before", midnight - timedelta(days=1)),
                            ("undated", None)):
            with self.subTest(name):
                self.assertEqual(self.sequence((0, "shadowserver", reported), (0, "previdian", claim)), [["watch"], ["act_now"]])

    def test_repeated_listings_must_map_names_to_names(self):
        rules = sa.read_object(FIXTURES / "rules.json")
        with tempfile.TemporaryDirectory() as folder:
            stack = Path(folder) / "stack.json"
            stack.write_text(json.dumps({"products": [{"name": "Widget", "match": T("product", "==", "Widget")}]}))
            for value in (["previdian"], {"previdian": ""}, {"previdian": ["shadowserver"]}, {"previdian": "previdian"}):
                (Path(folder) / "rules.json").write_text(json.dumps({**rules, "repeated_listings": value}))
                with self.subTest(value=value), self.assertRaisesRegex(sa.ConfigError, "repeated_listings"):
                    sa.load_config(stack)
            (Path(folder) / "rules.json").write_text(json.dumps({**rules, "repeated_listings": {"previdian": "shadowserver"}}))
            self.assertEqual(sa.load_config(stack)["repeated_listings"], {"previdian": "shadowserver"})

    def test_confirming_source_names_ignore_case(self):
        report = self.corroboration()
        self.policy["confirming_sources"] = ["CISA-KEV"]
        self.assertEqual(report("cisa-kev", 0), ["act_now"])

    def test_trusted_catalog_confirms_alone(self):
        self.assertEqual(self.corroboration()("cisa-kev", 0), ["act_now"])

    def test_new_catalog_does_not_make_a_long_confirmed_flaw_look_new(self):
        report = self.corroboration()
        self.assertEqual(report("cisa-kev", -400), ["act_now"])
        self.assertEqual(report("shadowserver", 0), [])

    def test_undated_listing_counts_from_the_first_known_date(self):
        rows = [listing("Acme", "Widget", "previdian"), listing("Acme", "Widget", "shadowserver", None)]
        cfg = conf([{"name": "confirmed", "tier": "act_now", "when": T("exploited_confirmed_at", "within_days", 14)}])
        findings = sa.combine(rows)
        self.assertEqual([a["tier"] for a in sa.apply_rules(findings, cfg)], ["act_now"])
        self.assertEqual(findings[VID]["exploited_confirmed_at"], NOW)

    def test_check_names_confirming_sources_that_nothing_is_known_to_supply(self):
        rules = sa.read_object(FIXTURES / "rules.json")
        with tempfile.TemporaryDirectory() as folder:
            stack = Path(folder) / "stack.json"
            stack.write_text(json.dumps({"products": [{"name": "Widget", "match": T("product", "==", "Widget")}],
                                         "sources": {"direct": {"type": "cisa", "url": "https://example.test/kev.json"}},
                                         "delivery": {"timeline_labels": {"direct": "CISA"}}}))
            (Path(folder) / "rules.json").write_text(json.dumps(
                {**rules, "confirming_sources": ["cisa_kev", "CISA-KEV", "previdian", "direct"]}))
            warned = [w for w in sa.load_config(stack)["warnings"] if "confirming_sources" in w]
        self.assertEqual(len(warned), 2, warned)
        self.assertIn("'cisa_kev'", warned[0])
        self.assertIn("'direct'", warned[1], "a source is not the catalog it reads")

    def test_confirming_sources_must_be_a_list_of_names(self):
        rules = sa.read_object(FIXTURES / "rules.json")
        with tempfile.TemporaryDirectory() as folder:
            stack = Path(folder) / "stack.json"
            stack.write_text(json.dumps({"products": [{"name": "Widget", "match": T("product", "==", "Widget")}]}))
            for value in ("cisa-kev", [""], [1], {}):
                (Path(folder) / "rules.json").write_text(json.dumps({**rules, "confirming_sources": value}))
                with self.subTest(value=value), self.assertRaisesRegex(sa.ConfigError, "confirming_sources must be a list"):
                    sa.load_config(stack)
            (Path(folder) / "rules.json").write_text(json.dumps({**rules, "confirming_sources": ["cisa-kev"]}))
            self.assertEqual(sa.load_config(stack)["confirming_sources"], ["cisa-kev"])

    def test_optional_advisory_replay_only_credits_publication_within_window(self):
        cfg = self.cfg
        opts = {"url":"https://example.test","products":[
            {"pattern":"^WordPress SQL injection", "vendor":"WordPress", "product":"Core"}]}
        xml = f"""<rss><channel><item><title>WordPress SQL injection and RCE</title>
        <description>{VID}</description><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>"""
        extra = sa.advisory_facts("zero_wire", opts, xml, days_ago(3))
        self.assertEqual(bt.with_advisories({}, {}, extra, cfg, days_ago(7), days_ago(1)), {})
        self.assertEqual(bt.with_advisories({}, {}, extra, cfg, days_ago(7), NOW)[VID][0]["tier"], "patch_soon")

    def test_alternative_evidence_excludes_correlated_origins(self):
        primary = listing("WordPress", "Core")
        secondary = listing("WordPress", "Core", "previdian")
        eligible = [{"cve": VID, "advised": NOW}]
        feed = {"exclude_group":"cisa-kev", "compare_tier":"act_now"}
        self.assertEqual(bt.alternative_counts(feed, eligible, [primary, secondary], self.cfg, days_ago(14), NOW),
                         (0, 0, 1))
        secondary = listing("WordPress", "Core", "independent")
        self.assertEqual(bt.alternative_counts(feed, eligible, [primary, secondary], self.cfg, days_ago(14), NOW),
                         (1, 0, 0))

    def test_benchmark_fails_late_and_false_positive(self):
        cases = [{"id": VID, "expected": "act_now", "date": NOW.date().isoformat(), "set": "validation"},
                 {"id": "other", "expected": None, "date": NOW.date().isoformat(), "set": "validation"}]
        sent = {k: [{"tier": "act_now", "when": NOW + timedelta(days=1)}] for k in (VID, "other")}
        lines, failed = bt.benchmark(cases, sent, self.cfg["tiers"], days_ago(10), NOW + timedelta(days=2))
        self.assertEqual(failed, 2)
        self.assertIn("0/2", " ".join(lines))

    def test_late_catalog_import_is_not_credited_as_early(self):
        self.cfg["cfg"]["available_from"] = {"late": NOW.isoformat()}
        row = listing("WordPress", "WordPress", "late", days_ago(70))
        sent = bt.alerts_over_time(sa.combine([row])[VID], self.cfg, days_ago(90), NOW)
        self.assertEqual(sent, [])

    def test_evidence_with_no_action_date_does_not_get_exploitation_credit(self):
        one = listing("Fortinet", "Multiple Products")
        one["exploited_since"] = {}
        self.assertFalse(bt.alerts_over_time(sa.combine([one])[VID], self.cfg, days_ago(365), NOW))

    def test_vendor_id_becomes_cve_without_repeating_same_priority(self):
        opts = {"url": "https://example.org", "id_pattern": r"FG-IR-\d+-\d+",
                "score_pattern": r"Score: ([0-9.]+)", "match_description": True,
                "products": [{"pattern": "FortiOS", "vendor": "Fortinet", "product": "FortiOS"}]}
        def feed(extra):
            xml = f"""<rss><channel><item><title>Update</title><guid>https://example.org/FG-IR-26-1</guid>
            <description>Score: 9.8 in FortiOS {extra}</description><pubDate>{NOW.isoformat()}</pubDate>
            </item></channel></rss>"""
            return sa.advisory_facts("vendor", opts, xml, days_ago(1))
        state = memory()
        first = sa.judge(self.cfg, state, feed(""), NOW, False)[1]
        self.assertEqual([(a["id"], a["tier"]) for a in first], [("FG-IR-26-1", "patch_soon")])
        state["seen"]["patch_soon|FG-IR-26-1"] = NOW.isoformat()
        self.assertEqual(sa.judge(self.cfg, state, feed(VID), NOW, False)[1], [])
        _, alerts = sa.judge(self.cfg, state, [listing("Fortinet", "FortiOS")], NOW, False)
        self.assertEqual([a["id"] for a in alerts], [VID])
        self.assertEqual(len(feed(VID + " CVE-2026-2222")), 2)

    def test_vendor_rating_is_local_to_the_matching_bulletin(self):
        cfg = shipped(["Cisco AnyConnect / Secure Client"])
        opts = {"url":"https://example.test","products":[
            {"pattern":"Cisco Secure Client","vendor":"Cisco","product":"Cisco Secure Client"}]}
        def make(title, rating):
            xml = f"""<rss><channel><item><title>{title}</title>
            <description>{VID} {'x'*500} Security Impact Rating: {rating}</description>
            <pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>"""
            return sa.advisory_facts("cisco_advisories", opts, xml, days_ago(1))
        with sa.clock_set(NOW):
            low = make("Cisco Secure Client update", "Medium")
            self.assertFalse(sa.apply_rules(sa.combine(low + make("Cisco Router", "High")), cfg))
            alerts = sa.apply_rules(sa.combine(make("Cisco Secure Client update", "High")), cfg)
            self.assertEqual([a["tier"] for a in alerts], ["patch_soon"])

    def test_cisa_direct_and_mirror_are_one_listing(self):
        raw = {"vulnerabilities": [{"cveID": VID, "dateAdded": NOW.date().isoformat(),
                 "vendorProject": "WordPress", "product": "Core", "vulnerabilityName": "Example"}]}
        with patch.object(sa, "http_json", return_value=raw):
            rows = sa.src_cisa({"url": "https://example.org"}, [], days_ago(14), 5)
        f = sa.combine(rows + [listing("WordPress", "Core")])[VID]
        self.assertEqual(f["exploited_sources"], ["cisa-kev"])

    def test_poll_period_runs_from_start_instead_of_slow_response(self):
        state = memory()
        self.cfg["cfg"]["poll_minutes"] = {"example": 15}
        def slow(*args):
            return [listing("WordPress", "Core")]
        with patch.dict(sa.SOURCES, {"example": slow}, clear=True):
            with sa.clock_set(NOW):
                sa.collect(self.cfg, 2, days_ago(14), False, state)
            state["coverage"]["example"]["success"] = (NOW + timedelta(minutes=2)).isoformat()
            with sa.clock_set(NOW + timedelta(minutes=15)):
                self.assertTrue(sa.collect(self.cfg, 2, days_ago(14), False, state)[0])

    def test_watcher_checks_for_channels_and_resumes_after_a_failed_cycle(self):
        with patch.object(sa, "active_channels", return_value={}), patch.object(sa, "alert_run") as run:
            self.assertNotEqual(sa.main([str(FIXTURES / "stack.json"), "--watch"]), 0)
            run.assert_not_called()
        with patch.object(sa, "main", side_effect=[1, 0]) as run, \
                patch.object(sa.time, "sleep", side_effect=[None, KeyboardInterrupt]) as wait:
            self.assertEqual(sa.watch(["stack.json"], 15), 0)
            self.assertEqual(run.call_count, 2)
            self.assertGreater(wait.call_args.args[0], 890)

    def test_watch_retries_an_unexpected_failure_without_printing_exception_data(self):
        import io
        from contextlib import redirect_stderr
        output = io.StringIO()
        outcomes = iter([RuntimeError("private details"), 2])
        def cycle(argv, *, on_complete):
            outcome = next(outcomes)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        with patch.object(sa, "main", cycle), patch.object(sa.time, "sleep") as pause, \
                patch.object(sa.time, "monotonic", side_effect=[0, 10, 60]), redirect_stderr(output):
            self.assertEqual(sa.watch([], 1), 2)
        self.assertEqual([call.args[0] for call in pause.call_args_list], [50])
        self.assertRegex(output.getvalue(), r"RuntimeError.*test_coverage\.py:cycle:\d+")
        self.assertNotIn("private details", output.getvalue())

    def test_scheduling_and_recovery(self):
        state = memory()
        self.cfg["cfg"]["poll_minutes"] = {"example": 30}
        with patch.dict(sa.SOURCES, {"example": lambda *a: [listing("WordPress", "Core")]}, clear=True):
            with sa.clock_set(NOW):
                self.assertEqual(len(sa.collect(self.cfg, 2, days_ago(14), False, state)[0]), 1)
            with sa.clock_set(NOW + timedelta(minutes=10)):
                self.assertEqual(sa.collect(self.cfg, 2, days_ago(14), False, state)[0], [])
            with sa.clock_set(NOW + timedelta(minutes=30)):
                self.assertEqual(len(sa.collect(self.cfg, 2, days_ago(14), False, state)[0]), 1)

    def polled_at(self, reader, minutes, interval=120):
        """Run a cycle at each minute offset; return the offsets at which the source was actually read."""
        state, calls = memory(), []
        self.cfg["cfg"]["poll_minutes"] = {"example": interval}
        def read(opts, *args):
            calls.append(self.minute)
            return reader(opts, len(calls))
        with patch.dict(sa.SOURCES, {"example": read}, clear=True):
            for self.minute in minutes:
                with sa.clock_set(NOW + timedelta(minutes=self.minute)):
                    sa.collect(self.cfg, 2, days_ago(14), False, state)
        return calls

    def test_failing_source_is_retried_at_once_then_with_a_growing_delay(self):
        def down(opts, attempt):
            raise OSError("unreachable")
        # Next cycle, then 5, 10, 20, 40 and 80 minutes after the previous attempt, then the 120-minute interval.
        cycles = [0, 15, 18, 20, 25, 30, 45, 50, 85, 90, 165, 170, 285, 290]
        self.assertEqual(self.polled_at(down, cycles), [0, 15, 20, 30, 50, 90, 170, 290])

    def test_retry_delay_never_exceeds_the_normal_interval(self):
        def down(opts, attempt):
            raise OSError("unreachable")
        self.assertEqual(self.polled_at(down, range(0, 100, 15), interval=15), [0, 15, 30, 45, 60, 75, 90])

    def test_retry_delay_is_measured_from_the_start_of_a_slow_failing_read(self):
        def slow(opts, attempt):
            sa._decision_clock.set(sa.clock() + timedelta(seconds=10))    # the read takes ten seconds to fail
            raise OSError("timed out")
        self.assertEqual(self.polled_at(slow, range(0, 100, 15), interval=15), [0, 15, 30, 45, 60, 75, 90])

    def test_source_waiting_for_a_retry_is_still_reported_until_it_recovers_or_is_disabled(self):
        state, healthy = memory(), []
        self.cfg["cfg"]["poll_minutes"] = {"example": 120}
        def read(opts, *args):
            if not healthy:
                raise OSError("unreachable")
            return [listing("WordPress", "Core")]
        def problems(minute):
            with sa.clock_set(NOW + timedelta(minutes=minute)):
                return sa.collect(self.cfg, 2, days_ago(14), False, state)[1]
        with patch.dict(sa.SOURCES, {"example": read}, clear=True):
            self.assertEqual(problems(0), ["example: OSError: unreachable"])
            self.assertEqual(problems(15), ["example: OSError: unreachable"])
            waiting = problems(18)                       # not read in this cycle: the retry is not due
            self.assertEqual(len(waiting), 1)
            self.assertTrue(waiting[0].startswith("example: "), waiting)
            self.assertIn("OSError: unreachable", waiting[0])
            self.assertIn("retry", waiting[0])
            self.cfg["cfg"].setdefault("sources", {})["example"] = {"enabled": False}
            self.assertEqual(problems(19), [], "a disabled source has nothing left to report")
            self.cfg["cfg"]["sources"]["example"] = {"enabled": True}
            healthy.append(True)
            self.assertEqual(problems(20), [])
            self.assertEqual(problems(21), [], "a recovered source is not reported again")

    def test_partial_source_that_advances_its_checkpoint_is_read_every_cycle(self):
        def draining(opts, attempt):
            opts["_coverage"].setdefault("example", {})["cursor"] = f"position {attempt}"
            raise sa.PartialSourceError("backlog remains", [])
        self.assertEqual(self.polled_at(draining, [0, 15, 16, 17, 18, 19]), [0, 15, 16, 17, 18, 19])

    def test_partial_source_whose_checkpoint_only_changes_order_is_backed_off(self):
        def stuck(opts, attempt):
            waiting = {"CVE-2026-1": "x", "CVE-2026-2": "y"}
            if attempt % 2:
                waiting = dict(reversed(waiting.items()))
            opts["_coverage"].setdefault("example", {})["pending"] = waiting
            raise sa.PartialSourceError("nothing could be read", [])
        self.assertEqual(self.polled_at(stuck, [0, 15, 16, 17, 18, 19, 20]), [0, 15, 20])

    def test_recovery_restores_the_interval_and_a_new_failure_starts_over(self):
        def flaky(opts, attempt):
            if attempt in (1, 2, 3, 5):
                raise OSError("unreachable")
            return [listing("WordPress", "Core")]
        # Fails at 0, 15, 20; recovers at 30; not due again until 150; fails there; retried in the next cycle.
        cycles = [0, 15, 20, 30, 45, 140, 150, 151, 152]
        self.assertEqual(self.polled_at(flaky, cycles), [0, 15, 20, 30, 150, 151])

    def test_waiting_source_is_reported_with_the_first_batch_of_a_cycle(self):
        """Alerts leave batch by batch, so a known problem must be on record before the first one goes."""
        state = memory()
        state["coverage"]["example"] = {"retry_from": NOW.isoformat(), "attempted": NOW.isoformat(),
                                        "failures": 4, "problem": "OSError: unreachable"}
        self.cfg["cfg"]["poll_minutes"] = {"example": 120}
        def one_at_a_time(jobs, read, keep_alive):
            names = list(jobs)
            for name in names:
                yield {name: read(name)}, name == names[-1]
        ok = lambda *a: [listing("WordPress", "Core")]
        with patch.dict(sa.SOURCES, {"first": ok, "example": ok, "last": ok}, clear=True), \
                patch.object(sa.source_poll, "batches", one_at_a_time), \
                sa.clock_set(NOW + timedelta(minutes=15)):
            cycle = [(sources, errors, final) for _, errors, sources, final
                     in sa.polling_batches(self.cfg, 2, days_ago(14), False, state, lambda: None)]
        waiting = ["example: OSError: unreachable (not read this cycle; retry pending)"]
        self.assertEqual(cycle, [(["first"], waiting, False), (["last"], [], True)])


class History(unittest.TestCase):
    def test_end_to_end_keeps_observations_and_retry_history(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config = {**conf([{"name":"test","tier":"watch","when":T("cvss",">=",9)}]),
                      "base": root, "state_path": root/"state.json", "log_path": root/"alerts.jsonl",
                      "cfg": {"history_path":"observations.db"}}
            row = sa.fact("feed", VID, [("Acme", "Widget")], published=days_ago(1), cvss=9.7)
            with patch.dict(sa.SOURCES, {"feed": lambda *a: [row]}, clear=True), \
                    patch.dict(sa.SENDERS, {"teams": lambda *a: None}):
                with patch.dict(sa.SENDERS, {"teams": unittest.mock.Mock(side_effect=OSError())}):
                    self.assertEqual(sa.alert_run(config, {"teams": {}}, 15, 1), 1)
                self.assertEqual(sa.alert_run(config, {"teams": {}}, 15, 1), 0)
                self.assertEqual(sa.alert_run(config, {"teams": {}}, 15, 1), 0)
                replayed = bt.replay_observed(root/"observations.db", config)
            self.assertEqual([a["tier"] for a in replayed[VID]], ["watch"])
            self.assertTrue((root/"observations.db").exists())
            db = sqlite3.connect(root/"observations.db")
            try:
                self.assertEqual(db.execute("select count(*) from observations").fetchone()[0], 1)
                self.assertEqual(db.execute("select count(*) from alerts").fetchone()[0], 1)
                self.assertEqual(db.execute("select status from deliveries order by rowid").fetchall(),
                                 [("failed",), ("accepted",)])
                self.assertEqual(db.execute("select count(*) from source_runs").fetchone()[0], 3)
            finally:
                db.close()
            self.assertEqual(sa.health(config), 0)
            with sa.clock_set(NOW + timedelta(days=2)):
                self.assertEqual(sa.health(config), 1)
