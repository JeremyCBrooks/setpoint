"""Regression tests for collection, cross-run evidence, delivery and replay."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_rules import WIDGET, T, TIERS, alert, conf, days_ago, NOW
from .test_backtest import NEWLY_LISTED, CRITICAL_NEW

PAIR = [("Acme", "Widget")]
ID = "CVE-2026-1234"


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


class Evidence(unittest.TestCase):
    def test_unchanged_observations_keep_their_first_date_and_corrections_replace_old_scores(self):
        state = {"flaws": {}, "seen": {}, "listings": {}}
        cfg = conf([CRITICAL_NEW])
        for day, score in [(4, 9.9), (2, 9.9), (1, 4)]:
            row = sa.fact("vendor", ID, PAIR, published=days_ago(5), cvss=score)
            with sa.clock_set(days_ago(day)):
                findings, alerts = sa.judge(cfg, state, [row], days_ago(day), False)
            if day == 2:
                self.assertEqual(findings[ID]["records"][0]["observed_at"], days_ago(4))
            self.assertNotIn("observed_at", row)
        self.assertEqual(alerts, [])
        self.assertEqual(findings[ID]["cvss"], 4)

    def test_replay_does_not_invent_dates_when_no_dated_evidence_exists(self):
        row = sa.fact("untimed", ID, PAIR, cvss=10)
        rule = {"name": "critical", "tier": "watch", "when": T("cvss", ">=", 9)}
        self.assertIsNone(bt.first_alert(sa.combine([row])[ID], conf([rule]), days_ago(3)))

    def test_advisory_link_does_not_replace_the_source_of_an_urgent_alert(self):
        row = sa.fact("vendor", ID, PAIR, link="https://example.org/list",
                      exploited_sources=["list"], exploited_at=NOW)
        advisory = sa.fact("bulletin", ID, PAIR, link="https://example.org/rss")
        advisory.update(advised_at=NOW, advisory_source="bulletin")
        one, = sa.apply_rules(sa.combine([row, advisory]), conf([NEWLY_LISTED]))
        self.assertEqual(one["link"], row["link"])

    def test_late_listing_uses_saved_product_and_escalates_after_restart(self):
        cfg = conf([CRITICAL_NEW, NEWLY_LISTED])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "memory"
            state = sa.load_state(path)
            earlier = sa.fact("vendor", ID, PAIR, published=days_ago(25), cvss=9.5)
            with sa.clock_set(days_ago(25)):
                _, first = sa.judge(cfg, state, [earlier], days_ago(25), False)
            self.assertEqual([a["tier"] for a in first], ["patch_soon"])
            state["seen"]["patch_soon|" + ID] = days_ago(25).isoformat()
            sa.write_state_file(path, state)
            later = sa.fact("catalog", ID, [], exploited_sources=["list"], exploited_at=NOW)
            findings, new = sa.judge(cfg, sa.load_state(path), [later], NOW, False)
            self.assertEqual([(a["stack"], a["tier"]) for a in new], [(["Widget"], "act_now")])
            self.assertEqual(findings[ID]["cvss"], 9.5)

    def test_product_match_cannot_borrow_another_sources_vector(self):
        product = {**WIDGET, "match": {"all": [T("cvss", ">=", 8), T("attack_vector", "==", "network")]}}
        low = sa.fact("one", ID, PAIR, cvss=4, vector="AV:N")
        high = sa.fact("two", ID, PAIR, cvss=8, vector="AV:L")
        self.assertEqual(sa.matched_products(sa.combine([low, high])[ID], [product]), [])

    def test_vector_and_score_must_belong_to_one_assessment(self):
        rule = {"name": "remote", "tier": "watch", "when": {"all": [
            T("cvss", ">=", 7.5), T("attack_vector", "==", "network")]}}
        low = sa.fact("one", ID, PAIR, cvss=4, vector="AV:N")
        high = sa.fact("two", ID, PAIR, cvss=8, vector="AV:L")
        self.assertEqual(sa.apply_rules(sa.combine([low, high]), conf([rule])), [])
        remote = sa.fact("three", ID, PAIR, cvss=7.6, vector="AV:N")
        one, = sa.apply_rules(sa.combine([high, remote]), conf([rule]))
        self.assertEqual(one["score"], 7.6)
        self.assertIn("three", one["assessment_sources"])

    def test_known_version_labels_are_filtered_and_uncertain_ones_still_match(self):
        product = {**WIDGET, "installed_versions": ["2022"],
                   "version_pattern": r"Widget Server (\d{4})"}
        def matches(label):
            row = sa.fact("vendor", ID, [("Acme", label)])
            return bool(sa.matched_products(sa.combine([row])[ID], [product]))
        self.assertFalse(matches("Widget Server 2019"))
        self.assertTrue(matches("Widget Server 2022"))
        self.assertTrue(matches("Widget Server 2019 and later"))
        self.assertTrue(matches("Widget Server"))

    def test_local_deployment_excludes_only_explicitly_ruled_out_versions(self):
        product = {**WIDGET, "exclude_products": ["^Widget Server 2019$"]}
        def hits(*names):
            row = sa.fact("vendor", ID, [("Acme", n) for n in names])
            return bool(sa.matched_products(sa.combine([row])[ID], [product]))
        self.assertFalse(hits("Widget Server 2019"))
        self.assertTrue(hits("Widget Server 2019", "Widget Server 2022"))
        self.assertTrue(hits("Widget"))

    def test_replay_waits_for_later_source_and_respects_baseline(self):
        early = sa.fact("first", ID, PAIR, published=days_ago(20), cvss=4.0)
        late = sa.fact("second", ID, PAIR, published=days_ago(11), cvss=9.5)
        cfg = conf([CRITICAL_NEW])
        merged = sa.combine([early, late])[ID]
        self.assertEqual(bt.first_alert(merged, cfg, days_ago(30))["when"], days_ago(11))
        cfg["tiers"] = {**TIERS, "patch_soon": {**TIERS["patch_soon"], "first_run": "record"}}
        self.assertIsNone(bt.first_alert(merged, cfg, days_ago(10)))

    def test_replay_cannot_borrow_later_product(self):
        listed = sa.fact("catalog", ID, [], exploited_sources=["list"], exploited_at=days_ago(12))
        named = sa.fact("vendor", ID, PAIR, published=days_ago(4))
        result = bt.first_alert(sa.combine([listed, named])[ID], conf([NEWLY_LISTED]), days_ago(20))
        self.assertEqual(result["when"], days_ago(4))


class Delivery(unittest.TestCase):
    def test_grouped_reviews_keep_links_and_retry_each_unconfirmed_issue(self):
        schema=json.loads((SCHEMAS/"rules.schema.json").read_text())
        self.assertTrue(schema["$defs"]["tier"]["properties"]["chat_group_size"]["description"])
        tiers={**TIERS,"patch_soon":{**TIERS["patch_soon"],"chat_group_size":4}}
        reviews=[{**alert(1000+i,"patch_soon"),"date":NOW.isoformat()} for i in range(9)]
        other={**alert(2001,"patch_soon"),"date":NOW.isoformat(),"stack":["Other"]}
        for name in ("slack","teams"):
            channel={name:{"url":"mock"}}
            sent,accepted=[],[]
            def post(url, payload, timeout):
                if len(sent)==1:
                    raise OSError("offline")
                sent.append(json.dumps(payload))
            def record(_,chunk,start,stamp):
                if stamp:
                    accepted.extend(a["id"] for a in chunk)
            with mock.patch.object(sa,"post_json",post):
                pending,errors=sa.deliver(channel,reviews+[other,alert(3000)],[],{},tiers,2,1,audit=record)
            self.assertEqual(len(errors),1)
            self.assertEqual(accepted,[alert(3000)["id"]]+[a["id"] for a in reviews[:4]])
            self.assertEqual(pending[name],reviews[4:]+[other])
            with mock.patch.object(sa,"post_json",lambda url,p,t:sent.append(json.dumps(p))):
                self.assertEqual(sa.deliver(channel,[],[],pending,tiers,2,1,audit=record),({},[]))
            self.assertEqual(len(sent),3)
            self.assertEqual(len(set(accepted)),11)
            self.assertIn("Widget flaw",sent[0])
            self.assertIn("Other",sent[-1])
            for a in reviews:
                self.assertEqual(sum(a["link"] in msg and a["id"] in msg for msg in sent),1)

    def test_all_ids_reach_chat_and_only_unconfirmed_batches_retry(self):
        alerts = [alert(n) for n in range(53)]
        for name in ("teams", "slack"):
            messages = []
            def post(url, payload, timeout):
                if len(messages) == 1:
                    raise OSError("offline")
                messages.append(json.dumps(payload))
            channel = {name: {"url": "mock"}}
            with mock.patch.object(sa, "post_json", post):
                pending, failures = sa.deliver(channel, alerts, [], {}, TIERS, 15, 1)
            self.assertEqual(len(failures), 1)
            self.assertEqual(pending[name], alerts[15:])
            with mock.patch.object(sa, "post_json", lambda url, payload, timeout: messages.append(json.dumps(payload))):
                self.assertEqual(sa.deliver(channel, [], [], pending, TIERS, 15, 1), ({}, []))
            self.assertEqual(len(messages), 4)
            for a in alerts:
                self.assertEqual(sum(a["link"] + '"' in msg or a["link"] + "|" in msg or
                                     a["link"] + ")" in msg for msg in messages), 1)


class Collection(unittest.TestCase):
    def test_rss_is_opt_in_and_drives_a_rule_without_a_score(self):
        xml = """<rss><channel><item><title>Acme Widget CVE-2026-1234</title>
        <pubDate>Mon, 01 Jun 2026 12:00:00 GMT</pubDate></item></channel></rss>"""
        rule = {"name": "warning", "tier": "watch", "when": {"all": [
            T("advisory_source", "==", "bulletin"), T("advised_at", "within_days", 3)]}}
        cfg = conf([rule])
        cfg["cfg"] = {"sources": {"bulletin": {"type": "rss", "url": "https://example.org/rss",
                       "products": [{"pattern": "Acme Widget", "vendor": "Acme", "product": "Widget"}]}}}
        with sa.clock_set(sa.parse_dt("2026-06-02")), mock.patch.dict(sa.SOURCES, {}, clear=True), \
                mock.patch.object(sa.feed_io, "read_feed", return_value=xml.encode()):
            rows, errors = sa.collect(cfg, 1, sa.parse_dt("2026-05-30"), False)
            self.assertFalse(errors)
            self.assertEqual([a["id"] for a in sa.apply_rules(sa.combine(rows), cfg)], [ID])

    def test_incomplete_euvd_poll_recovers_from_previous_success(self):
        cfg = {"cfg":{"sources":{"euvd":{"pause_seconds":0}}}, "products":[]}
        state = {"last_run": days_ago(28).isoformat()}
        with mock.patch.dict(sa.SOURCES, {"euvd": sa.src_euvd}, clear=True):
            with mock.patch.object(sa, "http_json", side_effect=OSError("down")), sa.clock_set(days_ago(27)):
                self.assertTrue(sa.collect(cfg, 1, days_ago(41), False, state)[1])
            with mock.patch.object(sa, "http_json", return_value={"items":[]}) as get, sa.clock_set(NOW):
                self.assertFalse(sa.collect(cfg, 1, days_ago(14), False, state)[1])
            self.assertIn("fromUpdatedDate=" + days_ago(28).date().isoformat(), str(get.call_args_list))

    def test_reviewed_labels_override_keywords_in_both_directions(self):
        labels = {"A": True, "B": False}
        self.assertTrue(bt.in_scope("A", False, labels))
        self.assertFalse(bt.in_scope("B", True, labels))
        self.assertTrue(bt.in_scope("C", True, labels))

    def test_empty_rss_envelope_is_reported(self):
        with self.assertRaisesRegex(ValueError, "item"):
            sa.advisory_facts("bulletin", {}, "<rss><channel/></rss>", NOW)

    def test_bad_php_record_preserves_readable_siblings(self):
        row = {"cve_id": ID, "updated_at": NOW.isoformat()}
        with mock.patch.object(sa, "http_json", return_value=[None, row]):
            with self.assertRaises(sa.PartialSourceError) as caught:
                sa.src_php_advisories({}, [], days_ago(2), 1)
        self.assertEqual([f["id"] for f in caught.exception.facts], [ID])

    def test_malformed_success_is_not_a_quiet_source(self):
        for fn in (sa.src_msrc, sa.src_circl_kev, sa.src_euvd, sa.src_php_advisories):
            with self.subTest(fn=fn.__name__), mock.patch.object(sa, "http_json", return_value={"message": "down"}):
                with self.assertRaises((ValueError, sa.PartialSourceError)):
                    fn({"pause_seconds": 0}, [{"euvd_vendor": "Acme"}], NOW, 1)

    def test_recovery_uses_last_success_and_judges_missed_disclosures(self):
        state = {"seen": {}, "flaws": {}, "listings": {}, "last_run": days_ago(25).isoformat()}
        cfg = {**conf([CRITICAL_NEW]), "cfg": {}}
        windows = {}
        def broken(*args):
            raise OSError("offline")
        def good(opts, products, cutoff, timeout):
            windows["good"] = cutoff
            return []
        def recovered(opts, products, cutoff, timeout):
            windows["retry"] = cutoff
            return [sa.fact("retry", ID, PAIR, published=days_ago(20), cvss=9.5)]
        with mock.patch.dict(sa.SOURCES, {"retry": broken, "good": good}, clear=True), sa.clock_set(days_ago(24)):
            sa.collect(cfg, 1, days_ago(38), False, state)
        state["last_run"] = days_ago(1).isoformat()
        with mock.patch.dict(sa.SOURCES, {"retry": recovered, "good": good}, clear=True), sa.clock_set(NOW):
            facts, errors = sa.collect(cfg, 1, days_ago(14), False, state)
            _, alerts = sa.judge(cfg, state, facts, days_ago(1), False)
        self.assertFalse(errors)
        self.assertLessEqual(windows["retry"], days_ago(25))
        self.assertEqual(windows["good"], days_ago(14))
        self.assertEqual([a["id"] for a in alerts], [ID])

    def test_stale_source_reports_problem_and_keeps_data(self):
        cfg = {**conf([CRITICAL_NEW]), "cfg": {"sources": {"feed": {"max_age_days": 5}}}}
        row = sa.fact("feed", ID, PAIR, published=days_ago(8))
        with mock.patch.dict(sa.SOURCES, {"feed": lambda *a: [row]}, clear=True):
            facts, errors = sa.collect(cfg, 1, days_ago(14), False, {})
        self.assertEqual(facts[0]["id"], ID)
        self.assertIn("stale", " ".join(errors))

    def test_advisory_preserves_identity_without_claiming_exploitation(self):
        data = """<rss><channel><item><title>Acme Widget advisory</title>
        <pubDate>Mon, 01 Jun 2026 12:00:00 GMT</pubDate>
        <description>CVE-2026-1234</description><link>https://example.org/advisory</link></item></channel></rss>"""
        opts = {"url": "https://example.org/rss", "products": [
            {"pattern": "Acme Widget", "vendor": "Acme", "product": "Widget"}]}
        row, = sa.advisory_facts("bulletin", opts, data, sa.parse_dt("2026-05-31"))
        self.assertEqual((row["id"], row["pairs"], row["exploited_sources"]), (ID, PAIR, []))
        self.assertEqual(row["link"], "https://example.org/advisory")
        with self.assertRaises(ValueError):
            sa.advisory_facts("bulletin", opts, "<html/>", NOW)
