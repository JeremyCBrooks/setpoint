#!/usr/bin/env python3
"""Tests for the back-test tool.  Run:  python -m unittest test_backtest -v

The back test is only useful if its dates and its replay of history are right, so these tests pin down:
when an alert would first have fired, what "hidden" evidence really hides, how advisory dates are read,
and when cached source data may be reused.
"""
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import backtest as bt
import setpoint as sa
from .test_rules import NOW, T, TIERS, WIDGET, days_ago

NEWLY_LISTED = {"name": "Exploited", "tier": "act_now", "when": {"all": [
    T("exploited", "==", True), T("exploited_listed_at", "within_days", 14)]}}
CRITICAL_NEW = {"name": "Critical", "tier": "patch_soon", "when": {"all": [
    T("cvss", ">=", 9), T("published", "within_days", 14)]}}


def conf(*rules):
    return {"rules": list(rules), "products": [WIDGET], "tiers": TIERS, "escalate_only": True, "ignores": []}


def flaw(published=None, cvss=None, **since):
    """A combined finding for an Acme Widget flaw. since: catalog name -> days ago it began listing the flaw."""
    facts = [sa.fact("euvd", "CVE-2026-1", [("Acme", "Widget Server")], "t", published=published, cvss=cvss)]
    for name, age in since.items():
        when = days_ago(age)
        facts.append(sa.fact("circl_kev", "CVE-2026-1", [("Acme", "Widget Server")], exploited_sources=[name],
                             exploited_at=when, exploited_since={name: when}))
    return sa.combine(facts)["CVE-2026-1"]


def age(when):
    return round((NOW - when).total_seconds() / 86400)


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


class FirstAlert(unittest.TestCase):
    """Replay: starting `start` days ago with nothing remembered, when would the rules first have alerted?"""

    def first(self, finding, *rules, start=365):
        hit = bt.first_alert(finding, conf(*rules), days_ago(start))
        return hit and (age(hit["when"]), hit["rule"], hit["tier"], hit["product"])

    def test_alert_fires_when_a_catalog_lists_it_not_today(self):
        # Listed 100 days ago. Judged from today the 14-day test fails; judged on the day, it passes.
        self.assertEqual(self.first(flaw(cisa=100), NEWLY_LISTED), (100, "Exploited", "act_now", "Widget"))

    def test_a_listing_before_the_window_does_not_count_but_a_later_one_does(self):
        # Another catalog listed it three years ago, before this system existed. CISA added it 100 days ago.
        self.assertEqual(self.first(flaw(other=1100, cisa=100), NEWLY_LISTED), (100, "Exploited", "act_now", "Widget"))

    def test_old_listing_only_never_alerts_inside_the_window(self):
        self.assertIsNone(self.first(flaw(other=1100), NEWLY_LISTED))

    def test_something_already_alert_worthy_on_day_one_fires_on_day_one(self):
        # Listed 5 days before the system started: the first run's backlog picks it up.
        self.assertEqual(self.first(flaw(cisa=370), NEWLY_LISTED, start=365)[0], 365)

    def test_disclosure_rule_fires_at_publication_before_any_exploitation(self):
        f = flaw(published=days_ago(50), cvss=9.8, cisa=10)
        self.assertEqual(self.first(f, NEWLY_LISTED, CRITICAL_NEW), (50, "Critical", "patch_soon", "Widget"))

    def test_facts_from_publication_are_not_known_before_publication(self):
        # Exploited 30 days ago, published (with its score) only 5 days ago: on day 30 the score does not exist yet.
        f = flaw(published=days_ago(5), cvss=9.8, cisa=30)
        self.assertEqual(self.first(f, CRITICAL_NEW, NEWLY_LISTED), (30, "Exploited", "act_now", "Widget"))
        self.assertEqual(self.first(f, CRITICAL_NEW), (5, "Critical", "patch_soon", "Widget"))

    def test_most_urgent_tier_wins_when_two_rules_fire_together(self):
        f = flaw(published=days_ago(20), cvss=9.8, cisa=20)
        self.assertEqual(self.first(f, CRITICAL_NEW, NEWLY_LISTED)[1:3], ("Exploited", "act_now"))

    def test_flaw_outside_the_stack_or_ignored_never_alerts(self):
        other = sa.combine([sa.fact("c", "CVE-2026-2", [("Else", "Thing")], exploited_sources=["cisa"],
                                    exploited_at=days_ago(3), exploited_since={"cisa": days_ago(3)})])["CVE-2026-2"]
        self.assertIsNone(bt.first_alert(other, conf(NEWLY_LISTED), days_ago(365)))
        ignoring = {**conf(NEWLY_LISTED), "ignores": [{"name": "x", "when": T("id", "==", "CVE-2026-1")}]}
        self.assertIsNone(bt.first_alert(flaw(cisa=3), ignoring, days_ago(365)))

    def test_replay_leaves_the_engine_clock_as_it_found_it(self):
        bt.first_alert(flaw(cisa=100), conf(NEWLY_LISTED), days_ago(365))
        self.assertEqual(sa.clock(), NOW)


class EveryAlert(unittest.TestCase):
    """The replay must count every alert a real run would send, including a later escalation."""

    def replay(self, finding, *rules, escalate_only=True):
        c = {**conf(*rules), "escalate_only": escalate_only}
        return [(age(a["when"]), a["tier"]) for a in bt.alerts_over_time(finding, c, days_ago(365))]

    def test_disclosure_then_exploitation_gives_two_alerts(self):
        f = flaw(published=days_ago(100), cvss=9.8, cisa=60)
        self.assertEqual(self.replay(f, CRITICAL_NEW, NEWLY_LISTED), [(100, "patch_soon"), (60, "act_now")])

    def test_a_less_urgent_rule_firing_later_is_not_a_second_alert(self):
        f = flaw(published=days_ago(60), cvss=9.8, cisa=100)
        self.assertEqual(self.replay(f, CRITICAL_NEW, NEWLY_LISTED), [(100, "act_now")])
        self.assertEqual(self.replay(f, CRITICAL_NEW, NEWLY_LISTED, escalate_only=False), [(100, "act_now"), (60, "patch_soon")])

    def test_two_tiers_firing_at_the_same_moment(self):
        f = flaw(published=days_ago(20), cvss=9.8, cisa=20)
        self.assertEqual(self.replay(f, CRITICAL_NEW, NEWLY_LISTED), [(20, "act_now")], "only the most urgent is sent")
        self.assertEqual(self.replay(f, CRITICAL_NEW, NEWLY_LISTED, escalate_only=False), [(20, "act_now"), (20, "patch_soon")],
                         "with one alert per tier, both are sent")

    def test_an_exploitation_advisory_is_compared_with_the_urgent_alert_not_an_earlier_lesser_one(self):
        alerts = bt.alerts_over_time(flaw(published=days_ago(100), cvss=9.8, cisa=60), conf(CRITICAL_NEW, NEWLY_LISTED), days_ago(365))
        self.assertEqual(age(bt.alert_to_compare(alerts, None, TIERS)["when"]), 100)
        self.assertEqual(age(bt.alert_to_compare(alerts, "act_now", TIERS)["when"]), 60)
        only_lesser = bt.alerts_over_time(flaw(published=days_ago(100), cvss=9.8), conf(CRITICAL_NEW, NEWLY_LISTED), days_ago(365))
        self.assertIsNone(bt.alert_to_compare(only_lesser, "act_now", TIERS))


class HoldOut(unittest.TestCase):
    """'Hide CISA' must hide everything CISA contributed, not just its name and dates."""

    def test_a_record_known_only_through_the_hidden_catalog_disappears(self):
        cisa = sa.fact("circl_kev", "CVE-2026-9", [("Acme", "Widget Server")], "CISA's title", cvss=9.8,
                       exploited_sources=["cisa-kev"], exploited_at=days_ago(3), exploited_since={"cisa-kev": days_ago(3)},
                       ransomware=True)
        elsewhere = sa.fact("euvd", "CVE-2026-9", [("Unrelated Vendor", "Gadget")], "d", published=days_ago(3), cvss=9.8)
        kept = bt.hold_out([cisa, elsewhere], {"cisa-kev"})
        found = sa.combine(kept)["CVE-2026-9"]
        self.assertEqual(found["pairs"], [("Unrelated Vendor", "Gadget")], "CISA's product names must not leak through")
        self.assertFalse(found["exploited"] or found["ransomware"])
        self.assertEqual(sa.matched_products(found, [WIDGET]), [])

    def test_a_record_with_other_evidence_keeps_that_evidence_only(self):
        both = sa.fact("circl_kev", "CVE-2026-9", [("Acme", "Widget Server")], exploited_sources=["cisa-kev", "shadowserver"],
                       exploited_at=days_ago(1), exploited_since={"cisa-kev": days_ago(9), "shadowserver": days_ago(2)})
        found = sa.combine(bt.hold_out([both], {"cisa-kev"}))["CVE-2026-9"]
        self.assertEqual(found["exploited_sources"], ["shadowserver"])
        self.assertEqual(age(found["exploited_first_at"]), 2)
        self.assertFalse(found["in_cisa_kev"])

    def test_nothing_is_hidden_when_no_catalog_is_named(self):
        f = sa.fact("circl_kev", "CVE-2026-9", [("Acme", "W")], exploited_sources=["cisa-kev"], exploited_at=days_ago(1))
        self.assertEqual(bt.hold_out([f], set()), [f])


class ReportSaysWhatItLeftOut(unittest.TestCase):
    """A figure from a run with evidence hidden means something different. The report must say so itself."""

    def test_hidden_catalogs_and_the_reasons_are_stated(self):
        text = "\n".join(bt.caveats({"hold_out_evidence": ["cisa-kev", "copycat"],
                                     "notes": ["The flagged count is a floor, not the true figure."]}))
        self.assertIn("cisa-kev", text)
        self.assertIn("copycat", text)
        self.assertIn("The flagged count is a floor, not the true figure.", text)

    def test_a_plain_run_adds_nothing(self):
        self.assertEqual(bt.caveats({}), [])
        self.assertEqual(bt.caveats({"hold_out_evidence": [], "notes": []}), [])


class AdvisoryDates(unittest.TestCase):
    def test_short_month_dates_are_read(self):
        self.assertEqual(bt.feed_date("Dec 9, 2026"), datetime(2026, 12, 9, tzinfo=timezone.utc))
        self.assertEqual(bt.feed_date("Fri, 11 Dec 26 12:00:00 +0000"), datetime(2026, 12, 11, 12, tzinfo=timezone.utc))
        self.assertEqual(bt.feed_date("2026-12-10 22:30:25.0"), datetime(2026, 12, 10, 22, 30, 25, tzinfo=timezone.utc))
        self.assertIsNone(bt.feed_date("not a date"))

    FEED = """<rss><channel><item><title>Widget flaw</title><pubDate>Fri, 20 Nov 2026 00:00:00 GMT</pubDate>
        <description>Updates Nov 20, 2026 : WAF rule released. Nov 1, 2026 : Vendor published the advisory.
        Details CVE-2026-4242 is a flaw in Widget Server.</description></item></channel></rss>"""

    def read(self, **options):
        with mock.patch.object(bt, "fetch", lambda url, timeout=60: self.FEED):
            return bt.read_rss({"url": "http://x", **options}, datetime(2026, 1, 1, tzinfo=timezone.utc))

    def test_an_updated_advisory_is_dated_by_its_first_entry_when_asked(self):
        (when, title, _, cve), = self.read(first_update_date_in_text=True)
        self.assertEqual((when.date().isoformat(), cve), ("2026-11-01", "CVE-2026-4242"))

    def test_without_the_option_the_item_date_is_used(self):
        (when, _, _, _), = self.read()
        self.assertEqual(when.date().isoformat(), "2026-11-20")

    ATOM = """<feed><entry><title>Widget flaw CVE-2026-4242</title><updated>2026-12-10T00:00:00Z</updated>
        <published>2026-11-20T00:00:00Z</published><summary>x</summary></entry>
        <entry><title>No date here CVE-2026-4243</title><summary>x</summary></entry>
        <entry><title>Only updated CVE-2026-4244</title><updated>2026-12-05T00:00:00Z</updated></entry></feed>"""

    def test_publication_date_is_preferred_over_last_update(self):
        with mock.patch.object(bt, "fetch", lambda url, timeout=60: self.ATOM):
            got = {cve: when.date().isoformat() for when, _, _, cve in bt.read_rss({"url": "http://x"}, datetime(2026, 1, 1, tzinfo=timezone.utc))}
        self.assertEqual(got, {"CVE-2026-4242": "2026-11-20", "CVE-2026-4244": "2026-12-05"})

    def test_cve_ids_only_in_html_and_xhtml_links_survive_text_cleanup(self):
        self.FEED = """<feed xmlns="http://www.w3.org/2005/Atom"><entry>
        <title>Vendor advisory</title><updated>2026-12-11T12:00:00Z</updated>
        <summary type="html"><![CDATA[<a href="/cve-2026-12345/">Details</a>]]></summary>
        <content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">
          <a href="/CVE-2026-12346">Details</a><a href="/CVE-2026-12345">Mirror</a>
        </div></content></entry></feed>"""
        self.assertEqual([cve for _, _, _, cve in self.read()], ["CVE-2026-12345", "CVE-2026-12346"])

    def test_lag_is_counted_in_one_time_zone(self):
        advised = bt.feed_date("Wed, 09 Dec 2026 20:00:00 -0500")          # 01:00 UTC on 10 December
        self.assertEqual(bt.lag_days(advised, datetime(2026, 12, 10, 0, 30, tzinfo=timezone.utc)), 0)   # half an hour earlier
        self.assertEqual(bt.lag_days(advised, datetime(2026, 12, 11, 0, 30, tzinfo=timezone.utc)), 1)
        self.assertEqual(bt.lag_days(advised, datetime(2026, 12, 8, 23, 0, tzinfo=timezone.utc)), -2)


class DocumentRevisions(unittest.TestCase):
    """One vendor document read from two monthly files, each with its own revision date."""

    def row(self, updated, score):
        return {**sa.fact("vendor", "CVE-2026-1", [("Acme", "Widget Server")], "t", published=days_ago(60), cvss=score,
                          updated=days_ago(updated), link="https://example.test/CVE-2026-1"), "document_scoped": True}

    def replay(self, *rows):
        return [age(a["when"]) for _, a in bt.replay_records(rows, conf(CRITICAL_NEW), days_ago(365), NOW)]

    def test_oldest_copy_is_dated_by_publication(self):
        self.assertEqual(self.replay(self.row(30, 9.8), self.row(10, 9.8)), [60])

    def test_score_found_only_in_a_later_copy_is_not_known_earlier(self):
        rule = {"name": "Critical", "tier": "patch_soon", "when": T("cvss", ">=", 9)}
        hits = bt.replay_records([self.row(30, 5), self.row(10, 9.8)], conf(rule), days_ago(365), NOW)
        self.assertEqual([age(a["when"]) for _, a in hits], [10])


class CacheReuse(unittest.TestCase):
    """Cached source data may only be reused for a run it actually covers."""

    HAVE = {"days": 365, "vendors": ["Acme", "Cisco", "Microsoft"], "overrides": {"euvd": {"max_pages": 40}},
            "fetched_at": NOW.isoformat()}

    def usable(self, **need):
        ok, why = bt.cache_covers(self.HAVE, {**self.HAVE, **need})
        return ok, why

    def test_a_smaller_run_may_reuse_a_bigger_fetch(self):
        self.assertTrue(self.usable(days=90, vendors=["Acme"])[0])
        self.assertTrue(self.usable()[0])

    def test_a_run_the_cache_does_not_cover_is_refused_with_the_reason(self):
        for need, word in (({"days": 400}, "days"), ({"vendors": ["Acme", "Fortinet"]}, "Fortinet"),
                           ({"overrides": {"euvd": {"max_pages": 10}}}, "overrides")):
            ok, why = self.usable(**need)
            self.assertFalse(ok, need)
            self.assertIn(word, why)

    def test_a_cache_missing_a_needed_vendor_is_refused(self):
        have = {**self.HAVE, "missing_vendors": ["Cisco"]}
        ok, why = bt.cache_covers(have, {**self.HAVE, "vendors": ["Acme", "Cisco"]})
        self.assertFalse(ok)
        self.assertIn("Cisco", why)
        self.assertTrue(bt.cache_covers(have, {**self.HAVE, "vendors": ["Acme"]})[0], "a run that does not need it may proceed")

    def test_an_old_cache_is_refused(self):
        fresh = {**self.HAVE, "fetched_at": (NOW - timedelta(hours=20)).isoformat()}
        stale = {**self.HAVE, "fetched_at": (NOW - timedelta(days=9)).isoformat()}
        self.assertTrue(bt.cache_covers(fresh, {**self.HAVE, "max_age_days": 2}, now=NOW)[0])
        ok, why = bt.cache_covers(stale, {**self.HAVE, "max_age_days": 2}, now=NOW)
        self.assertFalse(ok)
        self.assertIn("9 days", why)

    def test_a_cache_from_before_this_check_existed_is_refused(self):
        ok, why = bt.cache_covers(None, self.HAVE)
        self.assertFalse(ok)
        self.assertIn("--refresh", why)

    def test_a_source_that_failed_outright_stops_the_fetch_from_being_kept(self):
        def broken(*a, **k):
            raise OSError("down")
        good = lambda *a, **k: [sa.fact("x", "CVE-2026-1", [("Acme", "W")])]
        cfg = {"cfg": {"sources": {}}, "products": []}
        with mock.patch.dict(sa.SOURCES, {"good": good, "bad": broken}, clear=True):
            facts, failed, partial = bt.fetch_sources(cfg, {}, days_ago(30), quiet=True)
        self.assertEqual((len(facts), failed, partial), (1, ["bad"], []))
        with self.assertRaises(bt.IncompleteFetch):
            bt.check_complete(failed)

    def test_the_direct_cisa_catalog_is_replayed_like_the_other_sources(self):
        catalog = {"vulnerabilities": [{"cveID": "CVE-2026-1111", "dateAdded": days_ago(5).date().isoformat(),
                                        "vendorProject": "Acme", "product": "Widget"}]}
        sources = {"direct": {"type": "cisa", "url": "https://example.test/kev.json"},
                   "off": {"type": "cisa", "url": "https://example.test/other.json", "enabled": False}}
        cfg = {"cfg": {"sources": sources}, "products": []}
        with mock.patch.dict(sa.SOURCES, {}, clear=True), mock.patch.object(sa, "http_json", return_value=catalog):
            facts, failed, _ = bt.fetch_sources(cfg, {}, days_ago(30), quiet=True)
        self.assertEqual(([(f["sources"], f["exploited_sources"]) for f in facts], failed), ([(["direct"], ["cisa-kev"])], []))

    def test_a_partly_failed_source_is_kept_and_named(self):
        def flaky(*a, **k):
            raise sa.PartialSourceError("page 3 failed", [sa.fact("x", "CVE-2026-1", [("Acme", "W")])])
        with mock.patch.dict(sa.SOURCES, {"flaky": flaky}, clear=True):
            facts, failed, partial = bt.fetch_sources({"cfg": {"sources": {}}, "products": []}, {}, days_ago(30), quiet=True)
        self.assertEqual((len(facts), failed), (1, []))
        self.assertEqual(partial, ["flaky: page 3 failed"])


if __name__ == "__main__":
    unittest.main()
