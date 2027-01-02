"""Ways a hold, a range or the version list could hide an alert, repeat one or say something untrue."""
import contextlib
import io
import json
import unittest
from datetime import timedelta
from unittest import mock

import csaf_reader
import setpoint as sa
import version_claims as vc
from .test_rules import NOW, TIERS, T, days_ago
from .test_versions import ID, GADGET, RULES, VersionRuns, WIDGET, claims, flaw

CLEARED = T("stack.version_status", "==", "not_affected")
EARLY = {"name": "newly exploited", "tier": "act_now", "when": T("exploited_first_at", "within_days", 7)}


def day(n):
    return NOW + timedelta(days=n)


def kev(when=NOW, name="kev", **over):
    return flaw(exploited_sources=[name], exploited_at=when, listing_complete=True, **over)


def cve(product="Widget", default="unaffected", versions=()):
    return vc.from_cve([{"vendor": "Acme", "product": product, "defaultStatus": default, "versions": list(versions)}])


class Case(VersionRuns):
    def rules(self, rules, *entries):
        (self.dir / "rules.json").write_text(json.dumps({"tiers": TIERS, "rules": rules, "ignore": [
            {"name": f"{mode} {n}", "mode": mode, "when": when} for n, (mode, when) in enumerate(entries)]}), encoding="utf-8")

    def alerts(self):
        path = self.dir / "alerts.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def levels(self):
        return [(a["tier"], sorted(a["stack"])) for a in self.alerts()]


class Releasing(Case):
    def test_a_held_alert_survives_evidence_that_later_moves_the_dates(self):
        self.rules([EARLY], ("hold", CLEARED))
        self.facts = [kev()]
        self.go(at=NOW)
        self.assertEqual(self.held()["tier"], "act_now")
        self.facts.append(kev(days_ago(30), "second", made=[]))
        self.go(at=day(1))
        self.facts = []
        self.versions("8.3.38", "8.3.12", checked=day(5))
        self.go(at=day(5))
        self.assertEqual(self.levels(), [("act_now", ["Widget"])])
        self.assertIn("An installed version is affected", self.alerts()[0]["versions"][0])
        self.go(at=day(6))
        self.assertEqual(len(self.alerts()), 1)

    def test_a_held_alert_is_dropped_when_its_rule_or_product_match_is_gone(self):
        for name, change in {
            "rule removed": lambda: self.rules([{**EARLY, "name": "another rule"}]),
            "issue ignored": lambda: self.rules([EARLY], ("ignore", T("id", "==", ID))),
        }.items():
            with self.subTest(name):
                self.setUp()
                self.rules([EARLY], ("hold", CLEARED))
                self.facts = [kev()]
                self.go(at=NOW)
                self.facts = [kev(days_ago(30), "second", made=[])]
                self.go(at=day(1))
                self.facts = []
                change()
                self.go(at=day(20))
                self.assertEqual(self.ids(), [])

    def test_removing_a_hold_sends_the_urgent_alert_although_a_lesser_rule_still_fires(self):
        rules = [EARLY, {"name": "critical", "tier": "patch_soon", "when": T("cvss", ">=", 9)}]
        self.rules(rules, ("hold", CLEARED))
        self.facts = [kev()]
        for n in range(18):
            self.go(at=day(n))
        self.rules(rules)
        self.go(at=day(18))
        self.assertEqual(self.levels(), [("act_now", ["Widget"])])

    def test_a_partial_hold_keeps_the_urgent_alert_and_sends_the_lesser_one_once(self):
        rules = [{"name": "critical", "tier": "act_now", "when": T("cvss", ">=", 9)},
                 {"name": "high", "tier": "patch_soon", "when": T("cvss", ">=", 7)}]
        self.rules(rules, ("hold", {"all": [CLEARED, T("cvss", ">=", 9)]}))
        self.facts = [flaw(), {**flaw(made=[]), "listing_complete": True, "cvss": 7.5}]
        for hour in range(5):
            self.go(at=NOW + timedelta(hours=hour))
        self.assertEqual(self.levels(), [("patch_soon", ["Widget"])])
        self.assertNotIn("no longer certain", str(self.alerts()[0]["why"]))
        self.assertNotIn("ended", self.held())
        self.facts = []
        self.versions("8.3.12", checked=day(1))
        self.go(at=day(1))
        self.assertEqual(self.levels()[1:], [("act_now", ["Widget"])])

    def test_narrowing_a_hold_sends_the_alert_it_no_longer_covers(self):
        rules = [{"name": "critical", "tier": "act_now", "when": T("cvss", ">=", 9)},
                 {"name": "high", "tier": "patch_soon", "when": {"all": [T("cvss", ">=", 7), T("published", "within_days", 3)]}}]
        self.rules(rules, ("hold", CLEARED))
        self.facts = [flaw(), {**flaw(made=[]), "listing_complete": True, "cvss": 7.5}]
        self.go(at=NOW)
        self.assertEqual(self.ids(), [])
        self.facts = []
        self.rules(rules, ("hold", {"all": [CLEARED, T("cvss", ">=", 9)]}))
        for n in (9, 10, 11):
            self.go(at=day(n))
        self.assertEqual(self.levels(), [("patch_soon", ["Widget"])])
        self.assertEqual(self.held()["tier"], "act_now")

    def test_a_hold_is_not_displaced_when_two_identifiers_become_one(self):
        kept, ended = {"tier": "act_now"}, {"tier": "act_now", "ended": NOW.isoformat()}
        state = {"seen": {}, "held": {"GHSA-X": {"Widget": kept}, ID: {"Widget": ended}}, "evidence": {}, "aliases": {}}
        with mock.patch.object(sa.issue_identity, "official_aliases", return_value={"GHSA-X": ID}):
            sa.reconcile_ids(state, [])
        self.assertEqual(state["held"], {ID: {"Widget": kept}})

    def two_products(self):
        both = claims() + claims(product="Gadget")
        self.facts = [flaw(products=("Widget", "Gadget"), made=both)]
        self.rules([{"name": "widget", "tier": "act_now", "when": {"all": [T("cvss", ">=", 9), T("stack.name", "==", "Widget")]}},
                    {"name": "critical", "tier": "patch_soon", "when": T("cvss", ">=", 9)}], ("hold", CLEARED))
        self.lists(Widget="8.3.38", Gadget="8.3.38")
        self.go(at=NOW)
        self.assertEqual(self.ids(), [])

    def lists(self, when=NOW, **versions):
        (self.dir / "installed.local.json").write_text(json.dumps({"products": {name: {
            "labels": [name], "versions": [version], "complete": True, "checked": (when - timedelta(days=1)).date().isoformat()}
            for name, version in versions.items()}}), encoding="utf-8")

    def test_products_released_together_make_one_alert_at_the_most_urgent_level(self):
        self.two_products()
        self.lists(day(1), Widget="8.3.12", Gadget="8.3.12")
        self.facts = []
        self.go(at=day(1))
        self.assertEqual(self.levels(), [("act_now", ["Gadget", "Widget"])])

    def test_products_released_one_after_the_other_page_separately(self):
        self.rules(RULES, ("hold", CLEARED))
        self.facts = [flaw(products=("Widget", "Gadget"), made=claims() + claims(product="Gadget"))]
        self.lists(Widget="8.3.38", Gadget="8.3.38")
        self.go(at=NOW)
        self.facts = []
        self.lists(day(1), Widget="8.3.12", Gadget="8.3.38")
        self.go(at=day(1))
        self.lists(day(2), Widget="8.3.12", Gadget="8.3.12")
        self.go(at=day(2))
        self.assertEqual(self.levels(), [("patch_soon", ["Widget"]), ("patch_soon", ["Gadget"])])
        keys = []
        with mock.patch.object(sa, "post_json", lambda url, payload, *a, **k: keys.append(payload["deduplication_key"])):
            for alert in self.alerts():
                sa.send_incident_io({"url": "u", "token": "t"}, [alert], [], TIERS, 15, 1)
        self.assertEqual(len(set(keys)), 2, "incident.io drops a page whose key it has seen")

    def test_a_hold_in_the_first_run_keeps_an_alert_that_run_would_have_sent(self):
        tiers = {**TIERS, "patch_soon": {**TIERS["patch_soon"], "first_run": "record"}}
        rule = {**RULES[1], "send_on_first_run": True}
        (self.dir / "rules.json").write_text(json.dumps({"tiers": tiers, "rules": [rule], "ignore": [
            {"name": "h", "mode": "hold", "when": CLEARED}]}), encoding="utf-8")
        self.state.unlink()
        (self.dir / "history.sqlite3").unlink()
        self.go(at=NOW)
        self.assertEqual(self.ids(), [])
        self.facts = []
        self.versions("8.3.12", checked=day(1))
        self.go(at=day(1))
        self.assertEqual(self.ids(), [ID])

    def test_a_hold_outlives_its_source_being_switched_off(self):
        self.go(at=NOW)
        self.assertNotIn("ended", self.held())
        self.assertEqual(self.held()["tier"], "patch_soon")
        self.facts = []
        conf = sa.load_config(self.dir / "stack.json")
        for status, sent in (("8.3.38", []), ("8.3.12", [ID])):
            self.versions(status, checked=day(1))
            state = sa.load_state(self.state)
            with sa.clock_set(day(1)), contextlib.redirect_stdout(io.StringIO()):
                sa.load_versions(conf, state)
                _, new = sa.judge(conf, state, [], day(1), False, subscriptions={"other": {}})
            self.assertEqual([a["id"] for a in new], sent, status)

    def test_a_withdrawn_match_is_not_sent(self):
        self.go(at=NOW)
        self.facts = [{**flaw(products=("Other",), made=[])}]
        self.versions("8.3.12", checked=day(1))
        self.go(at=day(1))
        self.assertEqual(self.ids(), [])

    def test_every_level_is_remembered_when_every_level_is_sent(self):
        rules = [{"name": "now", "tier": "act_now", "when": T("cvss", ">=", 9)},
                 {"name": "soon", "tier": "patch_soon", "when": {"all": [T("cvss", ">=", 7), T("stack.name", "==", "Widget")]}}]
        (self.dir / "rules.json").write_text(json.dumps({"tiers": TIERS, "rules": rules, "escalate_only": False, "ignore": [
            {"name": "h", "mode": "hold", "when": CLEARED}]}), encoding="utf-8")
        self.facts = [flaw(products=("Gadget",), made=[])]
        self.go(at=NOW)
        self.facts = [flaw(products=("Gadget", "Widget"))]
        self.go(at=NOW + timedelta(hours=1))
        self.assertEqual(self.levels(), [("act_now", ["Gadget"])])
        self.assertEqual((self.held()["tier"], self.held()["alert"]["tier"]), ("patch_soon", "patch_soon"))
        self.facts = []
        self.versions("8.3.12", checked=day(1))
        self.go(at=day(1))
        self.assertEqual(self.levels()[1:], [("patch_soon", ["Widget"])])

    def test_a_hold_on_an_uncertain_match_is_released_too(self):
        unsure = {"name": "Widget", "match": T("product", "==", "Widget"), "possible": T("title", "contains", "Flaw")}
        self.configure(products=[unsure])
        rules = [{"name": "maybe", "tier": "watch", "scope": "uncertain", "when": T("cvss", ">=", 9)}]
        self.rules(rules, ("hold", T("cvss", ">=", 9)))
        self.facts = [{**flaw(made=[]), "pairs": []}]
        self.go(at=NOW)
        self.assertEqual(self.held()["tier"], "watch")
        self.facts = []
        self.rules(rules)
        self.go(at=day(1))
        self.assertEqual(self.levels(), [("watch", ["Widget"])])
        self.assertNotIn("installed version looked", self.alerts()[0]["why"][0])

    def test_another_hold_on_part_of_the_evidence_does_not_keep_the_alert(self):
        low = ("hold", T("cvss", "<", 5))
        self.rules([EARLY], ("hold", CLEARED), low)
        self.facts = [kev(), {**kev(name="other", made=[]), "cvss": 3.0}]
        self.go(at=NOW)
        self.assertEqual(self.held()["tier"], "act_now")
        self.facts = [kev(days_ago(30), "second", made=[])]
        self.go(at=day(1))
        self.facts = []
        self.versions("8.3.12", checked=day(5))
        self.go(at=day(5))
        self.assertEqual(self.levels(), [("act_now", ["Widget"])])

    def test_a_renamed_hold_entry_or_another_full_hold_keeps_holding(self):
        part = {"all": [CLEARED, T("cvss", ">=", 9)]}
        for name, first, entries in (
                ("renamed", part, (("ignore", T("id", "==", "X")), ("hold", part))),
                ("replaced", CLEARED, (("hold", T("id", "==", "X")), ("hold", T("id", "==", ID))))):
            with self.subTest(name):
                self.setUp()
                self.rules([{**EARLY, "when": {"all": [EARLY["when"], T("cvss", ">=", 9)]}}], ("hold", first))
                self.facts = [kev(), {**kev(name="other", made=[]), "cvss": 3.0}]
                self.go(at=NOW)
                self.assertEqual(self.held()["tier"], "act_now")
                self.facts = [kev(days_ago(30), "second", made=[])]      # the rule no longer fires by itself
                self.go(at=day(1))
                self.facts = []
                self.rules([{**EARLY, "when": {"all": [EARLY["when"], T("cvss", ">=", 9)]}}], *entries)
                self.go(at=day(2))
                self.assertEqual(self.ids(), [])
                self.assertNotIn("ended", self.held())

    def test_a_released_alert_says_why_it_was_held_and_released(self):
        self.go(at=NOW)
        self.facts = []
        self.mode(None)
        self.go(at=day(1))
        why = self.alerts()[0]["why"][0]
        self.assertIn("'not our version', which no longer covers it", why)
        self.assertNotIn("no longer certain", why)

    def test_a_released_hold_stays_listed_for_the_review_period(self):
        self.go(at=NOW)
        self.facts = []
        for n, listed in ((100, True), (101, True), (185, True), (192, False)):
            self.versions("8.3.12", checked=day(n))
            self.go(at=day(n))
            self.assertEqual(bool(self.held()), listed, n)
        self.assertEqual(self.ids(), [ID])

    def test_open_holds_outlive_the_cleanup(self):
        self.go(at=NOW)
        self.facts = [flaw("CVE-2026-1002", published=day(200))]
        self.versions("8.3.38", checked=day(200))
        self.go(at=day(200))
        self.assertNotIn("ended", self.held())
        self.assertEqual(self.held()["tier"], "patch_soon")
        self.facts = []
        self.versions("8.3.12", checked=day(201))
        self.go(at=day(201))
        self.assertIn(ID, self.ids())


class ExpiredLists(Case):
    def test_an_expired_list_never_holds_a_newly_exploited_flaw(self):
        self.go(at=NOW)
        self.assertEqual(self.held()["tier"], "patch_soon")
        self.facts = [flaw(exploited_sources=["kev"], exploited_at=day(33))]
        self.go(at=day(33))
        self.go(at=day(34))
        self.assertEqual(self.levels(), [("act_now", ["Widget"])])

    def test_the_end_of_vendor_support_alone_reopens_nothing(self):
        self.configure(products=[{**WIDGET, "support_ends": {"8.2": "2026-12-20"}}, GADGET])
        self.versions("8.2.40", valid_days=366)
        self.go(at=NOW)
        for n in (6, 8, 9):                                 # the source still repeats the flaw
            self.go(at=day(n))
        self.facts = []
        self.go(at=day(10))
        self.assertEqual(self.ids(), [])
        self.assertNotIn("ended", self.held())
        self.facts = [flaw("CVE-2026-1002", published=day(10))]
        self.go(at=day(10))
        self.assertEqual(self.ids(), ["CVE-2026-1002"], "a new flaw is judged by today's support")


    def test_support_is_judged_on_the_day_of_the_run_after_an_outage(self):
        self.configure(products=[{**WIDGET, "support_ends": {"8.2": "2026-12-14"}}, GADGET])
        self.versions("8.2.40", valid_days=366)
        self.facts = [flaw(published=day(8))]
        self.go(at=day(9))
        self.assertEqual(self.ids(), [ID])
        self.assertEqual(self.saved()["held"], {}, "it was never held")


class AskingAgain(Case):
    def setUp(self):
        super().setUp()
        self.configure(version_lookup={"enabled": True})
        self.facts = [flaw(made=[], exploited_sources=["kev"], exploited_at=NOW)]
        self.answers = {"nvd": self.nvd("5.3.12"), "cve": {"containers": {"cna": {}}}}

    def nvd(self, fixed, low="5.0.0"):
        return {"vulnerabilities": [{"cve": {"vulnStatus": "Analyzed", "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "versionStartIncluding": low,
             "versionEndExcluding": fixed}]}]}]}}]}

    def record(self, low="8.3.0", fixed="8.3.41"):
        return {"containers": {"cna": {"affected": [{"vendor": "Acme", "product": "Widget", "versions": [
            {"version": low, "lessThan": fixed, "status": "affected"}]}]}}}

    def go(self, *argv, at=None):
        def get(url, timeout, **kwargs):
            self.requests.append(url)
            result = self.answers["nvd" if "nvd" in url else "cve"]
            if isinstance(result, Exception):
                raise result
            return result
        with mock.patch.object(sa, "http_json", get):
            return super().go(*argv, at=at)

    def test_a_proof_that_its_publisher_takes_back_no_longer_holds(self):
        self.go(at=NOW)
        self.facts = []
        self.versions("8.3.38", checked=day(1))
        self.answers["nvd"] = {"vulnerabilities": [{"cve": {"vulnStatus": "Undergoing Analysis"}}]}
        self.go(at=day(2))
        self.assertEqual(self.ids(), [ID])

    def test_nvd_alone_cannot_clear_a_flaw_when_cve_org_did_not_answer(self):
        self.answers["cve"] = OSError("timed out")
        self.assertEqual(self.go(at=NOW), 1)
        self.assertEqual(self.ids(), [ID])
        self.assertIn("cve_org_versions", self.output)
        self.assertIn("cve_org_versions", self.saved()["source_errors"]["names"])

    def test_cve_org_is_asked_when_the_stored_record_has_no_ranges(self):
        self.answers["cve"] = self.record()
        self.facts.append({**sa.fact("cve_publications", ID, [("Acme", "Widget")], "t"), "document_scoped": False})
        self.go(at=NOW)
        self.assertEqual(self.ids(), [ID])
        self.assertTrue(any("nvd" not in url for url in self.requests))

    def test_a_hold_that_rests_on_a_looked_up_range_is_checked_again_each_day(self):
        self.go(at=NOW)
        self.assertEqual((self.ids(), self.held()["tier"]), ([], "act_now"))
        self.facts = []
        asked = len(self.requests)
        self.go(at=NOW + timedelta(hours=2))
        self.assertEqual(len(self.requests), asked, "not in every cycle")
        self.versions("8.3.38", checked=day(1))
        self.answers["nvd"] = OSError("down")
        self.assertEqual(self.go(at=day(2)), 1, "a hold that cannot be checked is reported")
        self.assertEqual(self.ids(), [])
        asked, runs = len(self.requests), self.saved()["heartbeat"]["runs"]
        self.answers["nvd"] = self.nvd("8.3.41")
        self.go(at=day(2) + timedelta(minutes=30))
        self.assertEqual(len(self.requests), asked, "a failing service is not asked in every cycle")
        self.go(at=day(2) + timedelta(hours=2))
        self.assertEqual(self.ids(), [ID])
        self.assertEqual(self.saved()["heartbeat"]["runs"], runs + 2, "checking holds is part of the same run")
        asked = len(self.requests)
        self.go(at=day(5))
        self.assertEqual(len(self.requests), asked, "nothing is held any more")


class Files(Case):
    def test_a_date_beyond_the_calendar_only_makes_the_product_unknown(self):
        path = self.dir / "installed.local.json"
        text = path.read_text(encoding="utf-8").replace(days_ago(1).date().isoformat(), "9999-12-31")
        path.write_text(text, encoding="utf-8")
        self.facts = [flaw(), flaw("CVE-2026-1002", products=("Gadget",), made=[])]
        self.assertEqual(self.go(at=NOW), 0)
        self.assertEqual(sorted(self.ids()), [ID, "CVE-2026-1002"])
        self.assertEqual(self.go("--check", at=NOW), 0)
        self.assertIn("Widget: not used", self.output)

    def test_local_commands_work_before_the_first_run_and_name_an_unreadable_list(self):
        self.state.unlink()
        self.assertEqual(self.go("--held"), 0)
        self.assertIn("No alert has been held back", self.output)
        (self.dir / "installed.local.json").write_text("{", encoding="utf-8")
        self.go("--check", at=NOW)
        self.assertIn("installed.local.json cannot be read", self.output)
        self.assertNotIn("none listed", self.output)


class Ranges(unittest.TestCase):
    def status(self, made, version):
        return vc.compare(made, [(version, True)])[0]

    def test_a_product_affected_by_default_is_described_by_its_exceptions(self):
        kernel = cve("Linux", "affected", [
            {"version": "2.6.26", "status": "affected"}, {"version": "0", "lessThan": "2.6.26", "status": "unaffected"},
            {"version": "5.15.172", "lessThanOrEqual": "5.15.*", "status": "unaffected"}])
        self.assertEqual(vc.describe(kernel), "all versions except < 2.6.26, 5.15.172 to <= 5.15.*")
        commits = vc.from_cve([{"vendor": "Linux", "product": "Linux", "defaultStatus": "unaffected", "versions": [
            {"version": "c0efd232", "lessThan": "95edf13a", "status": "affected", "versionType": "git"}]}])
        self.assertEqual(vc.describe(commits + kernel), "all versions except < 2.6.26, 5.15.172 to <= 5.15.*")
        self.assertEqual(vc.describe(cve(default="affected")), "all versions")
        listed = cve(default="affected", versions=[{"version": "8.3.0", "lessThan": "8.3.38", "status": "affected"}])
        self.assertEqual(vc.describe(listed), "8.3.0 to < 8.3.38, any version not listed")
        many = cve(default="affected", versions=[{"version": f"{n}.1.5", "lessThanOrEqual": f"{n}.1.*", "status": "unaffected"}
                                                 for n in range(20)])
        self.assertEqual(vc.describe(many), "all versions except 20 listed ranges")
        unread = cve(default="affected", versions=[{"version": "spring", "lessThan": "summer", "status": "unaffected"}])
        self.assertEqual(vc.describe(unread), "all versions except some not readable here")

    def test_a_cve_range_that_starts_at_its_own_last_version_means_that_version_and_earlier(self):
        # CVE-2024-40711 as published
        made = cve("Backup", versions=[{"version": "12.1.2", "status": "affected", "lessThanOrEqual": "12.1.2"}])
        for version, expected in (("12.1.1", "affected"), ("12.1.2", "affected"), ("12.2.0", "not_affected")):
            self.assertEqual(self.status(made, version), expected, version)
        self.assertEqual(vc.describe(made), "<= 12.1.2")

    def test_affected_by_default_without_any_range_covers_every_version(self):
        narrow = vc.from_expressions("Acme", "Widget", ["< 8.3.37"])
        for versions in ({}, {"versions": []}, {"versions": 5}):
            made = vc.from_cve([{"vendor": "Acme", "product": "Widget", "defaultStatus": "affected", **versions}])
            self.assertNotEqual(self.status(made + narrow, "8.3.38"), "not_affected", versions)
        odd = vc.from_cve([{"vendor": "Acme", "product": "Widget", "defaultStatus": ["affected"], "versions": [
            {"version": "8.3.0", "lessThan": "8.3.38", "status": "affected"}]}])
        self.assertEqual(self.status(odd, "8.3.12"), "affected", "an unusable default does not lose the ranges")

    def rows(self, *ranges):
        row, = sa.php_facts([{"ghsa_id": "GHSA-1", "updated_at": NOW.isoformat(), "vulnerabilities": [
            {"package": {"name": name}, "vulnerable_version_range": text} for name, text in ranges]}],
            days_ago(1), ("PHP Group", "PHP"))
        return row["version_claims"]

    def test_one_repository_row_per_branch_covers_only_its_own_branch(self):
        # GHSA rows of CVE-2026-109619 as published
        made = self.rows(*(("php-src", "< " + v) for v in ("8.2.35", "8.3.36", "8.4.27", "8.5.12")))
        for version, expected in (("8.2.34", "affected"), ("7.4.33", "affected"), ("8.2.35", "not_affected"),
                                  ("8.3.35", "affected"), ("8.3.36", "not_affected"), ("8.4.26", "affected"),
                                  ("8.5.0", "affected"), ("8.5.12", "not_affected"), ("8.6.0", "unknown")):
            self.assertEqual(self.status(made, version), expected, version)

    def test_repository_rows_that_do_not_list_branches_keep_their_full_range(self):
        self.assertEqual(self.status(self.rows(("a", "< 8.5.12")), "8.3.36"), "affected")
        self.assertEqual(self.status(self.rows(("a", "< 8.3.36"), ("b", "< 8.5.12")), "8.3.36"), "affected",
                         "another package without branches still covers every earlier version")
        self.assertEqual(self.status(self.rows(("a", "< 8.0"), ("a", "< 9.0")), "8.5.1"), "affected")
        mixed = self.rows(("a", "> 8.1.11, < 8.1.28"), ("a", "< 8.2.18"))
        self.assertEqual([self.status(mixed, v) for v in ("8.1.27", "8.1.28", "8.2.17")],
                         ["affected", "not_affected", "affected"])
        gap = self.rows(("a", "< 8.3.36"), ("a", "< 8.5.12"))
        self.assertEqual(self.status(gap, "8.4.1"), "unknown", "no row names this branch")


    def test_an_end_of_the_affected_range_is_no_fix(self):
        for made in (vc.from_expressions("Acme", "Widget", ["<= 8.3.37"]), vc.from_expressions("Acme", "Widget", [], ["> 8.3.38"])):
            self.assertEqual(self.status(made, "8.3.38"), "unknown")
        self.assertEqual(self.status(vc.from_expressions("Acme", "Widget", [], [">= 8.3.38"]), "8.3.38"), "not_affected")

    def test_the_text_names_the_product_the_publisher_means(self):
        row = flaw(made=claims(product="Widget Ingress Controller"), products=("Widget Ingress Controller",))
        conf = {"products": [WIDGET], "rules": RULES, "tiers": TIERS, "escalate_only": True}
        with sa.clock_set(NOW):
            alert, = sa.apply_rules(sa.combine([sa.restore_record(json.loads(json.dumps(row, default=str)))]), conf)
        self.assertEqual(alert["versions"], ["Affected Widget Ingress Controller versions: 8.3.0 to < 8.3.38"])


class Csaf(Case):
    def document(self, status, branches=(">=7.6.0|<=7.6.7",), extra=()):
        return {"document": {"title": "t", "tracking": {"initial_release_date": NOW.isoformat(),
                                                        "current_release_date": NOW.isoformat()}},
                "product_tree": {"branches": [{"category": "vendor", "name": "Fortinet", "branches": [
                    {"category": "product_name", "name": "FortiOS", "branches": [
                        *({"category": "product_version_range", "name": "FortiOS/" + v,
                           "product": {"product_id": "FortiOS " + v}} for v in branches), *extra]}]}]},
                "vulnerabilities": [{"cve": ID, "product_status": status,
                                     "scores": [{"products": ["FortiOS >=7.6.0|<=7.6.7"], "cvss_v3": {"baseScore": 9.8}}]}]}

    def read(self, doc):
        try:
            return csaf_reader.observations(doc, "https://example.org/1", "feed", sa.fact, sa.PartialSourceError), False
        except sa.PartialSourceError as exc:
            return exc.facts, True

    def test_a_malformed_entry_never_drops_the_flaw(self):
        affected = {"known_affected": ["FortiOS >=7.6.0|<=7.6.7"]}
        nameless = {"category": "product_version_range", "name": None, "product": {"product_id": "x"}}
        for name, doc in {
            "null list": self.document({**affected, "fixed": None}),
            "number for a list": self.document({**affected, "known_not_affected": 7}),
            "not a product ID": self.document({**affected, "fixed": [None, {"a": 1}]}),
            "branch without a name": self.document(affected, extra=[nameless]),
            "branch without a name key": self.document(affected, extra=[
                {"category": "product_version_range", "product": {"product_id": "x"}}]),
            "branch outside any vendor": self.document(affected),
            "product without a usable name": self.document(affected, extra=[
                {"category": "product_name", "name": ["x"], "branches": [
                    {"category": "product_version", "name": "1.2.3", "product": {"product_id": "y"}}]}]),
        }.items():
            with self.subTest(name):
                if name == "branch outside any vendor":
                    doc["product_tree"]["branches"].append({"category": "product_version", "name": "1", "product": []})
                facts, _ = self.read(doc)
                self.assertEqual([row["cvss"] for row in facts if row["pairs"]], [9.8])
                self.assertNotEqual(vc.compare(facts[0]["version_claims"], [("9.0.0", True)])[0], "not_affected")

    def test_first_and_last_affected_leave_the_versions_between_in_doubt(self):
        narrow = vc.from_cve([{"vendor": "Fortinet", "product": "FortiOS", "defaultStatus": "unaffected", "versions": [
            {"version": "7.6.0", "lessThan": "7.6.3", "status": "affected"}]}])
        facts, _ = self.read(self.document({"first_affected": ["a"], "last_affected": ["b"]}, extra=[
            {"category": "product_version", "name": v, "product": {"product_id": ref}} for ref, v in (("a", "7.6.0"), ("b", "7.6.7"))]))
        made = [claim for row in facts for claim in row.get("version_claims", ())]
        self.assertEqual(vc.compare(narrow + made, [("7.6.5", True)])[0], "unknown")
        self.assertEqual(vc.compare(made, [("7.6.7", True)])[0], "affected")

    def test_an_investigation_does_not_start_the_clock_of_an_issue(self):
        rule = {"name": "new here", "tier": "act_now", "when": T("first_seen_at", "within_days", 7)}
        self.configure(products=[{"name": "FortiOS", "match": T("product", "==", "FortiOS")}])
        self.rules([rule])
        for n, status in (*((n, "under_investigation") for n in range(0, 20, 4)), (20, "known_affected")):
            self.facts, _ = self.read(self.document({status: ["FortiOS >=7.6.0|<=7.6.7"]}))
            self.go(at=day(n))
        self.assertEqual(self.ids(), [ID])

    def test_versions_the_vendor_still_investigates_are_in_doubt(self):
        other = vc.from_cve([{"vendor": "Fortinet", "product": "FortiOS", "defaultStatus": "unaffected", "versions": [
            {"version": "7.6.0", "lessThanOrEqual": "7.6.7", "status": "affected"}]}])
        self.assertEqual(vc.compare(other, [("7.4.9", True)])[0], "not_affected")
        branches = (">=7.6.0|<=7.6.7", "7.4 all versions")
        affected = ["FortiOS >=7.6.0|<=7.6.7"]
        for name, status in {
            "beside affected": {"known_affected": affected, "under_investigation": ["FortiOS 7.4 all versions"]},
            "only status": {"under_investigation": ["FortiOS 7.4 all versions"]},
            "affected but not in the tree": {"known_affected": [*affected, "FortiOS-7.4.9"]},
            "affected and unknown": {"known_affected": [*affected, "CSAFPID-77"]},
        }.items():
            with self.subTest(name):
                facts, _ = self.read(self.document(status, branches))
                made = [claim for row in facts for claim in row.get("version_claims", ())]
                self.assertNotEqual(vc.compare(other + made, [("7.4.9", True)])[0], "not_affected")
                self.assertEqual(name == "only status", not any(row["pairs"] for row in facts), "no new product match")

    def test_a_document_that_only_investigates_ends_the_hold_and_its_own_earlier_match(self):
        fortios = {"name": "FortiOS", "match": T("product", "==", "FortiOS"), "support_ends": {"7.4": "2027-12-31"}}
        self.configure(products=[fortios])
        (self.dir / "installed.local.json").write_text(json.dumps({"products": {"FortiOS": {
            "labels": ["FortiOS"], "versions": ["7.4.9"], "complete": True, "checked": "2026-12-12"}}}), encoding="utf-8")
        made = vc.from_cve([{"vendor": "Fortinet", "product": "FortiOS", "defaultStatus": "unaffected", "versions": [
            {"version": "7.6.0", "lessThanOrEqual": "7.6.7", "status": "affected"}]}])
        first = {**sa.fact("feed", ID, [("Fortinet", "FortiOS")], "t", cvss=9.8, published=days_ago(1),
                           link="https://example.org/2"), "version_claims": made, "document_scoped": True}
        self.facts = [first]
        self.go(at=NOW)
        self.assertEqual(self.ids(), [])
        facts, _ = self.read(self.document({"under_investigation": ["FortiOS >=7.6.0|<=7.6.7"]}))
        self.facts = facts
        self.go(at=NOW + timedelta(hours=1))
        self.assertEqual(self.ids(), [ID])

        self.facts = [{**row, "id": "CVE-2026-1003"} for row in facts]
        for hours in (2, 3):
            self.assertEqual(self.go(at=NOW + timedelta(hours=hours)), 0, "doubt about an unknown issue is stored and read back")
        self.assertEqual(self.ids(), [ID])

        alone = {row["id"]: row for row in facts}
        state = {"_inputs": []}
        affected, _ = self.read(self.document({"known_affected": ["FortiOS >=7.6.0|<=7.6.7"]}))
        list(sa.remember_evidence(state, affected, NOW, None))
        rows = list(sa.remember_evidence(state, list(alone.values()), day(1), None))
        self.assertEqual([row["pairs"] for row in rows], [[]], "the earlier product match is withdrawn")


if __name__ == "__main__":
    unittest.main()
