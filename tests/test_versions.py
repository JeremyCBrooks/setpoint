"""Holding alerts back because of installed versions, from the source to the message, the state and the replay."""
import contextlib
import io
import json
import unittest
from datetime import timedelta
from unittest import mock

import backtest as bt
import csaf_reader
import setpoint as sa
import version_claims as vc
import version_holds
from .test_rules import NOW, TIERS, RunHarness, T, days_ago

ID = "CVE-2026-1001"
FIXED_IN = "8.3.38"
GADGET = {"name": "Gadget", "match": T("product", "==", "Gadget")}
WIDGET = {"name": "Widget", "match": {"all": [T("vendor", "matches", "^acme"), T("product", "matches", "^widget")]},
          "support_ends": {"8.3": "2027-12-31"}}
RULES = [{"name": "exploited", "tier": "act_now", "when": T("exploited", "==", True)},
         {"name": "critical", "tier": "patch_soon", "when": {"all": [
             T("cvss", ">=", 9), T("published", "within_days", 14)]}}]


def claims(fixed=FIXED_IN, product="Widget"):
    return vc.from_cve([{"vendor": "Acme", "product": product, "defaultStatus": "unaffected", "versions": [
        {"version": "8.3.0", "lessThan": fixed, "status": "affected"}]}])


def flaw(vid=ID, products=("Widget",), made=None, published=None, **over):
    row = sa.fact("feed", vid, [("Acme", p) for p in products], "Flaw", cvss=9.8,
                  published=published or days_ago(1), link="https://example.org/" + vid, **over)
    return {**row, "version_claims": claims() if made is None else made} if made != [] else row


class VersionRuns(RunHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.mode("hold")
        self.configure()
        self.versions("8.3.38")
        self.facts = []
        self.assertEqual(self.go(at=NOW - timedelta(hours=1)), 0, "an empty first run takes the baseline")
        self.facts = [flaw()]
        self.requests = []

    def configure(self, **extra):
        super().configure(**{"products": [WIDGET, GADGET], "include_default_sources": True,
                             "version_lookup": {"enabled": False}, "history_path": "history.sqlite3", **extra})

    def mode(self, mode, rules=RULES, **extra):
        entry = {"name": "not our version", "mode": mode, "when": T("stack.version_status", "==", "not_affected")}
        (self.dir / "rules.json").write_text(json.dumps({"tiers": TIERS, "rules": rules, "ignore": [entry] if mode else [],
                                                         **extra}), encoding="utf-8")

    def versions(self, *versions, checked=NOW - timedelta(days=1), **over):
        entry = {"labels": ["Widget"], "versions": list(versions), "complete": True,
                 "checked": checked.date().isoformat(), **over}
        (self.dir / "installed.local.json").write_text(json.dumps({"products": {"Widget": entry}}), encoding="utf-8")

    def ids(self):
        return [vid for _, batch, _ in self.sent for vid in batch]

    def held(self):
        return self.saved()["held"].get(ID, {}).get("Widget", {})


class Holding(VersionRuns):
    def test_a_fixed_version_holds_the_alert_and_keeps_the_proof(self):
        self.assertEqual(self.go(at=NOW), 0)
        self.assertEqual(self.ids(), [])
        self.assertEqual(self.held()["tier"], "patch_soon")
        self.assertEqual(self.go("--held"), 0)
        for text in (ID, "Widget", "HELD", "at or past the fix", "8.3.0 to < 8.3.38"):
            self.assertIn(text, self.output)

    def test_anything_short_of_proof_alerts(self):
        path = self.dir / "installed.local.json"
        cases = {
            "one old server among patched ones": lambda: self.versions("8.3.38", "8.3.37"),
            "not confirmed complete": lambda: self.versions("8.3.38", complete=False),
            "expired": lambda: self.versions("8.3.38", checked=days_ago(31)),
            "checked in the future": lambda: self.versions("8.3.38", checked=NOW + timedelta(days=2)),
            "a branch, not a version": lambda: self.versions("8.3"),
            "unsupported and not listed": lambda: self.versions("7.4.33"),
            "misspelt option": lambda: self.versions("8.3.38", complet=True),
            "not JSON": lambda: path.write_text("{", encoding="utf-8"),
            "no file": path.unlink,
        }
        for number, (name, change) in enumerate(cases.items(), 2):
            with self.subTest(name):
                change()
                vid = f"CVE-2026-20{number:02}"
                self.facts = [flaw(vid)]
                self.assertEqual(self.go(at=NOW), 0, "a problem with the list must not fail the run")
                self.assertIn(vid, self.ids())

    def test_a_list_can_give_a_support_date_the_catalog_lacks(self):
        self.versions({"version": "7.4.33", "support_ends": "2027-01-31"})
        self.go(at=NOW)
        self.assertEqual(self.ids(), [])

    def test_sources_that_disagree_or_doubt_the_fix_alert(self):
        wider = {**flaw(made=claims("8.3.40")), "sources": ["second"]}
        related = {**flaw(made=claims("8.3.40", "Widget Enterprise")), "sources": ["second"]}
        rumour = sa.fact("news", ID, [], "Attackers use a patch bypass")
        for number, extra in enumerate((wider, related, rumour), 2):
            vid = f"CVE-2026-20{number:02}"
            with self.subTest(extra["title"] + str(extra.get("version_claims"))):
                self.mode("hold", version_doubt=["patch bypass"])
                self.facts = [flaw(vid), {**extra, "id": vid}]
                self.go(at=NOW)
                self.assertIn(vid, self.ids())

    def test_only_the_cleared_product_is_left_out_of_a_shared_alert(self):
        self.facts = [flaw(products=("Widget", "Gadget"))]
        self.go(at=NOW)
        alert = json.loads((self.dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual((self.ids(), alert["stack"]), ([ID], ["Gadget"]))
        self.assertTrue(self.held())

    def test_an_issue_no_rule_would_alert_on_is_not_recorded(self):
        self.facts = [{**flaw(), "cvss": 3.0}]
        self.go(at=NOW)
        self.assertEqual(self.saved()["held"], {})

    def test_a_queued_alert_is_still_delivered_after_the_versions_are_cleared(self):
        self.versions("8.3.1")
        self.broken_channels = {"teams"}
        self.go(at=NOW)
        self.assertEqual(self.ids(), [])
        self.versions("8.3.38")
        self.broken_channels = set()
        self.go(at=NOW + timedelta(minutes=10))
        self.assertEqual(self.ids(), [ID])

    def test_a_later_exploitation_report_is_held_at_its_own_level(self):
        self.go(at=NOW)
        first = self.held()["since"]
        self.facts = [{**flaw(exploited_sources=["kev"], exploited_at=NOW)}]
        self.go(at=NOW + timedelta(hours=1))
        self.assertEqual((self.ids(), self.held()["tier"], self.held()["since"]), ([], "act_now", first))

    def test_a_hold_on_one_rating_is_recorded_beside_a_less_urgent_alert(self):
        entry = {"name": "critical rating", "mode": "hold", "when": {"all": [
            T("stack.version_status", "==", "not_affected"), T("cvss", ">=", 9)]}}
        rules = [{"name": "critical", "tier": "act_now", "when": T("cvss", ">=", 9)},
                 {"name": "high", "tier": "patch_soon", "when": T("cvss", ">=", 7)}]
        (self.dir / "rules.json").write_text(json.dumps({"tiers": TIERS, "rules": rules, "ignore": [entry]}), encoding="utf-8")
        self.facts = [flaw(), {**flaw(made=[]), "sources": ["feed"], "listing_complete": True, "cvss": 7.5}]
        self.go(at=NOW)
        self.assertEqual((self.ids(), self.held()["tier"]), ([ID], "act_now"))


class Reopening(VersionRuns):
    def later(self, days=20):
        return NOW + timedelta(days=days)

    def test_a_changed_list_reopens_after_every_date_window_has_passed(self):
        self.go(at=NOW)
        self.facts = []                                   # the source no longer mentions the flaw
        self.versions("8.3.38", "8.3.12", checked=self.later())
        self.go(at=self.later())
        self.assertEqual(self.ids(), [ID])
        self.assertTrue(self.held()["ended"])
        self.go(at=self.later(21))
        self.assertEqual(self.ids(), [ID], "it is sent once")

    def test_a_widened_vendor_range_reopens(self):
        self.go(at=NOW)
        self.versions("8.3.38", checked=self.later())
        self.facts = [flaw(made=claims("8.3.41"))]
        self.go(at=self.later())
        self.assertEqual(self.ids(), [ID])

    def test_expiry_or_an_unreadable_list_does_not_reopen(self):
        self.go(at=NOW)
        self.facts = [flaw(published=NOW)]
        self.go(at=self.later(40))
        (self.dir / "installed.local.json").write_text("{", encoding="utf-8")
        self.go(at=self.later(41))
        (self.dir / "installed.local.json").unlink()
        self.go(at=self.later(42))
        self.go(at=self.later(43))
        self.assertEqual(self.ids(), [])
        self.assertNotIn("ended", self.held())

    def test_switching_the_hold_off_sends_what_it_stopped(self):
        self.go(at=NOW)
        self.mode(None)
        self.go(at=self.later())
        self.assertEqual(self.ids(), [ID])

    def test_reopens_although_another_product_already_alerted(self):
        self.facts = [flaw(products=("Widget", "Gadget"))]
        self.go(at=NOW)
        self.assertEqual(self.ids(), [ID])
        self.versions("8.3.12", checked=self.later())
        self.go(at=self.later())
        alerts = [json.loads(line) for line in (self.dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([a["stack"] for a in alerts], [["Gadget"], ["Widget"]])
        self.assertIn("no longer certain", alerts[1]["why"][0])

    def test_reopening_joins_an_alert_that_is_still_queued(self):
        for exploited in (False, True):
            with self.subTest(queued_more_urgent=exploited):
                self.setUp()
                self.facts = [flaw(products=("Widget", "Gadget"))]
                self.broken_channels = {"teams"}
                self.go(at=NOW)
                if exploited:
                    # Only Gadget is reported as exploited, so its waiting alert is the more urgent one.
                    self.mode("hold", rules=[{**RULES[0], "when": {"all": [RULES[0]["when"], T("stack.name", "==", "Gadget")]}},
                                             RULES[1]])
                    self.facts = [flaw(products=("Widget", "Gadget"), exploited_sources=["kev"], exploited_at=NOW)]
                    self.go(at=NOW + timedelta(hours=1))
                self.versions("8.3.12", checked=NOW)
                self.broken_channels = set()
                self.go(at=NOW + timedelta(hours=2))
                alerts = [json.loads(line) for line in (self.dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
                self.assertEqual([(a["tier"], sorted(a["stack"])) for a in alerts],
                                 [("act_now" if exploited else "patch_soon", ["Gadget", "Widget"])])

    def test_a_hold_follows_an_issue_that_receives_its_cve(self):
        state = {"seen": {}, "held": {"GHSA-X": {"Widget": {"tier": "act_now"}}}, "evidence": {}, "aliases": {}}
        with mock.patch.object(sa.issue_identity, "official_aliases", return_value={"GHSA-X": ID}):
            sa.reconcile_ids(state, [])
        self.assertEqual(state["held"], {ID: {"Widget": {"tier": "act_now"}}})

    def test_incident_io_receives_a_reopened_alert_under_its_own_key(self):
        alert = {"tier": "act_now", "id": ID, "stack": ["Widget"], "title": "t", "why": ["w"], "link": ""}
        keys = []
        with mock.patch.object(sa, "post_json", lambda url, payload, *a, **k: keys.append(payload["deduplication_key"])):
            for extra in ({}, {"reopened": NOW.isoformat()}, {"reopened": NOW.isoformat()}):
                sa.send_incident_io({"url": "u", "token": "t"}, [{**alert, **extra}], [], TIERS, 15, 1)
        self.assertNotEqual(keys[0], keys[1])
        self.assertEqual(keys[1], keys[2], "a retry must keep its key")


class Lookup(VersionRuns):
    NVD = {"vulnerabilities": [{"cve": {"vulnStatus": "Analyzed", "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "versionEndExcluding": "5.3.12"}]}]}]}}]}

    def setUp(self):
        super().setUp()
        self.configure(version_lookup={"enabled": True})
        self.facts = [flaw(made=[], exploited_sources=["kev"], exploited_at=NOW)]

    def answer(self, cve_org=OSError("down"), nvd=OSError("down")):
        def get(url, timeout, **kwargs):
            self.requests.append(url)
            result = nvd if "nvd" in url else cve_org
            if isinstance(result, Exception):
                raise result
            return result
        return mock.patch.object(sa, "http_json", get)

    def test_an_old_flaw_without_ranges_is_settled_before_the_alert(self):
        nameless = {"containers": {"cna": {"affected": [{"vendor": "n/a", "product": "n/a", "versions": [
            {"version": "n/a", "status": "affected"}]}]}}}
        with self.answer(cve_org=nameless, nvd=self.NVD):
            self.go(at=NOW)
        self.assertEqual((self.ids(), self.held()["tier"]), ([], "act_now"))
        self.assertEqual(len(self.requests), 2)
        for url in self.requests:
            self.assertIn(ID, url)
            self.assertNotIn("8.3", url)
            self.assertNotIn("idget", url)

    def test_a_failed_or_late_lookup_never_delays_past_the_budget_or_hides_the_alert(self):
        with self.answer():
            self.assertEqual(self.go(at=NOW), 1, "a failed lookup is reported like any other source")
        self.assertEqual(self.ids(), [ID])
        clock = iter(range(0, 10_000, 6))
        self.facts = [flaw(f"CVE-2026-20{n:02}", made=[]) for n in range(20, 40)]
        self.requests.clear()
        with self.answer(), mock.patch.object(sa.time, "monotonic", lambda: next(clock)):
            self.go(at=NOW + timedelta(hours=1))
        self.assertEqual(len(self.ids()), 21)
        self.assertLessEqual(len(self.requests), 2)

    def test_groups_of_sources_share_one_budget(self):
        clock = [0.0]

        def slow(url, timeout, **kwargs):
            self.requests.append(url)
            clock[0] += 6
            raise OSError("slow")
        lookup = sa.lookup_for({"versions": {"current": {}}, "cfg": {}}, 60)
        with mock.patch.object(sa, "http_json", slow), mock.patch.object(sa.time, "monotonic", lambda: clock[0]), \
                contextlib.redirect_stdout(io.StringIO()):
            for vid in ("CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003"):
                lookup({vid: {"records": []}}, [vid], lambda *_: True)
        self.assertEqual(len(self.requests), 2, "6 + 6 seconds use up the 10 allowed")

    def test_nothing_is_asked_without_a_list_or_when_the_ranges_are_known(self):
        with self.answer():
            self.facts = [flaw("CVE-2026-2007", products=("Gadget",), made=[]), flaw("CVE-2026-2008", made=claims("8.3.50"))]
            self.go(at=NOW)
            (self.dir / "installed.local.json").unlink()
            self.facts = [flaw("CVE-2026-2009", made=[])]
            self.go(at=NOW + timedelta(hours=1))
        self.assertEqual((self.requests, sorted(self.ids())), ([], ["CVE-2026-2007", "CVE-2026-2008", "CVE-2026-2009"]))

    def test_the_replay_sees_the_lookup_and_agrees(self):
        with self.answer(cve_org={"containers": {"cna": {}}}, nvd=self.NVD):
            self.facts.append(flaw("CVE-2026-2005", products=("Gadget",), made=[]))
            self.go(at=NOW)
        self.assertEqual(self.ids(), ["CVE-2026-2005"])
        self.assertEqual(self.replayed(), {"CVE-2026-2005"})

    def replayed(self):
        conf = sa.load_config(self.dir / "stack.json")
        with mock.patch.dict(sa.SOURCES, {"feed": None}, clear=True), contextlib.redirect_stdout(io.StringIO()):
            return set(bt.replay_observed(self.dir / "history.sqlite3", conf))


class Replay(VersionRuns):
    replayed = Lookup.replayed

    def test_a_later_list_does_not_change_what_an_earlier_cycle_decided(self):
        self.go(at=NOW)
        self.assertEqual(self.replayed(), set())
        self.versions("8.3.12", checked=NOW + timedelta(days=3))
        self.assertEqual(self.replayed(), set(), "the list on disk is not the one that applied")
        self.go(at=NOW + timedelta(days=3))
        self.assertEqual((self.ids(), self.replayed()), ([ID], {ID}))

    def test_reading_versions_for_the_first_time_is_not_a_new_observation(self):
        old, new = flaw(made=[]), flaw()
        for revised, expected in ((new, days_ago(5)), ({**new, "cvss": 9.9}, NOW)):
            state = {"_inputs": []}
            list(sa.remember_evidence(state, [dict(old)], days_ago(5), None))
            row, = sa.remember_evidence(state, [dict(revised)], NOW, None)
            self.assertEqual(row["observed_at"], expected)
            self.assertIn("version_claims", row)


class Messages(VersionRuns):
    def test_alerts_name_the_affected_range_and_never_our_versions(self):
        self.versions("8.3.12")
        self.go(at=NOW)
        alert = json.loads((self.dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()[0])
        text = sa.plain_text([alert], [], TIERS)
        self.assertIn("Affected Widget versions: 8.3.0 to < 8.3.38. An installed version is affected", text)
        self.assertNotIn("8.3.12", json.dumps(alert))

    def test_a_grouped_row_keeps_different_ranges_apart(self):
        def alert(vid, versions):
            return {"id": vid, "date": NOW.isoformat(), "rules": ["r"], "versions": versions, "link": "", "why": ["w"]}
        same = sa.chat_row([alert("A", ["x < 2"]), alert("B", ["x < 2"])])
        mixed = sa.chat_row([alert("A", ["x < 2"]), alert("B", ["x < 3"])])
        self.assertEqual(sa.reasons(same), ["r", "x < 2"])
        self.assertEqual(sa.reasons(mixed), ["r", "A: x < 2", "B: x < 3"])

    def test_the_daily_message_counts_holds_and_warns_before_the_list_expires(self):
        self.go(at=NOW)
        self.versions("8.3.38", checked=NOW - timedelta(days=27))
        from .test_rules import CommandLine
        self.configure(delivery={**CommandLine.TEAMS, "heartbeat": {"enabled": True, "hour": 0}})
        self.go(at=NOW + timedelta(days=1))
        _, _, lines, errors = self.notices[-1]
        text = "\n".join(lines)
        self.assertIn("1 new alert(s) held back", text)
        self.assertIn("check the Widget list again by 2026-12-16", text)
        self.assertNotIn("8.3.38", text)
        self.assertEqual(errors, [])

    def test_explain_shows_the_verdict_and_the_hold(self):
        self.go("--explain", ID, at=NOW)
        self.assertIn("Installed versions: not_affected", self.output)
        self.assertIn("HELD BACK by 'not our version'", self.output)


class Readers(unittest.TestCase):
    def test_csaf_ranges_and_unaffected_versions(self):
        def tree(*versions):
            return {"branches": [{"category": "vendor", "name": "Fortinet", "branches": [{
                "category": "product", "name": "FortiOS", "branches": [
                    {"category": "product_version_range", "name": "FortiOS/" + v,
                     "product": {"product_id": "FortiOS " + v}} for v in versions]}]}]}
        doc = {"document": {"title": "t", "tracking": {"initial_release_date": NOW.isoformat(),
                                                       "current_release_date": NOW.isoformat()}},
               "product_tree": tree(">=7.6.0|<=7.6.7", "7.2 all versions"),
               "vulnerabilities": [{"cve": ID, "product_status": {
                   "known_affected": ["FortiOS >=7.6.0|<=7.6.7", "FortiOS 7.2 all versions"],
                   "known_not_affected": ["FortiOS-8.0.2"]}}]}
        row, = csaf_reader.observations(doc, "https://example.org/1", "f", sa.fact, sa.PartialSourceError)
        for version, expected in (("7.6.7", "affected"), ("7.6.8", "unknown"), ("7.2.30", "affected"),
                                  ("8.0.2", "not_affected"), ("7.4.1", "unknown")):
            self.assertEqual(vc.compare(row["version_claims"], [(version, True)])[0], expected, version)
        doc["product_tree"]["branches"][0]["branches"][0]["branches"].append(
            {"category": "other", "name": "x", "product": {"product_id": "any"}})
        doc["vulnerabilities"][0]["product_status"]["known_affected"].append("any")
        row, = csaf_reader.observations(doc, "https://example.org/1", "f", sa.fact, sa.PartialSourceError)
        self.assertEqual(vc.compare(row["version_claims"], [("7.6.8", True)])[0], "unknown",
                         "an affected product without a version could be any version")

    def test_an_installed_product_keeps_its_software_version(self):
        tree = {"branches": [{"category": "vendor", "name": "Cisco", "branches": [{
            "category": "product_family", "name": "ASA", "branches": [{"category": "product_version", "name": "9.16", "branches": [
                {"category": "service_pack", "name": "9.16.1", "product": {"product_id": "1"}}]}]}]}],
            "relationships": [{"category": "installed_on", "product_reference": "1",
                               "full_product_name": {"product_id": "1:2"}}]}
        self.assertEqual(csaf_reader.version_texts(tree), {"1": "9.16.1", "1:2": "9.16.1"})

    def test_repository_and_cve_records_carry_their_ranges(self):
        advisory = {"ghsa_id": "GHSA-1", "updated_at": NOW.isoformat(), "vulnerabilities": [
            {"package": {"name": "php"}, "vulnerable_version_range": "< 8.2.37", "patched_versions": "8.2.37"}]}
        row, = sa.php_facts([advisory], days_ago(1), ("PHP Group", "PHP"))
        self.assertEqual(vc.describe(row["version_claims"]), "< 8.2.37")
        record = {"cveMetadata": {"cveId": ID, "state": "PUBLISHED", "datePublished": NOW.isoformat(),
                                  "dateUpdated": NOW.isoformat()},
                  "containers": {"cna": {"affected": [{"vendor": "PHP Group", "product": "PHP", "versions": [
                      {"version": "8.3.0", "lessThan": "8.3.38", "status": "affected"}]}]}}}
        row, = sa.cna_facts(record, sa.format_options("cve_changes", {"_name": "cve"}))
        self.assertEqual(vc.describe(row["version_claims"]), "8.3.0 to < 8.3.38")


class Settings(VersionRuns):
    def test_mistakes_in_the_rules_or_settings_are_named(self):
        for change, text in ((lambda: self.mode("trial"), "mode must be ignore or hold"),
                             (lambda: self.mode("hold", version_doubt=["("]), "version_doubt"),
                             (lambda: self.mode("hold", version_doubt=[".*"]), "version_doubt")):
            change()
            self.assertEqual(self.go("--check"), 2)
            self.assertIn(text, self.output)
        self.mode("hold")
        for extra in ({"version_lookup": {"seconds": 0}}, {"version_lookup": {"nvd_url": "http://x/{id}"}},
                      {"installed_path": 3}, {"products": [{**WIDGET, "support_ends": {"8.3": "soon"}}]}):
            self.configure(**extra)
            self.assertEqual(self.go("--check"), 2, extra)

    def test_check_explains_why_a_list_is_not_used(self):
        self.versions("8.3.x")
        self.assertEqual(self.go("--check", at=NOW), 0)
        self.assertIn("Widget: not used, every version must be exact", self.output)


if __name__ == "__main__":
    unittest.main()
