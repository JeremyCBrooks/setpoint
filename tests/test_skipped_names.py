"""Products from watched vendors that nothing matches: what is reported, what is not, and how an answer sticks."""
import json
import unittest
from datetime import timedelta

import setpoint as sa
from .test_rules import NOW, RunHarness, T, TIERS, days_ago

GATE = {"name": "Gate", "match": {"all": [T("vendor", "matches", "^acme"), T("product", "matches", ["gate", "shield"])]}}
OTHER = {"name": "Acme mail", "match": {"all": [T("vendor", "matches", "^acme"), T("product", "matches", "mail")]}}
MINE = {"name": "Gate", "match": {"all": [T("vendor", "matches", "^acme"), T("product", "matches", "gate")]}}


def flaw(vid, *products, exploited=days_ago(3), vendor="Acme", **over):
    return sa.fact("feed", vid, [(vendor, p) for p in products], over.pop("title", "t"), cvss=7.0, published=days_ago(4),
                   link="https://example.org/" + vid, **over,
                   **({"exploited_sources": ["kev"], "exploited_at": exploited} if exploited else {}))


class Skipped(RunHarness, unittest.TestCase):
    def setUp(self):
        super().setUp()
        (self.dir / "catalog.json").write_text(json.dumps({"products": [GATE, OTHER]}), encoding="utf-8")
        (self.dir / "rules.json").write_text(json.dumps({"tiers": TIERS, "rules": [
            {"name": "r", "tier": "act_now", "when": T("exploited", "==", True)}]}), encoding="utf-8")
        self.settings()

    def settings(self, products=(), run=("Gate",), **extra):
        self.configure(products=list(products), products_path="catalog.json", run=list(run), include_default_sources=True,
                       version_lookup={"enabled": False}, **extra)

    def found(self, *facts, at=NOW):
        if facts:
            self.facts = list(facts)
            self.go(at=at)
        conf = sa.load_config(self.dir / "stack.json")
        with sa.clock_set(at):
            return {(g["kind"], g["group"]): (g["names"], g["flaws"]) for g in sa.skipped_products(conf, sa.load_state(self.state))}

    def test_an_exploited_product_of_a_watched_vendor_is_reported_under_its_catalog_entry(self):
        found = self.found(flaw("CVE-2026-1001", "Acme Gate"), flaw("CVE-2026-1002", "Acme Mail Server"),
                           flaw("CVE-2026-1003", "Acme Printer"), flaw("CVE-2026-1004", "Gadget", vendor="Unrelated"))
        self.assertEqual(found, {("exploited", "Acme mail"): (["Acme Mail Server"], 1), ("exploited", "Acme"): (["Acme Printer"], 1)},
                         "a vendor nothing is watched from is not our business")

    def test_what_alerts_anyway_or_is_not_exploited_lately_is_left_out(self):
        self.assertEqual(self.found(
            flaw("CVE-2026-1001", "Acme Gate"), flaw("CVE-2026-1002", "Acme Gate", "Acme Mail"),
            flaw("CVE-2026-1003", "Acme Mail", exploited=None),
            flaw("CVE-2026-1004", "Acme Mail", exploited=days_ago(400))), {})
        self.settings(skipped_names={"days": 500})
        self.assertEqual(list(self.found()), [("exploited", "Acme mail")])

    def test_an_own_entry_that_is_narrower_than_the_catalog_is_reported_even_without_a_missed_alert(self):
        # The shield flaw also names the gate, so it alerted. The next one may not.
        self.settings([MINE])
        found = self.found(flaw("CVE-2026-1001", "Acme Gate", "Acme Shield"))
        self.assertEqual(found, {("narrowed", "Gate"): (["Acme Shield"], 1)})
        self.settings([{**GATE, "tags": ["edge"]}])
        self.assertEqual(self.found(), {}, "an own entry that only adds tags leaves nothing out")

    def test_an_answer_covers_later_names_too_and_changes_no_alert(self):
        answer = {"name": "Acme mail", "reason": "We do not run it.", "when": T("product", "matches", "mail")}
        facts = [flaw("CVE-2026-1001", "Acme Gate"), flaw("CVE-2026-1002", "Acme Mail")]
        self.settings(skipped_names={"not_used": [answer]})
        self.assertEqual(self.found(*facts, flaw("CVE-2026-1003", "Acme Mail Cloud")), {})
        self.settings(run=["Gate", "Acme mail"], skipped_names={"not_used": [answer]})
        self.found(*facts, flaw("CVE-2026-1005", "Acme Mail"), at=NOW + timedelta(hours=1))
        self.assertIn("CVE-2026-1005", [vid for _, batch, _ in self.sent for vid in batch], "it is no ignore entry")

    def test_an_explicit_exclusion_is_an_answer(self):
        self.settings([{**GATE, "exclude_products": ["shield"]}])
        self.assertEqual(self.found(flaw("CVE-2026-1001", "Acme Gate"), flaw("CVE-2026-1002", "Acme Shield")), {})

    def test_releases_and_spellings_of_one_product_are_one_name(self):
        names, flaws = self.found(flaw("CVE-2026-1001", "Acme Gate"), flaw("CVE-2026-1002", "Acme Printer 8.10.0-4"),
                                  flaw("CVE-2026-1003", "Printer 9"), flaw("CVE-2026-1004", "Acme Printer"))["exploited", "Acme"]
        self.assertEqual((names, flaws), (["Acme Printer"], 3))

    def test_lists_of_products_and_company_forms_make_no_extra_questions(self):
        found = self.found(flaw("CVE-2026-1001", "Acme Gate"), flaw("CVE-2026-1002", "Acme Printer, Acme Scanner 3"),
                           flaw("CVE-2026-1003", "Acme Scanner"), flaw("CVE-2026-1004", "Gate", vendor="Acme Corporation"),
                           flaw("CVE-2026-1005", "Acme Printer", vendor="Acme Corporation"))
        self.assertEqual(found, {("exploited", "Acme"): (["Acme Printer", "Acme Scanner"], 3)})

    def test_a_name_our_own_entry_leaves_out_is_asked_about_once(self):
        self.settings([MINE])
        self.assertEqual(list(self.found(flaw("CVE-2026-1001", "Acme Gate"), flaw("CVE-2026-1002", "Acme Shield"))),
                         [("narrowed", "Gate")])

    def test_a_flaw_is_matched_by_its_text_when_the_entry_asks_for_it(self):
        worded = {"name": "Gate", "match": {"any": [T("product", "==", "Gate"), {"all": [
            T("product", "==", "Acme"), T("title", "matches", "gate")]}]}}
        self.settings([worded])
        found = self.found(flaw("CVE-2026-1000", "Gate"), flaw("CVE-2026-1001", "Acme", title="A gate flaw"))
        self.assertNotIn(("exploited", "Acme"), found)
        self.assertEqual(self.found(flaw("CVE-2026-1002", "Acme", title="No details"))["exploited", "Acme"][1], 1)

    def test_the_command_lists_them_and_tells_what_to_do(self):
        self.settings([MINE])
        self.found(flaw("CVE-2026-1001", "Acme Gate", "Acme Shield"), flaw("CVE-2026-1002", "Acme Mail"))
        before = self.state.read_bytes()
        self.assertEqual(self.go("--skipped", at=NOW), 0)
        for text in ("Gate", "Acme Shield", "Acme mail", "CVE-2026-1002", "not_used"):
            self.assertIn(text, self.output)
        self.assertEqual(self.state.read_bytes(), before)
        self.state.unlink()
        self.assertEqual(self.go("--skipped", at=NOW), 0)
        self.assertIn("No evidence", self.output)

    def test_mistakes_in_the_answers_are_named(self):
        good = {"name": "n", "reason": "r", "when": T("product", "==", "x")}
        for entry, text in (({**good, "reason": " "}, "reason"), ({**good, "when": T("cvss", ">=", 9)}, "vendor and product"),
                            ({k: v for k, v in good.items() if k != "when"}, "when"), ({**good, "extra": 1}, "extra")):
            self.settings(skipped_names={"not_used": [entry]})
            self.assertEqual(self.go("--check"), 2, entry)
            self.assertIn(text, self.output)
        self.settings(skipped_names={"days": 0})
        self.assertEqual(self.go("--check"), 2)


if __name__ == "__main__":
    unittest.main()
