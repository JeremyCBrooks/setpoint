#!/usr/bin/env python3
"""Tests for the rule engine.  Run:  python -m unittest test_rules -v

Covers: every operator, nesting, missing facts, config validation, product matching, tiers and escalation,
the ignore list, merging facts from several sources, the shipped files, a set of policies written purely
as data, and randomised inputs (the engine must never crash on any valid rule or any broken config).
"""
import contextlib
import io
import json
import random
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import alert_cli
import setpoint as sa
from project_layout import SCHEMAS

HERE = Path(__file__).resolve().parent
NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


def days_ago(n):
    return NOW - timedelta(days=n)


def T(field, op, value):
    return {"field": field, "op": op, "value": value}


def finding(**over):
    """A realistic combined finding; override any fact."""
    f = sa.combine([sa.fact("euvd", over.pop("id", "CVE-2026-1000"), over.pop("pairs", [("Acme", "Widget Server")]),
                            over.pop("title", "Widget Server remote code execution"), "desc",
                            published=over.pop("published", days_ago(1)), updated=days_ago(0),
                            cvss=over.pop("cvss", 9.8), severity=over.pop("severity", None),
                            epss=over.pop("epss", 0.2), exploited_sources=over.pop("exploited_sources", ()),
                            exploited_at=over.pop("exploited_at", None), ransomware=over.pop("ransomware", False),
                            publicly_disclosed=over.pop("publicly_disclosed", False),
                            vector=over.pop("vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))])
    f = next(iter(f.values()))
    f.update(over)
    return f


TIERS = {"act_now": {"rank": 1, "label": "ACT NOW"}, "patch_soon": {"rank": 2, "label": "PATCH SOON"},
         "watch": {"rank": 3, "label": "WATCH"}}
WIDGET = {"name": "Widget", "tags": ["internet-facing"],
          "match": {"all": [T("vendor", "matches", "^acme"), T("product", "matches", "widget")]}}


def conf(rules, products=(WIDGET,), escalate_only=True, ignores=()):
    return {"rules": list(rules), "products": list(products), "tiers": TIERS,
            "escalate_only": escalate_only, "ignores": list(ignores)}


def run(rules, findings, **kw):
    return sa.apply_rules({f["id"]: f for f in findings}, conf(rules, **kw))


class Operators(unittest.TestCase):
    ctx = {"cvss": 8.1, "severity": "Critical", "title": "Internet Information Services (IIS) bypass",
           "exploited": True, "exploited_sources": ["cisa-kev", "Shadowserver"], "published": days_ago(3),
           "epss": None, "stack": {"name": "IIS", "tags": ["internet-facing", "server"]}}

    def check(self, field, op, value, expected):
        self.assertIs(sa.evaluate(T(field, op, value), self.ctx), expected, f"{field} {op} {value!r}")

    def test_equality_ignores_case_and_handles_types(self):
        self.check("severity", "==", "critical", True)
        self.check("severity", "!=", "critical", False)
        self.check("exploited", "==", True, True)
        self.check("cvss", "==", 8.1, True)
        self.check("epss", "==", None, True)

    def test_number_comparisons(self):
        for op, value, expected in ((">", 8.0, True), (">=", 8.1, True), ("<", 8.1, False), ("<=", 8.1, True), (">", 9, False)):
            self.check("cvss", op, value, expected)

    def test_missing_fact_never_passes_a_comparison(self):
        for op in (">", ">=", "<", "<="):
            self.check("epss", op, 0, False)          # fact is None
            self.check("severity", op, 5, False)      # fact is text, not a number
            self.check("exploited", op, 0, False)     # booleans are not numbers
        self.check("published", "within_days", 5, True)
        self.check("epss", "within_days", 5, False)
        self.check("epss", "older_than_days", 5, False)

    def test_matches(self):
        self.check("title", "matches", r"\biis\b", True)
        self.check("title", "matches", ["nope", "information services"], True)
        self.check("title", "matches", ["nope", "nada"], False)
        self.check("exploited_sources", "matches", "^shadow", True)   # any element of a list
        self.check("epss", "matches", ".*", False)                     # missing fact

    def test_contains_and_in(self):
        self.check("stack.tags", "contains", "Internet-Facing", True)
        self.check("stack.tags", "contains", "edge-device", False)
        self.check("title", "contains", "(iis)", True)
        self.check("epss", "contains", "x", False)
        self.check("severity", "in", ["high", "CRITICAL"], True)
        self.check("severity", "in", [], False)

    def test_exists_and_dates(self):
        self.check("epss", "exists", False, True)
        self.check("cvss", "exists", True, True)
        self.check("published", "within_days", 2, False)
        self.check("published", "older_than_days", 2, True)

    def test_nesting(self):
        cond = {"all": [{"any": [T("cvss", ">=", 9), {"all": [T("exploited", "==", True), T("cvss", ">=", 8)]}]},
                        {"not": {"any": [T("stack.tags", "contains", "cloud-service"), T("severity", "==", "low")]}},
                        {"not": {"not": T("stack.name", "==", "iis")}}]}
        sa.validate_condition(cond, "t", allow_stack=True)
        self.assertTrue(sa.evaluate(cond, self.ctx))
        self.assertFalse(sa.evaluate({"not": cond}, self.ctx))

    # operator: (fact, a value that must pass, a value that must fail) against self.ctx
    EXAMPLES = {"==": ("severity", "critical", "high"), "!=": ("severity", "high", "critical"),
                ">": ("cvss", 8.0, 8.1), ">=": ("cvss", 8.1, 8.2), "<": ("cvss", 8.2, 8.1), "<=": ("cvss", 8.1, 8.0),
                "matches": ("title", r"\biis\b", "apache"), "contains": ("stack.tags", "server", "edge-device"),
                "in": ("severity", ["critical"], ["low"]), "exists": ("cvss", True, False),
                "within_days": ("published", 5, 2), "older_than_days": ("published", 2, 5)}

    def test_every_operator_has_a_passing_and_a_failing_example(self):
        self.assertEqual(set(self.EXAMPLES), set(sa.OPS), "a new operator must come with an example here")
        for op, (field, passes, fails) in self.EXAMPLES.items():
            self.check(field, op, passes, True)
            self.check(field, op, fails, False)


class Validation(unittest.TestCase):
    def bad(self, cond, allow_stack=True):
        with self.assertRaises(sa.ConfigError):
            sa.validate_condition(cond, "t", allow_stack)

    def test_rejects_bad_conditions(self):
        self.bad(T("cvs", ">=", 9))                       # typo in field
        self.bad(T("cvss", "=>", 9))                      # typo in operator
        self.bad({"field": "cvss", "op": ">="})           # no value
        self.bad(T("cvss", ">=", "9"))                    # text where a number is needed
        self.bad(T("published", "within_days", "week"))
        self.bad(T("title", "matches", "(unclosed"))      # bad regular expression
        self.bad(T("title", "matches", 5))
        self.bad(T("severity", "in", "critical"))         # needs a list
        self.bad({"all": []})
        self.bad({"all": T("cvss", ">=", 9)})             # needs a list
        self.bad({"all": [T("cvss", ">=", 9)], "any": [T("cvss", ">=", 9)]})
        self.bad({"all": [T("cvss", ">=", 9)], "field": "cvss"})
        self.bad("cvss >= 9")
        self.bad(None)
        self.bad({})
        self.bad({"not": [T("cvss", ">=", 9)]})
        self.bad(T(["cvss"], ">=", 9))
        self.bad(T("cvss", {"op": 1}, 9))
        self.bad(T("stack.tags", "contains", "x"), allow_stack=False)

    def write(self, stack, rules, products=None):
        d = Path(tempfile.mkdtemp())
        (d / "rules.json").write_text(json.dumps(rules), encoding="utf-8")
        if products is not None:
            (d / "products.json").write_text(json.dumps({"products": products}), encoding="utf-8")
            stack = {**stack, "products_path": "products.json"}
        (d / "stack.json").write_text(json.dumps(stack), encoding="utf-8")
        return d / "stack.json"

    RULES = {"tiers": TIERS, "rules": [{"name": "r", "tier": "act_now", "when": T("exploited", "==", True)}]}

    def test_config_files(self):
        ok = sa.load_config(self.write({"products": [WIDGET]}, self.RULES))
        self.assertEqual([p["name"] for p in ok["products"]], ["Widget"])
        for stack, rules, products in (
            ({"products": [WIDGET]}, {**self.RULES, "rules": [{"name": "r", "tier": "nope", "when": T("cvss", ">", 1)}]}, None),
            ({"products": [WIDGET]}, {**self.RULES, "rules": [{"name": "r", "tier": "act_now"}]}, None),
            ({"products": [WIDGET]}, {**self.RULES, "rules": ["not a rule"]}, None),
            ({"products": [WIDGET]}, {**self.RULES, "rules": {"r": 1}}, None),
            ({"products": [WIDGET]}, {"rules": []}, None),                                   # no tiers
            ({"products": [WIDGET]}, {**self.RULES, "tiers": {"t": {"label": "x"}}}, None),  # tier without rank
            ({"products": [WIDGET, WIDGET]}, self.RULES, None),                              # duplicate name
            ({"products": [{"name": "x"}]}, self.RULES, None),                               # no match
            ({"products": [{"match": T("vendor", "==", "x")}]}, self.RULES, None),           # no name
            ({"products": [{**WIDGET, "tags": "internet-facing"}]}, self.RULES, None),       # tags not a list
            ({"run": ["Gadget"]}, self.RULES, [WIDGET]),                                     # unknown name in run
            ({"run": "Widget"}, self.RULES, [WIDGET]),                                       # run must be a list
            ({"products": [WIDGET]}, {**self.RULES, "ignore": [{"name": "x"}]}, None),       # ignore without when
        ):
            with self.assertRaises(sa.ConfigError, msg=f"{stack} {rules}"):
                sa.load_config(self.write(stack, rules, products))

    def test_ignore_name_must_be_text(self):
        """A list as a name used to pass the check and then crash the run when the entry matched."""
        for bad in (["bad"], {"a": 1}, 7):
            entry = {"name": bad, "when": T("cvss", "<", 4)}
            with self.assertRaises(sa.ConfigError) as caught:
                sa.load_config(self.write({"products": [WIDGET]}, {**self.RULES, "ignore": [entry]}))
            self.assertIn("ignore entry 1", str(caught.exception))
            self.assertIn("name", str(caught.exception))

    def test_every_rule_needs_a_name(self):
        """A nameless rule used to pass the check and then crash the run at the first flaw it matched."""
        good = self.RULES["rules"][0]
        for bad_name in ({}, {"name": ""}, {"name": 7}, {"name": None}):
            nameless = {**{k: v for k, v in good.items() if k != "name"}, **bad_name}
            with self.assertRaises(sa.ConfigError) as caught:
                sa.load_config(self.write({"products": [WIDGET]}, {**self.RULES, "rules": [good, nameless]}))
            self.assertIn("rule 2", str(caught.exception), "the message must say which rule")
        with self.assertRaises(sa.ConfigError):
            sa.load_config(self.write({"products": [WIDGET]}, {**self.RULES, "rules": [good, dict(good)]}))   # duplicate name

    def test_a_setup_that_can_never_alert_is_refused(self):
        for stack in ({"run": []}, {"products": [{**WIDGET, "enabled": False}]}, {}):
            with self.assertRaises(sa.ConfigError, msg=stack) as caught:
                sa.load_config(self.write(stack, self.RULES, [WIDGET] if "run" in stack else None))
            self.assertIn("product", str(caught.exception))
        off = {**self.RULES, "rules": [{**self.RULES["rules"][0], "enabled": False}]}
        with self.assertRaises(sa.ConfigError) as caught:
            sa.load_config(self.write({"products": [WIDGET]}, off))
        self.assertIn("rule", str(caught.exception))

    def test_settings_of_the_wrong_type_are_refused_by_name(self):
        for setting, stack in (("lookback_days", {"lookback_days": "14"}), ("lookback_days", {"lookback_days": 0}),
                               ("max_alerts_per_message", {"delivery": {"max_alerts_per_message": 0}}),
                               ("max_alerts_per_message", {"delivery": {"max_alerts_per_message": "15"}}),
                               ("email.to", {"delivery": {"email": {"to": "ops@example.test"}}}),
                               ("timeout_seconds", {"timeout_seconds": "60"})):
            with self.assertRaises(sa.ConfigError, msg=stack) as caught:
                sa.load_config(self.write({"products": [WIDGET], **stack}, self.RULES))
            self.assertIn(setting, str(caught.exception))

    def test_a_test_that_can_never_be_true_on_a_list_fact_is_refused(self):
        """`exploited_sources in [...]` compares the whole list with each value, so it never fires."""
        for field in ("exploited_sources", "sources", "stack.tags"):
            for op, value in (("in", ["cisa-kev"]), ("==", "cisa-kev"), ("!=", "cisa-kev"), (">=", 1), ("within_days", 3)):
                with self.assertRaises(sa.ConfigError, msg=(field, op)) as caught:
                    sa.validate_condition(T(field, op, value), "t", allow_stack=True)
                self.assertIn("contains", str(caught.exception), "the message points to an operator that works")
            for op, value in (("contains", "cisa-kev"), ("matches", "^cisa"), ("exists", True)):
                sa.validate_condition(T(field, op, value), "t", allow_stack=True)
                self.assertTrue(sa.evaluate(T(field, op, value), {"exploited_sources": ["cisa-kev"], "sources": ["cisa-kev"],
                                                               "stack": {"tags": ["cisa-kev"]}}))

    def test_a_rule_that_looks_further_back_than_the_sources_are_read_is_flagged(self):
        far = {"name": "far", "tier": "act_now", "when": {"any": [T("cvss", ">=", 9), {"not": T("published", "within_days", 30)}]}}
        near = {"name": "near", "tier": "act_now", "when": T("published", "within_days", 14)}
        c = sa.load_config(self.write({"products": [WIDGET], "lookback_days": 14}, {**self.RULES, "rules": [far, near]}))
        self.assertEqual(len(c["warnings"]), 1)
        self.assertIn("'far'", c["warnings"][0])
        self.assertIn("30", c["warnings"][0])
        self.assertEqual(sa.load_config(self.write({"products": [WIDGET], "lookback_days": 30}, {**self.RULES, "rules": [far, near]}))["warnings"], [])

    def test_a_product_the_user_defined_but_did_not_switch_on_is_flagged(self):
        mine = {"name": "Our CMS", "match": T("vendor", "==", "us")}
        c = sa.load_config(self.write({"run": ["Widget"], "products": [mine]}, self.RULES, [WIDGET]))
        self.assertTrue(any("Our CMS" in w for w in c["warnings"]))
        c = sa.load_config(self.write({"run": ["Widget", "Our CMS"], "products": [mine]}, self.RULES, [WIDGET]))
        self.assertEqual(c["warnings"], [])

    def test_catalog_run_selection_and_override(self):
        gadget = {"name": "Gadget", "match": T("vendor", "==", "acme")}
        off = {"name": "Old", "enabled": False, "match": T("vendor", "==", "old")}
        c = sa.load_config(self.write({"run": "*"}, self.RULES, [WIDGET, gadget, off]))
        self.assertEqual({p["name"] for p in c["products"]}, {"Widget", "Gadget"})
        c = sa.load_config(self.write({"run": ["Gadget"]}, self.RULES, [WIDGET, gadget]))
        self.assertEqual([p["name"] for p in c["products"]], ["Gadget"])
        mine = {"name": "Widget", "tags": ["mine"], "match": T("vendor", "==", "other")}
        c = sa.load_config(self.write({"run": ["Widget"], "products": [mine]}, self.RULES, [WIDGET]))
        self.assertEqual(c["products"][0]["tags"], ["mine"])   # the stack file's product replaces the catalog's
        c = sa.load_config(self.write({"run": ["Widget"]}, self.RULES, [WIDGET, gadget]), run="*")
        self.assertEqual(len(c["products"]), 2)                # caller can switch the whole catalog on


class Matching(unittest.TestCase):
    def test_vendor_and_product_must_come_from_the_same_pair(self):
        f = finding(pairs=[("Acme", "Toaster"), ("Other", "Widget Server")])
        self.assertEqual(sa.matched_products(f, [WIDGET]), [])
        f = finding(pairs=[("Other", "x"), ("ACME Corp", "widget server 2")])
        self.assertEqual([p["name"] for p, _, _ in sa.matched_products(f, [WIDGET])], ["Widget"])

    def test_title_and_exclusion_and_no_pairs(self):
        p = {"name": "P", "match": {"all": [T("vendor", "matches", "^acme"),
                                            {"any": [T("product", "matches", "widget"), T("title", "matches", r"http\.sys")]},
                                            {"not": T("product", "matches", "lite")}]}}
        self.assertTrue(sa.matched_products(finding(pairs=[("Acme", "Core")], title="HTTP.sys leak"), [p]))
        self.assertFalse(sa.matched_products(finding(pairs=[("Acme", "Widget Lite")]), [p]))
        self.assertEqual(sa.matched_products(finding(pairs=[]), [p]), [])
        keyword = {"name": "K", "match": T("text", "contains", "widget")}
        self.assertTrue(sa.matched_products(finding(pairs=[]), [keyword]))   # keyword product works without pairs

    def test_a_label_judged_once_is_not_judged_again_for_the_next_flaw(self):
        product = json.loads(json.dumps(WIDGET))
        searched = []
        real = sa.OPS["matches"]

        def counting(actual, value):
            searched.append(actual)
            return real(actual, value)
        with mock.patch.dict(sa.OPS, {"matches": counting}):
            first = sa.matched_products(finding(id="CVE-2026-1", pairs=[("Acme", "Widget Server"), ("Acme", "Toaster")]), [product])
            self.assertTrue(searched)
            searched.clear()
            second = sa.matched_products(finding(id="CVE-2026-2", pairs=[("Acme", "Toaster"), ("Acme", "Widget Server")], title="other"), [product])
        self.assertEqual(searched, [])
        for found in (first, second):
            self.assertEqual([(p["name"], vendor, label) for p, vendor, label in found], [("Widget", "Acme", "Widget Server")])

    def test_a_condition_on_other_facts_is_judged_for_every_flaw(self):
        by_title = {"name": "P", "match": {"all": [T("vendor", "matches", "^acme"), T("title", "matches", "leak")]}}
        possible = {"name": "Q", "match": T("product", "==", "Exact"),
                    "possible": {"all": [T("vendor", "==", "Acme"), T("cvss", ">=", 9)]}}
        quiet, loud = finding(pairs=[("Acme", "Core")], title="notice"), finding(pairs=[("Acme", "Core")], title="memory leak")
        self.assertEqual(sa.matched_products(quiet, [by_title]), [])
        self.assertEqual(len(sa.matched_products(loud, [by_title])), 1)
        self.assertEqual(sa.matched_products(quiet, [by_title]), [])
        low, high = finding(pairs=[("Acme", "Core")], cvss=5.0), finding(pairs=[("Acme", "Core")], cvss=9.8)
        self.assertEqual([status for *_, status in sa.product_evidence(low, [possible])], [])
        self.assertEqual([status for *_, status in sa.product_evidence(high, [possible])], ["uncertain"])

    def test_a_label_that_rules_a_product_out_settles_it_without_reading_the_flaw(self):
        product = {"name": "P", "match": {"all": [T("vendor", "matches", "^acme"),
                                                  {"any": [T("product", "matches", "widget"), T("title", "matches", "leak")]}]}}
        read = []
        real = sa.OPS["matches"]

        def counting(actual, value):
            read.append(actual)
            return real(actual, value)
        with mock.patch.dict(sa.OPS, {"matches": counting}):
            self.assertEqual(sa.matched_products(finding(pairs=[("Other", "Core")], title="memory leak"), [product]), [])
            read.clear()
            self.assertEqual(sa.matched_products(finding(pairs=[("Other", "Core")], title="another leak"), [product]), [])
            self.assertEqual(read, [])  # the vendor alone already ruled it out
            # The label cannot settle these: the title decides, flaw by flaw.
            self.assertEqual(sa.matched_products(finding(pairs=[("Acme", "Core")], title="notice"), [product]), [])
            self.assertEqual(len(sa.matched_products(finding(pairs=[("Acme", "Core")], title="memory leak"), [product])), 1)
            self.assertEqual(len(sa.matched_products(finding(pairs=[("Acme", "Widget")], title="notice"), [product])), 1)
        negated = {"name": "N", "match": {"not": {"any": [T("vendor", "==", "Other"), T("title", "matches", "leak")]}}}
        self.assertEqual(sa.matched_products(finding(pairs=[("Other", "Core")], title="notice"), [negated]), [])
        self.assertEqual(sa.matched_products(finding(pairs=[("Acme", "Core")], title="memory leak"), [negated]), [])
        self.assertEqual(len(sa.matched_products(finding(pairs=[("Acme", "Core")], title="notice"), [negated])), 1)

    def test_a_replaced_condition_is_judged_afresh(self):
        product = json.loads(json.dumps(WIDGET))
        f = finding(pairs=[("Acme", "Widget Server")])
        self.assertEqual(len(sa.matched_products(f, [product])), 1)
        product["match"] = T("product", "==", "Toaster")
        self.assertEqual(sa.matched_products(f, [product]), [])
        product["match"] = T("product", "==", "widget server")
        self.assertEqual(len(sa.matched_products(f, [product])), 1)

    def test_combine_merges_sources(self):
        a = sa.fact("euvd", "CVE-1", [("Acme", "Widget")], "", published=days_ago(5), cvss=7.5, epss=0.1)
        b = sa.fact("circl_kev", "CVE-1", [("ACME", "Widget Server")], "Nickname", cvss=9.8,
                    exploited_sources=["cisa-kev", "x"], exploited_at=days_ago(1), exploited_first_at=days_ago(2), ransomware=True)
        c = sa.fact("msrc", "CVE-1", [("Acme", "Widget")], "Other title", published=days_ago(4),
                    exploited_sources=["microsoft"], exploited_at=days_ago(4), publicly_disclosed=True,
                    vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:R")
        m = sa.combine([a, b, c])["CVE-1"]
        self.assertEqual(m["cvss"], 9.8)
        self.assertEqual(m["published"], a["published"])
        self.assertEqual(m["exploited_sources"], ["cisa-kev", "microsoft", "x"])
        self.assertEqual(m["exploited_source_count"], 3)
        self.assertEqual(m["exploited_first_at"], c["exploited_at"])   # earliest claim
        self.assertEqual(m["exploited_at"], b["exploited_at"])         # latest evidence
        self.assertTrue(m["in_cisa_kev"] and m["ransomware"] and m["publicly_disclosed"] and m["has_cve"])
        self.assertEqual(m["title"], "Nickname")
        self.assertEqual((m["attack_vector"], m["privileges_required"], m["user_interaction"]), ("local", "low", "required"))
        self.assertEqual(len(m["pairs"]), 2)   # the same vendor/product pair from two sources is kept once
        self.assertIn("Widget Server", m["text"])

    def test_a_misbehaving_source_cannot_break_merging(self):
        """Regression: a source once supplied text where a date belonged, which crashed the merge."""
        bad = sa.fact("x", 123, [("Acme", None), "junk", ("a", "b", "c"), (None, 5)], None, None,
                      published="yesterday", updated=5, cvss="high", severity=7, epss="n/a",
                      exploited_sources=None, exploited_at="soon", exploited_first_at=["x"], vector=42)
        good = sa.fact("y", "123", [("Acme", "Widget")], "T", published=days_ago(2).replace(tzinfo=None), cvss="9.1")
        m = sa.combine([bad, good])["123"]
        self.assertEqual((m["cvss"], m["epss"], m["severity"]), (9.1, None, "7"))
        self.assertIsNotNone(m["published"].tzinfo)            # dates without a time zone are treated as UTC
        self.assertIsNone(m["exploited_first_at"])
        self.assertFalse(m["exploited"])
        self.assertEqual(run([CRITICAL], [m])[0]["id"], "123")

    def test_newly_listed_date_ignores_one_catalog_backdating(self):
        """CISA adds an old flaw today that another catalog has 'listed' since 2008: it must count as newly listed."""
        old = sa.fact("circl_kev", "CVE-2008-1", [("Acme", "Widget")], exploited_sources=["backdater"],
                      exploited_at=days_ago(1), exploited_since={"backdater": days_ago(6000)})
        new = sa.fact("circl_kev", "CVE-2008-1", [("Acme", "Widget")], exploited_sources=["cisa-kev"],
                      exploited_at=days_ago(2), exploited_since={"cisa-kev": days_ago(2)})
        m = sa.combine([old, new])["CVE-2008-1"]
        self.assertEqual(m["exploited_first_at"], old["exploited_since"]["backdater"])
        self.assertEqual(m["exploited_listed_at"], new["exploited_since"]["cisa-kev"])
        rule = {"name": "r", "tier": "act_now", "when": T("exploited_listed_at", "within_days", 14)}
        self.assertEqual(len(run([rule], [m])), 1)
        legacy = dict(old); del legacy["exploited_since"]       # records cached before the field existed still merge
        self.assertEqual(sa.combine([legacy])["CVE-2008-1"]["exploited_listed_at"], old["exploited_first_at"])

    def test_records_without_an_id_are_dropped_not_merged(self):
        """Two unrelated flaws with no ID used to merge into one, so one's exploitation alerted the other's product."""
        self.assertEqual(sa.canonical_id(None, ""), "")
        exploited_elsewhere = sa.fact("c", sa.canonical_id(None), [("Other", "Thing")], exploited_sources=["x"], exploited_at=days_ago(1))
        ours_not_exploited = sa.fact("c", sa.canonical_id(""), [("Acme", "Widget Server")], cvss=5.0)
        named = sa.fact("c", "CVE-2026-1", [("Acme", "Widget Server")], cvss=5.0)
        found = sa.combine([exploited_elsewhere, ours_not_exploited, named])
        self.assertEqual(list(found), ["CVE-2026-1"])
        self.assertEqual(run([EXPLOITED], found.values()), [])

    def test_vector_parsing_is_tolerant(self):
        self.assertEqual(sa.vector_facts("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P")["user_interaction"], "passive")
        for junk in ("", None, "garbage", "AV:Z/PR:?", "CVSS:3.1/AV"):
            self.assertEqual(set(sa.vector_facts(junk).values()), {None})


EXPLOITED = {"name": "Exploited", "tier": "act_now", "when": T("exploited", "==", True), "why": "By {exploited_sources}"}
CRITICAL = {"name": "Critical", "tier": "patch_soon", "when": T("cvss", ">=", 9), "why": "CVSS {cvss} on {stack.name}"}


class Rules(unittest.TestCase):
    def test_most_urgent_tier_wins_and_why_is_filled(self):
        a = run([CRITICAL, EXPLOITED], [finding(exploited_sources=["cisa-kev"], exploited_at=days_ago(1))])
        self.assertEqual([(x["tier"], x["why"]) for x in a], [("act_now", ["By cisa-kev"])])
        a = run([CRITICAL, EXPLOITED], [finding()])
        self.assertEqual(a[0]["why"], ["CVSS 9.8 on Widget"])

    def test_one_alert_per_tier_when_escalate_only_is_off(self):
        a = run([CRITICAL, EXPLOITED], [finding(exploited_sources=["x"], exploited_at=days_ago(1))], escalate_only=False)
        self.assertEqual([x["tier"] for x in a], ["act_now", "patch_soon"])

    def test_escalation_memory(self):
        c = conf([CRITICAL, EXPLOITED])
        crit = {"tier": "patch_soon", "id": "CVE-1"}
        act = {"tier": "act_now", "id": "CVE-1"}
        self.assertTrue(sa.is_new(crit, {}, c))
        self.assertFalse(sa.is_new(crit, {"patch_soon|CVE-1": "t"}, c))
        self.assertTrue(sa.is_new(act, {"patch_soon|CVE-1": "t"}, c))      # escalation still alerts
        self.assertFalse(sa.is_new(crit, {"act_now|CVE-1": "t"}, c))       # never de-escalate
        self.assertTrue(sa.is_new(crit, {"act_now|CVE-1": "t"}, conf([], escalate_only=False)))

    def test_no_product_no_alert_and_several_products_merge(self):
        self.assertEqual(run([EXPLOITED], [finding(pairs=[("Else", "Thing")], exploited_sources=["x"])]), [])
        second = {"name": "Acme anything", "tags": [], "match": T("vendor", "matches", "^acme")}
        a = run([CRITICAL], [finding()], products=[WIDGET, second])
        self.assertEqual(a[0]["stack"], ["Widget", "Acme anything"])
        self.assertEqual(len(a), 1)

    def test_ignore_list(self):
        ig = [{"name": "accepted", "when": T("id", "in", ["CVE-2026-1000"])}]
        self.assertEqual(run([CRITICAL], [finding()], ignores=ig), [])
        self.assertEqual(len(run([CRITICAL], [finding(id="CVE-2026-2000")], ignores=ig)), 1)
        per_product = [{"when": T("stack.name", "==", "Widget")}]
        second = {"name": "Acme anything", "match": T("vendor", "matches", "^acme")}
        a = run([CRITICAL], [finding()], products=[WIDGET, second], ignores=per_product)
        self.assertEqual(a[0]["stack"], ["Acme anything"])

    def rated(self, *scores):
        """One flaw rated separately by sources named rater0, rater1, ... in the order given."""
        facts = [sa.fact(f"rater{i}", "CVE-2026-1000", [("Acme", "Widget Server")], "Widget flaw",
                         published=days_ago(1), cvss=score) for i, score in enumerate(scores)]
        return next(iter(sa.combine(facts).values()))

    def test_ignore_sets_aside_only_the_evidence_it_matches(self):
        low = [{"name": "low scores", "when": T("cvss", "<", 4)}]
        for scores in ((9.8, 3.1), (3.1, 9.8)):
            alerts = run([CRITICAL], [self.rated(*scores)], ignores=low)
            self.assertEqual([a["id"] for a in alerts], ["CVE-2026-1000"],
                             f"a low rating must not silence another source's critical one {scores}")
        self.assertEqual(run([CRITICAL], [self.rated(3.1, 2.0)], ignores=low), [])

    def test_other_evidence_does_not_revive_what_an_ignore_removed(self):
        distrusted = [{"name": "distrusted", "when": T("assessment_source", "==", "rater0")}]
        self.assertEqual(run([CRITICAL], [self.rated(9.8, 3.1)], ignores=distrusted), [],
                         "only the ignored source rates it critical, so nothing may alert")
        self.assertEqual(len(run([CRITICAL], [self.rated(3.1, 9.8)], ignores=distrusted)), 1)

    def test_ignores_that_together_remove_all_evidence_silence_the_product_and_are_named(self):
        both = [{"name": "low scores", "when": T("cvss", "<", 4)},
                {"name": "distrusted", "when": T("assessment_source", "==", "rater0")}]
        f = self.rated(9.8, 3.1)
        c = conf([CRITICAL], ignores=both)
        self.assertEqual(sa.apply_rules({f["id"]: f}, c), [])
        text = self.explain_text(f, c)
        self.assertIn("IGNORED by 'low scores', 'distrusted'", text)
        self.assertNotIn("FIRES", text)

    def test_explain_reports_evidence_set_aside_when_a_rule_still_fires(self):
        f = self.rated(9.8, 3.1)
        text = self.explain_text(f, conf([CRITICAL], ignores=[{"name": "low scores", "when": T("cvss", "<", 4)}]))
        self.assertIn("ignore 'low scores' set aside 1 of 2", text)
        self.assertIn("rule 'Critical': FIRES -> patch_soon", text)

    def test_entries_sharing_a_name_add_up_what_they_set_aside(self):
        unnamed = [{"when": T("cvss", "==", 2)}, {"when": T("cvss", "==", 3)}]
        text = self.explain_text(self.rated(10, 3, 2), conf([CRITICAL], ignores=unnamed))
        self.assertIn("ignore 'ignore entry' set aside 2 of 3", text)
        self.assertIn("rule 'Critical': FIRES -> patch_soon", text)

    def explain_text(self, f, c):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sa.explain(f["id"], {f["id"]: f}, c)
        return out.getvalue()

    def test_explain_agrees_with_the_engine(self):
        f = finding()
        ignoring = conf([CRITICAL], ignores=[{"name": "accepted", "when": T("id", "in", [f["id"]])}])
        text = self.explain_text(f, ignoring)
        self.assertEqual(sa.apply_rules({f["id"]: f}, ignoring), [])
        self.assertIn("IGNORED by 'accepted'", text)
        self.assertNotIn("FIRES", text, "an ignored flaw must not be reported as firing")
        text = self.explain_text(f, conf([CRITICAL, EXPLOITED]))
        self.assertIn("rule 'Critical': FIRES -> patch_soon", text)
        self.assertIn("rule 'Exploited': no", text)

    def test_time_tests_follow_the_engine_clock(self):
        """The back test replays history by moving the clock; date tests must be relative to it."""
        f = finding(published=days_ago(20))
        recent = T("published", "within_days", 14)
        self.assertFalse(sa.evaluate(recent, f))
        with mock.patch.object(sa, "clock", lambda: days_ago(10)):
            self.assertTrue(sa.evaluate(recent, f))
            self.assertFalse(sa.evaluate(T("published", "older_than_days", 14), f))

    def test_ordering_and_missing_why(self):
        a = run([{"name": "No why", "tier": "watch", "when": T("cvss", ">=", 1)}, EXPLOITED],
                [finding(id="CVE-A", published=days_ago(9)), finding(id="CVE-B", published=days_ago(1)),
                 finding(id="CVE-C", exploited_sources=["x"], exploited_at=days_ago(5))])
        self.assertEqual([x["id"] for x in a], ["CVE-C", "CVE-B", "CVE-A"])
        self.assertEqual(a[1]["why"], ["No why"])
        self.assertEqual(sa.render("{nope} {stack.name} {cvss} {exploited_sources}", {"cvss": None, "exploited_sources": []}),
                         "n/a n/a n/a n/a")
        self.assertEqual(sa.render("braces {not a field} stay", {}), "braces {not a field} stay")


class PoliciesAsData(unittest.TestCase):
    """Different organisations' policies, each written only as data."""

    def tiers_of(self, rules, f, **kw):
        return [a["tier"] for a in run(rules, [f], **kw)]

    def test_two_source_confirmation(self):
        rule = {"name": "r", "tier": "act_now", "when": T("exploited_source_count", ">=", 2)}
        self.assertEqual(self.tiers_of([rule], finding(exploited_sources=["a"])), [])
        self.assertEqual(self.tiers_of([rule], finding(exploited_sources=["a", "b"])), ["act_now"])

    def test_trust_only_named_catalogs(self):
        rule = {"name": "r", "tier": "act_now", "when": T("exploited_sources", "matches", ["^cisa-kev$", "^microsoft$"])}
        self.assertEqual(self.tiers_of([rule], finding(exploited_sources=["previdian"])), [])
        self.assertEqual(self.tiers_of([rule], finding(exploited_sources=["previdian", "cisa-kev"])), ["act_now"])

    def test_per_product_and_per_tag_thresholds(self):
        rules = [{"name": "edge", "tier": "patch_soon", "when": {"all": [T("stack.tags", "contains", "internet-facing"), T("cvss", ">=", 7)]}},
                 {"name": "rest", "tier": "patch_soon", "when": {"all": [{"not": T("stack.tags", "contains", "internet-facing")}, T("cvss", ">=", 9.5)]}},
                 {"name": "one product", "tier": "watch", "when": {"all": [T("stack.name", "==", "Internal"), T("cvss", ">=", 4)]}}]
        internal = {"name": "Internal", "tags": [], "match": T("vendor", "matches", "^acme")}
        self.assertEqual(self.tiers_of(rules, finding(cvss=7.2)), ["patch_soon"])
        self.assertEqual(self.tiers_of(rules, finding(cvss=7.2), products=[internal]), ["watch"])
        self.assertEqual(self.tiers_of(rules, finding(cvss=9.6), products=[internal]), ["patch_soon"])

    def test_remote_unauthenticated_only(self):
        rule = {"name": "r", "tier": "patch_soon", "when": {"all": [
            T("attack_vector", "==", "network"), T("privileges_required", "==", "none"), T("user_interaction", "==", "none")]}}
        self.assertEqual(self.tiers_of([rule], finding()), ["patch_soon"])
        self.assertEqual(self.tiers_of([rule], finding(vector="CVSS:3.1/AV:L/PR:N/UI:N")), [])
        self.assertEqual(self.tiers_of([rule], finding(vector="")), [])        # unknown path does not pass

    def test_ransomware_gets_its_own_tier(self):
        tiers_backup = dict(TIERS)
        TIERS["emergency"] = {"rank": 0, "label": "EMERGENCY"}
        try:
            rules = [EXPLOITED, {"name": "ransom", "tier": "emergency", "when": T("ransomware", "==", True)}]
            self.assertEqual(self.tiers_of(rules, finding(exploited_sources=["x"], ransomware=True)), ["emergency"])
            self.assertEqual(self.tiers_of(rules, finding(exploited_sources=["x"])), ["act_now"])
        finally:
            TIERS.clear(); TIERS.update(tiers_backup)

    def test_keyword_rule_and_advisories_without_a_cve(self):
        rule = {"name": "r", "tier": "watch", "when": {"all": [T("has_cve", "==", False), T("text", "matches", r"remote code execution")]}}
        self.assertEqual(self.tiers_of([rule], finding(id="GHSA-xxxx-yyyy-zzzz")), ["watch"])
        self.assertEqual(self.tiers_of([rule], finding()), [])

    def test_unscored_flaws_can_be_caught_explicitly(self):
        rule = {"name": "r", "tier": "watch", "when": {"all": [T("cvss", "exists", False), T("published", "within_days", 7)]}}
        self.assertEqual(self.tiers_of([rule], finding(cvss=None)), ["watch"])
        self.assertEqual(self.tiers_of([CRITICAL], finding(cvss=None)), [])   # and are never silently 'critical'

    def test_time_windows(self):
        fresh = {"name": "r", "tier": "act_now", "when": T("exploited_first_at", "within_days", 14)}
        self.assertEqual(self.tiers_of([fresh], finding(exploited_sources=["x"], exploited_at=days_ago(3))), ["act_now"])
        self.assertEqual(self.tiers_of([fresh], finding(exploited_sources=["x"], exploited_at=days_ago(40))), [])
        stale = {"name": "r", "tier": "watch", "when": {"all": [T("published", "older_than_days", 30), T("exploited", "==", False)]}}
        self.assertEqual(self.tiers_of([stale], finding(published=days_ago(45))), ["watch"])


FIXTURES = HERE / "fixtures"


def shipped(run="*"):
    """Fixed catalog and rule samples, isolated from all deployment files."""
    return sa.load_config(FIXTURES / "stack.json", run=run)


class SamplePolicy(unittest.TestCase):
    def test_server_products_match_upstream_disclosures_and_exploitation(self):
        cfg = shipped()
        for vendor, label, name in (("F5", "NGINX Open Source", "nginx"),
                                    ("Linux", "Kernel", "Linux kernel"),
                                    ("Linux", "Linux Kernel", "Linux kernel"),
                                    ("OpenBSD", "OpenSSH", "OpenSSH"),
                                    ("OpenSSH", "Portable OpenSSH", "OpenSSH")):
            with self.subTest(label=label):
                issue = finding(pairs=[(vendor, label)])
                notices = sa.apply_rules({issue["id"]: issue}, cfg)
                expected = [] if name == "Linux kernel" else [([name], "patch_soon")]
                self.assertEqual([(a["stack"], a["tier"]) for a in notices], expected)
                exploited = finding(pairs=[(vendor, label)], cvss=None,
                                    exploited_sources=["cisa-kev"], exploited_at=NOW)
                urgent, = sa.apply_rules({exploited["id"]: exploited}, cfg)
                self.assertEqual((urgent["stack"], urgent["tier"]), ([name], "act_now"))

    def test_linux_waits_for_exploitation_without_silencing_other_products(self):
        cfg = shipped(["Linux kernel", "OpenSSH"])
        state = {"seen": {}, "flaws": {}, "listings": {}}
        vid = "CVE-2026-1000"
        kernel = [("Linux", "Kernel")]
        disclosure = sa.fact("euvd", vid, kernel, cvss=9.8, published=NOW)
        notice = dict(sa.fact("zero_wire", vid, kernel), advisory_source="zero_wire", advised_at=NOW)
        _, initial = sa.judge(cfg, state, [disclosure, notice], NOW, False)
        self.assertEqual(initial, [])
        shared = finding(pairs=kernel + [("OpenBSD", "OpenSSH")])
        alert, = sa.apply_rules({shared["id"]: shared}, cfg)
        self.assertEqual((alert["stack"], alert["tier"]), (["OpenSSH"], "patch_soon"))
        listed = sa.fact("cisa", vid, [], exploited_sources=["cisa-kev"], exploited_at=NOW)
        _, later = sa.judge(cfg, state, [listed], NOW, False)
        self.assertEqual([(a["stack"], a["tier"]) for a in later], [(["Linux kernel"], "act_now")])

    def test_generic_linux_label_needs_kernel_evidence(self):
        cfg = shipped(["Linux kernel"])
        for title, description, expected in (
                ("BPF fix", "In the Linux kernel, the following vulnerability has been resolved", [["Linux kernel"]]),
                ("Linux kernel memory corruption", "", [["Linux kernel"]]),
                ("Certificate validation issue in a Linux application", "", [])):
            with self.subTest(title=title):
                row = sa.fact("euvd", "CVE-2026-1000", [("Linux", "Linux")], title, description,
                              exploited_sources=["cisa-kev"], exploited_at=NOW)
                self.assertEqual([a["stack"] for a in sa.apply_rules(sa.combine([row]), cfg)], expected)

    def test_openssh_excludes_other_ssh_products(self):
        cfg = shipped(["OpenSSH"])
        for pair in (("OpenBSD", "OpenSMTPD"), ("Other", "OpenSSH"), ("OpenBSD", "OpenSSH key manager")):
            with self.subTest(pair=pair):
                issue = finding(pairs=[pair])
                self.assertEqual(sa.apply_rules({issue["id"]: issue}, cfg), [])

    def test_confirmation_respects_the_windows_exploitation_rule(self):
        for policy in ("disabled", "two sources", "default"):
            with self.subTest(policy=policy):
                cfg = shipped(["Windows", "FortiGate / FortiOS"])
                rule = next(r for r in cfg["rules"] if r["name"] == "Windows: exploited in the wild")
                if policy == "disabled":
                    cfg["rules"].remove(rule)
                elif policy == "two sources":
                    rule["when"]["all"].append(T("exploited_source_count", ">=", 2))
                state = {"flaws": {}, "seen": {}, "listings": {}}
                vid = "CVE-2026-1234"
                first = sa.fact("feed", vid, [("Fortinet", "Multiple Products")],
                                exploited_sources=["catalog"], exploited_at=days_ago(1))
                with sa.clock_set(days_ago(1)):
                    _, review = sa.judge(cfg, state, [first], days_ago(1), False)
                self.assertEqual([a["tier"] for a in review], ["verify"])
                state["seen"]["verify|" + vid] = days_ago(1).isoformat()
                update = sa.fact("feed", vid, [("Microsoft", "Windows 11")],
                                 exploited_sources=["catalog"], exploited_at=days_ago(1))
                _, alerts = sa.judge(cfg, state, [update], NOW, False)
                self.assertEqual([a["tier"] for a in alerts], ["act_now"] if policy == "default" else [])

    def test_later_catalog_is_corroboration_not_a_fresh_exploit(self):
        cfg = shipped(["Windows", "FortiGate / FortiOS"])
        state = {"flaws": {}, "seen": {}, "listings": {}}
        pairs = [("Microsoft", "Windows 11"), ("Fortinet", "FortiOS")]
        first = sa.fact("list", "CVE-2026-1234", pairs, exploited_sources=["original"],
                        exploited_at=days_ago(50), listing_complete=True)
        second = sa.fact("other", first["id"], [], exploited_sources=["additional"],
                         exploited_at=NOW, listing_complete=True)
        with sa.clock_set(days_ago(2)):
            self.assertFalse(sa.judge(cfg, state, [first], days_ago(2), True)[1])
        findings, alerts = sa.judge(cfg, state, [second], NOW, False)
        self.assertEqual(findings[first["id"]]["exploited_listed_at"], NOW)
        self.assertEqual([a["tier"] for a in alerts], [])

    def test_explanation_names_the_first_catalog_and_distinguishes_corroboration(self):
        cfg = shipped(["Windows"])
        cfg["cfg"]["delivery"] = {"timeline_labels": {"original":"Original catalog"}}
        state = {"flaws": {}, "seen": {}, "listings": {}}
        row = sa.fact("feed", "CVE-2026-1234", [("Microsoft", "Windows 11")],
                      exploited_sources=["later", "original"], exploited_at=NOW,
                      exploited_since={"original": days_ago(2), "later": NOW})
        _, alerts = sa.judge(cfg, state, [row], NOW, False)
        item, = alerts
        self.assertIn("Original catalog on 2026-12-11", item["why"][0])
        self.assertIn("corroborated by later", item["timeline"])

    def test_confirmation_of_an_old_exploited_issue_explains_the_new_product_match(self):
        cfg = shipped(["FortiGate / FortiOS"])
        vid = "CVE-2026-1234"
        state = {"flaws": {}, "seen": {"verify|" + vid: days_ago(30).isoformat()},
                 "listings": {}, "unresolved": {vid: {"since": days_ago(30).isoformat()}}}
        row = sa.fact("vendor", vid, [("Fortinet", "FortiOS")], exploited_sources=["catalog"],
                      exploited_at=days_ago(30))
        _, alerts = sa.judge(cfg, state, [row], NOW, False)
        item, = alerts
        self.assertEqual(item["tier"], "act_now")
        self.assertIn("Product match confirmed on 2026-12-13", item["why"][0])

    def test_confirmation_during_the_listing_window_explains_escalation(self):
        cfg = shipped(["FortiGate / FortiOS"])
        vid = "CVE-2026-1234"
        state = {"flaws": {}, "seen": {}, "listings": {}}
        row = sa.fact("list", vid, [("Fortinet", "Multiple Products")],
                      exploited_sources=["catalog"], exploited_at=days_ago(1))
        with sa.clock_set(days_ago(1)):
            _, earlier = sa.judge(cfg, state, [row], days_ago(1), False)
        self.assertEqual([a["tier"] for a in earlier], ["verify"])
        state["seen"]["verify|" + vid] = days_ago(1).isoformat()
        _, alerts = sa.judge(cfg, state, [sa.fact("vendor", vid, [("Fortinet", "FortiOS")])], NOW, False)
        item, = alerts
        self.assertEqual(item["tier"], "act_now")
        self.assertIn("Product match confirmed on 2026-12-13", " ".join(item["why"]))

    def test_run_list_decides_which_catalog_products_can_alert(self):
        windows_flaw = finding(pairs=[("Microsoft", "Windows Server 2022")], exploited_sources=["cisa-kev"], exploited_at=days_ago(1))
        php_only = shipped(["PHP"])
        self.assertEqual([p["name"] for p in php_only["products"]], ["PHP"])
        self.assertEqual(run(php_only["rules"], [windows_flaw], products=php_only["products"]), [])
        both = shipped(["PHP", "Windows"])
        self.assertEqual([a["stack"] for a in run(both["rules"], [windows_flaw], products=both["products"])], [["Windows"]])
        self.assertGreater(len(shipped()["products"]), 50, "'*' switches on the whole catalog")

    def test_php_and_openssh_need_exploitation_or_at_least_eight(self):
        cfg = shipped(["PHP", "OpenSSH"])
        for pair in (("PHP Group", "PHP"), ("OpenBSD", "OpenSSH")):
            with self.subTest(product=pair):
                for score in (None, 7.9):
                    row = sa.fact("zero_wire", "CVE-2026-1234", [pair], cvss=score, published=NOW)
                    row.update(advisory_source="zero_wire", advised_at=NOW)
                    self.assertEqual(sa.apply_rules(sa.combine([row]), cfg), [])
                remote = finding(pairs=[pair], cvss=7.9)
                self.assertEqual(sa.apply_rules({remote["id"]:remote}, cfg), [])
                local = finding(pairs=[pair], cvss=8.0, vector=None)
                notices = sa.apply_rules({local["id"]:local}, cfg)
                self.assertEqual([(a["stack"],a["tier"]) for a in notices], [([pair[1]], "patch_soon")])
                known = finding(pairs=[pair], cvss=None, exploited_sources=["cisa-kev"], exploited_at=NOW)
                self.assertEqual([a["tier"] for a in sa.apply_rules({known["id"]:known}, cfg)], ["act_now"])

    def test_selected_advisory_warns_early_without_claiming_exploitation(self):
        cfg = shipped(["nginx"])
        row = sa.fact("zero_wire", "CVE-2026-1234", [("F5", "NGINX")])
        row.update(advisory_source="zero_wire", advised_at=days_ago(1))
        self.assertEqual([a["tier"] for a in sa.apply_rules(sa.combine([row]), cfg)], ["patch_soon"])
        row["advised_at"] = days_ago(25)
        self.assertEqual(sa.apply_rules(sa.combine([row]), cfg), [])

    def test_windows_has_its_own_exploited_rule(self):
        """Windows exploitation alerts come from the Windows rule only, so it can be tuned without touching the rest."""
        c = shipped()
        listed = dict(exploited_sources=["cisa-kev"], exploited_at=days_ago(1), cvss=7.0, vector="CVSS:3.1/AV:L/PR:L/UI:N")
        win = run(c["rules"], [finding(pairs=[("Microsoft", "Windows Server 2022")], **listed)], products=c["products"])
        self.assertEqual([(a["tier"], a["rules"]) for a in win], [("act_now", ["Windows: exploited in the wild"])])
        other = run(c["rules"], [finding(pairs=[("Fortinet", "FortiOS")], **listed)], products=c["products"])
        self.assertEqual([(a["tier"], a["rules"]) for a in other], [("act_now", ["Exploited in the wild"])])
        both = run(c["rules"], [finding(pairs=[("Microsoft", "Windows 11"), ("Microsoft", "Exchange Server 2019")], **listed)],
                   products=c["products"])
        self.assertEqual(both[0]["rules"], ["Windows: exploited in the wild", "Exploited in the wild"])
        self.assertEqual(both[0]["stack"], ["Windows", "Exchange Server"])

    def test_auto_updating_software_alerts_only_when_exploited(self):
        """Browsers update themselves, so a critical disclosure alone is noise; exploitation still alerts."""
        c = shipped()
        tiers = lambda pairs, **facts: [a["tier"] for a in run(c["rules"], [finding(pairs=pairs, **facts)], products=c["products"])]
        exploited = dict(exploited_sources=["cisa-kev"], exploited_at=days_ago(1))
        for pair in (("Google", "Chrome"), ("Microsoft", "Edge (Chromium-based)"), ("Mozilla", "Firefox")):
            self.assertEqual(tiers([pair], cvss=9.8), [], pair)
            self.assertEqual(tiers([pair], cvss=9.8, **exploited), ["act_now"], pair)
        self.assertEqual(tiers([("Fortinet", "FortiOS")], cvss=9.8), ["patch_soon"])   # ordinary products unaffected

    def test_shipped_products_do_not_overlap_by_accident(self):
        whole = shipped()
        cases = {("Microsoft", "Azure Linux 3.0"): [], ("phpMyAdmin", "phpMyAdmin"): [],
                 ("Fortinet", "FortiOS"): ["FortiGate / FortiOS"], ("Fortinet", "FortiAnalyzer"): ["Fortinet (other products)"],
                 ("Weblizar - WordPress Themes & Plugin", "Newsletter"): [], ("WordPress Foundation", "WordPress"): ["WordPress core"],
                 ("Cisco", "Cisco Secure Email"): ["Cisco (other products)"], ("Microsoft", "Dynamics 365"): ["Microsoft (other products)"],
                 ("Microsoft", "Windows Server 2022"): ["Windows"], ("Cisco", "Cisco IOS XE Software"): ["Cisco IOS / IOS XE"],
                 ("Adobe", "Acrobat Reader"): ["Adobe Acrobat / Reader"], ("Google", "Chromium V8"): ["Google Chrome / Chromium"]}
        for pair, expected in cases.items():
            got = [p["name"] for p, _, _ in sa.matched_products(finding(pairs=[pair], title="x"), whole["products"])]
            self.assertEqual(got, expected, pair)


class MicrosoftSource(unittest.TestCase):
    """Microsoft marks a flaw 'Exploited' without dating the mark; the date has to come from its revision notes."""

    NEWLY_LISTED = T("exploited_listed_at", "within_days", 14)

    def read(self, exploited, *revisions):
        """revisions: (days ago, note). Returns the single combined finding Microsoft's document produces."""
        doc = {"ProductTree": {"FullProductName": [{"ProductID": "7", "Value": "Windows Server 2022"}]},
               "Vulnerability": [{
                   "CVE": "CVE-2026-5000", "Title": {"Value": "Windows flaw"},
                   "RevisionHistory": [{"Number": str(i), "Date": days_ago(age).isoformat(), "Description": {"Value": note}}
                                       for i, (age, note) in enumerate(revisions, 1)],
                   "ProductStatuses": [{"ProductID": ["7"], "Type": 3}],
                   "Threats": [{"Type": 1, "Description": {"Value": f"Publicly Disclosed:No;Exploited:{exploited}"}}],
                   "CVSSScoreSets": [{"BaseScore": 8.1, "Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N"}]}]}
        return sa.combine(sa.msrc_facts(doc, days_ago(30)))["CVE-2026-5000"]

    def age_of(self, when):
        return round((NOW - when).total_seconds() / 86400)

    def test_exploited_at_release_is_listed_from_the_release_date(self):
        f = self.read("Yes", (3, "<p>Information published.</p>"))
        self.assertEqual(f["exploited_sources"], ["microsoft"])
        self.assertEqual(self.age_of(f["exploited_listed_at"]), 3)
        self.assertTrue(sa.evaluate(self.NEWLY_LISTED, f))

    def test_informational_scoring_and_attack_vector_edits_do_not_move_the_mark(self):
        f = self.read("Yes", (8, "Information published."),
                      (2, "Updated the attack vector."),
                      (0, "CVSS vector modified to correct the temporal Exploit Code Maturity setting."))
        self.assertEqual(f["exploited_listed_at"],days_ago(8))

    def test_exploited_flag_correction_is_dated_separately_from_vector_edits(self):
        f = self.read("Yes", (18,"Information published."),
                      (5,"Corrected the Exploitability Index, Exploited flag and CVSS vector."))
        self.assertEqual(f["exploited_listed_at"],days_ago(5))

    def test_mark_added_later_is_listed_from_the_revision_that_reports_attacks(self):
        f = self.read("Yes", (60, "<p>Information published.</p>"),
                      (1, "<p>As of today, Microsoft had reliable evidence of observed attacks against exploitation of this vulnerability.</p>"))
        self.assertEqual(self.age_of(f["published"]), 60)
        self.assertEqual(self.age_of(f["exploited_listed_at"]), 1)
        self.assertTrue(sa.evaluate(self.NEWLY_LISTED, f), "a flaw marked exploited yesterday must count as newly listed")

    def entry(self, identifier, title, product, age=2):
        return {"CVE": identifier, "Title": {"Value": title},
                "RevisionHistory": [{"Date": days_ago(age).isoformat()}],
                "ProductStatuses": [{"ProductID": [product], "Type": 3}],
                "CVSSScoreSets": [{"BaseScore": 7.4}]}

    def document(self, *entries):
        return {"ProductTree": {"FullProductName": [{"ProductID": "win", "Value": "Windows Server 2022"},
                                                    {"ProductID": "lin", "Value": "samba on Azure Linux 4.0"}]},
                "Vulnerability": list(entries)}

    def judge(self, state, rows):
        windows = {"name": "Windows", "match": T("product", "matches", "^windows")}
        cfg = {**conf([{"name": "exploited", "tier": "act_now", "when": T("exploited", "==", True)}], [windows]), "cfg": {}}
        alerts = sa.judge(cfg, state, rows, NOW, False)[1]
        state["seen"].update({sa.alert_key(a): NOW.isoformat() for a in alerts})
        return [(a["id"], a["stack"]) for a in alerts]

    def test_advisory_naming_a_cve_adds_its_products_to_reports_about_that_cve(self):
        cve, state = "CVE-2026-5001", {"seen": {}, "pending": {}, "flaws": {}, "listings": {}}
        advisory = self.entry("ADV260099", f"Signing nonce reuse ({cve})", "win")
        # State written before the two identifiers were linked.
        self.assertEqual(self.judge(state, [sa.fact("msrc", "ADV260099", [("Microsoft", "Windows Server 2022")])]), [])
        listing = sa.fact("catalog", cve, [("Samba", "Samba")], exploited_sources=["kev"], exploited_at=days_ago(1))
        self.assertEqual(self.judge(state, [listing]), [])
        rows = sa.msrc_facts(self.document(advisory), days_ago(14))
        self.assertEqual(self.judge(state, rows), [(cve, ["Windows"])])
        self.assertEqual(self.judge(state, rows), [])

    def test_later_revision_of_the_cve_entry_keeps_products_from_the_advisory(self):
        cve, state = "CVE-2026-5001", {"seen": {}, "pending": {}, "flaws": {}, "listings": {}}
        both = self.document(self.entry("ADV260099", f"Signing nonce reuse ({cve})", "win"), self.entry(cve, "Samba flaw", "lin"))
        self.judge(state, sa.msrc_facts(both, days_ago(14)))
        # The advisory has left the reading window by the time the other entry is revised.
        self.judge(state, sa.msrc_facts(self.document(self.entry(cve, "Samba flaw, revised", "lin", 0)), days_ago(1)))
        self.judge(state, sa.msrc_facts(self.document(self.entry(cve, "Samba flaw, revised", "lin", 0)), days_ago(1)))
        self.assertEqual(sorted(r["title"] for r in state["evidence"][cve]),
                         ["Samba flaw, revised", f"Signing nonce reuse ({cve})"])
        listing = sa.fact("catalog", cve, [("Samba", "Samba")], exploited_sources=["kev"], exploited_at=NOW)
        self.assertEqual(self.judge(state, [listing]), [(cve, ["Windows"])])

    CRITICAL = {"name": "critical", "tier": "patch_soon", "when": T("cvss", ">=", 9)}
    NEWLY_EXPLOITED = {"name": "exploited", "tier": "act_now", "when": T("exploited_first_at", "within_days", 14)}
    CVE = "CVE-2026-5001"

    def policy(self, *ignores):
        windows = {"name": "Windows", "match": T("product", "matches", "^windows")}
        web = {"name": "IIS", "match": {"all": [T("product", "matches", "^windows"), T("title", "matches", "HTTP[.]sys")]}}
        kernel = {"name": "Linux kernel", "match": T("vendor", "==", "Linux")}
        return {**conf([self.NEWLY_EXPLOITED, self.CRITICAL], [windows, web, kernel], ignores=ignores), "cfg": {}}

    def advisory(self, title, score=9.8, exploited=False, age=0, product="win"):
        entry = {**self.entry("ADV260099", title, product, age), "CVSSScoreSets": [{"BaseScore": score}]}
        if exploited:
            entry["Threats"] = [{"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes"}}]
        return sa.msrc_facts(self.document(entry), days_ago(900))

    def sent(self, state, rows, cfg=None):
        alerts = sa.judge(cfg or self.policy(), state, rows, NOW, False)[1]
        state["seen"].update({sa.alert_key(a): NOW.isoformat() for a in alerts})
        return [(a["tier"], a["id"], a["stack"]) for a in alerts]

    def fresh(self):
        return {"seen": {}, "pending": {}, "flaws": {}, "listings": {}}

    def test_critical_advisory_alerts_although_its_cve_was_already_sent_for_another_product(self):
        state = self.fresh()
        kernel = sa.fact("catalog", self.CVE, [("Linux", "Kernel")], exploited_sources=["kev"], exploited_at=days_ago(1))
        self.assertEqual(self.sent(state, [kernel]), [("act_now", self.CVE, ["Linux kernel"])])
        self.assertEqual(self.sent(state, self.advisory(f"SMB flaw ({self.CVE})")),
                         [("patch_soon", "ADV260099", ["Windows"])])

    def test_advisory_leaves_a_stored_link_that_filed_it_under_the_cve(self):
        state = self.fresh()
        state.update(aliases={"ADV260099": self.CVE}, seen={f"act_now|{self.CVE}": NOW.isoformat()})
        self.assertEqual(self.sent(state, self.advisory(f"SMB flaw ({self.CVE})")),
                         [("patch_soon", "ADV260099", ["Windows"])])

    def test_exploited_advisory_keeps_its_own_date_when_its_cve_was_listed_long_ago(self):
        state = self.fresh()
        listed = sa.fact("catalog", self.CVE, [("Samba", "Samba")], exploited_sources=["kev"], exploited_at=days_ago(20))
        self.assertEqual(self.sent(state, [listed]), [])
        self.assertIn(("act_now", "ADV260099", ["Windows"]),
                      self.sent(state, self.advisory(f"SMB flaw ({self.CVE})", 7.8, exploited=True)))

    def test_advisory_exploited_long_ago_is_not_announced_as_new_through_its_cve(self):
        state = self.fresh()
        own = sa.msrc_facts(self.document(self.entry(self.CVE, "SMB flaw", "win")), days_ago(14))
        self.assertEqual(self.sent(state, own), [])
        self.assertEqual(self.sent(state, self.advisory(f"SMB guidance ({self.CVE})", 6.5, exploited=True, age=300)), [])

    def test_product_recognised_by_title_is_found_in_an_advisory_about_a_known_cve(self):
        state = self.fresh()
        own = sa.msrc_facts(self.document(self.entry(self.CVE, "Stream reset flaw", "win")), days_ago(14))
        self.sent(state, own)
        self.assertEqual(self.sent(state, self.advisory(f"HTTP.sys request smuggling ({self.CVE})")),
                         [("patch_soon", "ADV260099", ["Windows", "IIS"])])

    def test_ignore_entry_covers_only_the_identifier_it_names(self):
        ignoring = lambda vid: self.policy({"name": "accepted", "when": T("id", "in", [vid])})
        rows = self.advisory(f"SMB flaw ({self.CVE})")
        self.assertEqual(self.sent(self.fresh(), rows, ignoring("ADV260099")), [])
        self.assertEqual(self.sent(self.fresh(), rows, ignoring(self.CVE)), [("patch_soon", "ADV260099", ["Windows"])])

    def test_correcting_the_cve_an_advisory_names_withdraws_its_products_from_the_old_one(self):
        other = "CVE-2026-5002"
        listing = lambda vid: sa.fact("catalog", vid, [("Samba", "Samba")], exploited_sources=["kev"], exploited_at=NOW)
        for title, linked in ((f"SMB flaw ({other})", [("act_now", other, ["Windows"])]), ("SMB flaw", [])):
            with self.subTest(title=title):
                state = self.fresh()
                self.sent(state, self.advisory(f"SMB flaw ({self.CVE})", 5))
                self.sent(state, self.advisory(title, 5))
                self.assertEqual(self.sent(state, [listing(self.CVE)]), [], "the advisory no longer names this CVE")
                self.assertEqual(self.sent(state, [listing(other)]), linked)

    def test_advisory_naming_no_cve_or_several_keeps_its_own_identifier(self):
        for title in ("Guidance on relayed mail", "Hardening for CVE-2026-5001 and CVE-2026-5002"):
            rows = sa.msrc_facts(self.document(self.entry("ADV260099", title, "win")), days_ago(14))
            self.assertEqual([r["id"] for r in rows], ["ADV260099"], title)

    def test_cve_entry_mentioning_another_cve_keeps_its_own_identifier(self):
        rows = sa.msrc_facts(self.document(self.entry("CVE-2026-5003", "Incomplete fix for CVE-2026-5001", "win")), days_ago(14))
        self.assertEqual([r["id"] for r in rows], ["CVE-2026-5003"])

    def test_old_exploited_flaw_revised_for_another_reason_is_not_newly_listed(self):
        f = self.read("Yes", (400, "<p>Information published.</p>"), (2, "<p>Updated FAQ information. This is an informational change only.</p>"))
        self.assertEqual(self.age_of(f["exploited_listed_at"]), 400)
        self.assertFalse(sa.evaluate(self.NEWLY_LISTED, f))

    def test_one_failed_monthly_document_keeps_the_others(self):
        month = lambda cve: {"Vulnerability": [{"CVE": cve, "Title": {"Value": "t"},
                                                "RevisionHistory": [{"Date": days_ago(2).isoformat(), "Description": {"Value": "x"}}]}]}
        recent = days_ago(1).isoformat()
        fake, _ = serve({"/updates": {"value": [{"CvrfUrl": "https://m.test/doc/a", "CurrentReleaseDate": recent},
                                                 {"CvrfUrl": "https://m.test/doc/b", "CurrentReleaseDate": recent},
                                                 {"CvrfUrl": "https://m.test/doc/c", "CurrentReleaseDate": recent}]},
                         "/doc/a": month("CVE-2026-1"), "/doc/b": OSError("timeout"), "/doc/c": month("CVE-2026-3")})
        with mock.patch.object(sa, "http_json", fake), self.assertRaises(sa.PartialSourceError) as caught:
            sa.src_msrc({}, [], days_ago(14), 5)
        self.assertEqual(sorted(f["id"] for f in caught.exception.facts), ["CVE-2026-1", "CVE-2026-3"])

    def test_a_note_about_attacks_does_not_make_an_unmarked_flaw_exploited(self):
        f = self.read("No", (5, "<p>Information published.</p>"), (1, "<p>Updated the exploitability assessment.</p>"))
        self.assertFalse(f["exploited"])
        self.assertIsNone(f["exploited_listed_at"])


class EuDatabaseSource(unittest.TestCase):
    """The source must hand the rules every flaw the database has for a vendor, whatever its score."""

    def item(self, cve, score):
        return {"id": "EUVD-" + cve, "aliases": cve + "\n", "description": "d", "baseScore": score,
                "datePublished": days_ago(2).strftime("%b %d, %Y, %I:%M:%S %p"),
                "baseScoreVector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N",
                "enisaIdProduct": [{"product": {"name": "Widget", "vendor": {"name": "Acme"}}}]}

    def fetch(self, opts, pages):
        """Serve `pages` (lists of items) in order; return (facts, query of each request)."""
        import urllib.parse
        queries = []

        def fake(url, timeout, headers=None):
            queries.append(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)))
            n = int(queries[-1]["page"])
            return {"items": pages[n] if n < len(pages) else []}
        with mock.patch.object(sa, "http_json", fake):
            return sa.src_euvd({"pause_seconds":0, **opts}, [], NOW, 5), queries

    def test_score_filters_are_rejected_before_fetching(self):
        with self.assertRaisesRegex(sa.ConfigError, "fetch_min_cvss"):
            sa.check_settings({"sources":{"euvd":{"fetch_min_cvss":7.5}}})

    def test_a_low_scored_flaw_reaches_the_rules(self):
        facts, _ = self.fetch({}, [[self.item("CVE-2026-7000", 5.9)]])
        found = sa.combine(facts)
        rule = {"name": "medium and up", "tier": "watch", "when": T("cvss", ">=", 5)}
        self.assertEqual([(a["id"], a["tier"]) for a in run([rule], found.values())], [("CVE-2026-7000", "watch")])

    def test_a_flaw_marked_exploited_after_publication_is_collected(self):
        """The database's fromDate filters by publication. A flaw published a month ago and marked exploited
        yesterday is only returned when the query asks by update date."""
        old = self.item("CVE-2026-7100", 6.0)
        old.update(datePublished=days_ago(30).strftime("%b %d, %Y, %I:%M:%S %p"),
                   exploitedSince=days_ago(1).strftime("%b %d, %Y, %I:%M:%S %p"))
        fake, _ = serve({"/api/search": lambda q: {"items": [old] if q["page"] == "0" and
                           "fromUpdatedDate" in q and "fromDate" not in q else []}})
        with mock.patch.object(sa, "http_json", fake):
            found = sa.combine(sa.src_euvd({"pause_seconds":0}, [], NOW, 5))
        newly_listed = {"name": "r", "tier": "act_now", "when": T("exploited_listed_at", "within_days", 14)}
        self.assertEqual([a["id"] for a in run([newly_listed], found.values())], ["CVE-2026-7100"])

    def test_reaching_the_page_limit_is_reported_and_keeps_what_was_read(self):
        full = [[self.item(f"CVE-2026-{page * 100 + i}", 8.0) for i in range(100)] for page in range(3)]
        with self.assertRaises(sa.PartialSourceError) as caught:
            self.fetch({"max_pages": 2}, full)
        self.assertEqual(len(caught.exception.facts), 200)
        self.assertIn("max_pages", str(caught.exception))

    def test_failed_day_preserves_other_days_and_partial_pages(self):
        def answer(q):
            if q["fromUpdatedDate"] == days_ago(1).date().isoformat():
                return OSError("down")
            if q["fromUpdatedDate"] == NOW.date().isoformat():
                return {"items": [self.item(f"CVE-2026-{int(q['page']) * 100 + i}", 8.0) for i in range(100)]}
            return {"items": [self.item("CVE-2026-9000", 8.0)], "total": 1}
        fake, _ = serve({"/api/search": answer})
        with mock.patch.object(sa, "http_json", fake), self.assertRaises(sa.PartialSourceError) as caught:
            sa.src_euvd({"max_pages": 2, "pause_seconds": 0}, [], days_ago(2), 5)
        self.assertEqual(len(caught.exception.facts), 201)
        self.assertIn(days_ago(1).date().isoformat(), str(caught.exception))
        self.assertIn("max_pages", str(caught.exception))

    def test_one_malformed_record_is_skipped_and_reported_not_fatal(self):
        broken = {"id": "EUVD-X", "aliases": "CVE-2026-666", "enisaIdProduct": [{"product": None}, None]}
        poison = {"id": "EUVD-Y", "aliases": 12345}
        pages = lambda q: {"items": [self.item("CVE-2026-7000", 9.8), broken, poison], "total": 3}
        fake, _ = serve({"/api/search": pages})
        with mock.patch.object(sa, "http_json", fake), self.assertRaises(sa.PartialSourceError) as caught:
            sa.src_euvd({"pause_seconds": 0}, [], NOW, 5)
        self.assertEqual(sorted(f["id"] for f in caught.exception.facts), ["CVE-2026-666", "CVE-2026-7000"])
        self.assertIn("1 record", str(caught.exception))

    def test_a_short_page_with_more_reported_results_is_not_complete(self):
        fake, _ = serve({"/api/search": lambda q: {"items":[self.item("CVE-2026-7890", 5)]
                                                   if q["page"] == "0" else [], "total":5}})
        with mock.patch.object(sa, "http_json", fake), self.assertRaises(sa.PartialSourceError) as caught:
            sa.src_euvd({"pause_seconds":0}, [], NOW, 5)
        self.assertEqual([r["id"] for r in caught.exception.facts], ["CVE-2026-7890"])
        self.assertIn("returned 1 of 5",str(caught.exception))

    def test_capped_daily_pages_use_the_total_when_available(self):
        for total,count in [(None,3),(2,2),(True,3)]:
            with self.subTest(total=total):
                def serve_page(query):
                    n = int(query["page"])
                    return {"items":[self.item(f"CVE-2026-{1111+n}",8)] if n < 2 else [],"total":total}
                fake, seen = serve({"/api/search":serve_page})
                with mock.patch.object(sa,"http_json",fake):
                    rows = sa.src_euvd({"pause_seconds":0},[],NOW,5)
                self.assertEqual([r["id"] for r in rows],["CVE-2026-1111","CVE-2026-1112"])
                self.assertEqual(len(seen),count)

    def test_daily_total_lagging_behind_received_rows_does_not_drop_records(self):
        page = {"items":[self.item("CVE-2026-1111",6),self.item("CVE-2026-2222",7)], "total":1}
        with mock.patch.object(sa,"http_json",return_value=page):
            rows = sa.src_euvd({"pause_seconds":0},[],NOW,5)
        self.assertEqual([r["id"] for r in rows],["CVE-2026-1111","CVE-2026-2222"])

    def test_a_busy_day_is_read_past_a_thousand_items(self):
        full = [[self.item(f"CVE-2026-{page * 100 + i}", 8.0) for i in range(100)] for page in range(13)]
        facts, queries = self.fetch({}, full + [[self.item("CVE-2026-9999", 8.0)]])
        self.assertEqual(len(queries), 14)
        self.assertEqual(len(facts), 1301)


def serve(pages_by_url_part):
    """A stand-in for http_json. `pages_by_url_part` maps a piece of URL to a function(query) -> response,
    or to an Exception to raise. Returns (fake, list of (url, query) requests made)."""
    import urllib.parse
    seen = []

    def fake(url, timeout, headers=None):
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        seen.append((url, query))
        for part, answer in pages_by_url_part.items():
            if part in url:
                result = answer(query) if callable(answer) else answer
                if isinstance(result, Exception):
                    raise result
                return result
        raise AssertionError(f"unexpected request: {url}")
    return fake, seen


class ExploitedCatalogSource(unittest.TestCase):
    """CIRCL's merged exploited-flaw catalogs, read page by page."""

    def row(self, n, **over):
        return {"vulnerability": {"vulnId": f"CVE-2026-{n}"}, "status": {"exploited": True},
                "timestamps": {"asserted_at": days_ago(3).isoformat(), "recorded_at": days_ago(2).isoformat()},
                "evidence": [{"source": "cisa-kev", "details": {"vendorProject": "Acme", "product": "Widget Server"}}], **over}

    def read(self, pages, opts=None):
        def answer(query):
            page = pages.get(int(query["page"]), [])
            return page if isinstance(page, Exception) else {"data": page}
        fake, _ = serve({"/api/kev/": answer})
        with mock.patch.object(sa, "http_json", fake):
            return sa.src_circl_kev(opts or {}, [], days_ago(14), 5)

    def full(self, start):
        return [self.row(start + i) for i in range(100)]

    def test_a_failed_page_keeps_the_pages_already_read(self):
        with self.assertRaises(sa.PartialSourceError) as caught:
            self.read({1: self.full(0), 2: self.full(100), 3: OSError("502")})
        self.assertEqual(len(caught.exception.facts), 200)
        self.assertIn("page 3", str(caught.exception))

    def test_reaching_the_page_limit_is_reported_not_silent(self):
        with self.assertRaises(sa.PartialSourceError) as caught:
            self.read({1: self.full(0), 2: self.full(100), 3: self.full(200)}, {"max_pages": 2})
        self.assertEqual(len(caught.exception.facts), 200)
        self.assertIn("max_pages", str(caught.exception))

    def test_data_that_fits_inside_the_limit_is_complete(self):
        facts = self.read({1: self.full(0), 2: [self.row(500)]}, {"max_pages": 2})
        self.assertEqual(len(facts), 101)

    def catalog_pages(self, *pages):
        replies = list(pages)
        def get(url, timeout):
            return replies.pop(0)
        with mock.patch.object(sa, "http_json", get):
            facts = sa.src_circl_kev({}, [], days_ago(14), 5)
        return [r["id"] for r in facts], len(pages) - len(replies)

    def test_short_catalog_page_with_matching_total_needs_no_extra_request(self):
        page = {"data":[self.row(1)], "metadata":{"count":1,"page":1,"per_page":100}}
        self.assertEqual(self.catalog_pages(page, {"data":[]}), (["CVE-2026-1"], 1))

    def test_inconsistent_catalog_metadata_cannot_hide_another_page(self):
        meta = {"count":1, "page":1, "per_page":100}
        for change in ({"count":0}, {"count":True}, {"count":-1}, {"count":"1"}, {"page":2},
                       {"page":True}, {"per_page":1}, {"per_page":None}):
            with self.subTest(change=change):
                page = {"data":[self.row(1)], "metadata":{**meta, **change}}
                ids,_ = self.catalog_pages(page, {"data":[self.row(2)]}, {"data":[]})
                self.assertEqual(ids, ["CVE-2026-1","CVE-2026-2"])

    def test_catalog_count_cannot_end_a_full_page(self):
        first = {"data":self.full(1), "metadata":{"count":100,"page":1,"per_page":100}}
        ids,requests = self.catalog_pages(first, {"data":[self.row(101)]})
        self.assertEqual((len(ids),ids[-1],requests), (101,"CVE-2026-101",2))

    def test_catalog_shortfall_keeps_facts_and_reports_the_largest_total_seen(self):
        first = {"data":[self.row(1)], "metadata":{"count":3,"page":1,"per_page":100}}
        second = {"data":[self.row(2)], "metadata":{"count":2,"page":2,"per_page":100}}
        with self.assertRaisesRegex(sa.PartialSourceError, "returned 2 of 3") as caught:
            self.catalog_pages(first,second,{"data":[]})
        self.assertEqual([r["id"] for r in caught.exception.facts],["CVE-2026-1","CVE-2026-2"])

    def test_a_short_first_page_can_be_a_server_cap(self):
        pages = {1:[self.row(1),self.row(2)],2:[self.row(3),self.row(4)],3:[self.row(5)]}
        self.assertEqual([r["id"] for r in self.read(pages,{"max_pages":3})],
                         ["CVE-2026-1","CVE-2026-2","CVE-2026-3","CVE-2026-4","CVE-2026-5"])

    def test_end_of_range_on_an_optional_probe_keeps_the_short_page(self):
        first = [self.row(1)]
        refusals = [sa.urllib.error.HTTPError("https://example.org/",code,"range",{},None)
                    for code in (400,404,410,416,422)]
        for reply in [[],first,*refusals]:
            with self.subTest(reply=reply):
                self.assertEqual([r["id"] for r in self.read({1:first,2:reply})],["CVE-2026-1"])
        self.assertEqual([r["id"] for r in self.read({1:first},{"max_pages":1})],["CVE-2026-1"])

    def test_a_failed_probe_never_hides_partial_coverage(self):
        errors = [sa.urllib.error.HTTPError("https://example.org/",code,"failed",{},None)
                  for code in (401,403,408,429,503)]
        for error in [*errors,TimeoutError(),ValueError("invalid data"),OSError("HTTP Error 404")]:
            with self.subTest(error=error):
                with self.assertRaisesRegex(sa.PartialSourceError,"page 2") as caught:
                    self.read({1:[self.row(1)],2:error})
                self.assertEqual([r["id"] for r in caught.exception.facts],["CVE-2026-1"])

    def test_repeat_or_exhausted_budget_after_a_confirmed_cap_is_partial(self):
        pages = {1:[self.row(1)],2:[self.row(2)],3:[self.row(2)]}
        for limit,reason in [(5,"repeated"),(2,"max_pages")]:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(sa.PartialSourceError,reason) as caught:
                    self.read(pages,{"max_pages":limit})
                self.assertEqual([r["id"] for r in caught.exception.facts],["CVE-2026-1","CVE-2026-2"])

    def test_rows_with_missing_parts_do_not_stop_the_source(self):
        sparse = {"vulnerability": {"vulnId": "CVE-2026-77"}, "status": None, "timestamps": None, "scope": None,
                  "evidence": [{"source": "x", "details": None}]}
        found = sa.combine(self.read({1: [sparse, self.row(1)]}))
        self.assertFalse(found["CVE-2026-77"]["exploited"])
        self.assertEqual(found["CVE-2026-1"]["exploited_sources"], ["cisa-kev"])


class StructuredFetch(unittest.TestCase):
    """Run urllib's real redirect handling with both transports replaced."""
    def setUp(self):
        from email.message import Message
        request = sa.urllib.request
        self.responses, self.visited = [], []
        def reply(req):
            self.visited.append((req.full_url, req.get_header("Accept")))
            code, headers, data = self.responses.pop(0)
            response = io.BytesIO(data)
            response.code = response.status = code
            response.msg = "test response"
            response.headers = Message()
            response.info = lambda: response.headers
            for key, value in headers.items():
                response.headers[key] = value
            return response
        self.enterContext(mock.patch.object(request, "getproxies", return_value={}))
        self.enterContext(mock.patch.object(request, "_opener", None))
        self.enterContext(mock.patch.object(request.HTTPSHandler, "https_open", side_effect=reply))
        self.enterContext(mock.patch.object(request.HTTPHandler, "http_open", side_effect=reply))

    def test_refuses_downgrade_host_change_and_second_redirect_before_request(self):
        for locations in (["http://example.org/file"], ["https://other.example/file"], ["/one","/two"]):
            with self.subTest(locations=locations):
                self.visited.clear()
                self.responses = [(302,{"Location": target},b"") for target in locations]
                self.responses.append((200,{},b"{}"))
                with self.assertRaises(sa.urllib.error.HTTPError):
                    sa.http_json("https://example.org/data",1)
                self.assertEqual([url for url,_ in self.visited],
                                 ["https://example.org/data","https://example.org/one"][:len(locations)])

    def test_one_local_redirect_keeps_content_negotiation_and_pagination(self):
        self.responses = [(301,{"Location":"/next"},b""),(200,{"Link":"next page"},b'{"value":17}')]
        headers = {}
        data = sa.http_json("https://example.org/data",1,{"Accept":"application/vnd.test+json"},
                            response_headers=headers)
        self.assertEqual((data,headers),({"value":17},{"Link":"next page"}))
        self.assertEqual(self.visited[-1],("https://example.org/next","application/vnd.test+json"))

    def test_size_limit_applies_after_redirect_and_accepts_exact_limit(self):
        self.responses = [(200,{},b"[12]"),(302,{"Location":"/next"},b""),(200,{},b"[123]")]
        with mock.patch.object(sa, "JSON_LIMIT", 4, create=True):
            self.assertEqual(sa.http_json("https://example.org/data",1),[12])
            with self.assertRaisesRegex(ValueError,"exceeds"):
                sa.http_json("https://example.org/data",1)


class Retrying(unittest.TestCase):
    """A source that refuses or rate-limits a request should be given a moment, not abandoned."""

    def call(self, *outcomes):
        """outcomes: HTTP status codes to fail with, then 200. Returns (result or exception, sleeps)."""
        import urllib.error
        queue, sleeps = list(outcomes), []

        def open_response(request, timeout=None):
            code = queue.pop(0)
            if code != 200:
                raise urllib.error.HTTPError("https://example.org/", code, "refused", {"Retry-After": "7"} if code == 429 else {}, None)
            response = io.BytesIO(b'{"ok": true}')
            response.headers = {}
            return response
        with mock.patch.object(sa.urllib.request, "build_opener") as opener, mock.patch.object(sa.time, "sleep", sleeps.append):
            opener.return_value.open.side_effect = open_response
            try:
                return sa.http_json("https://example.org/", 5), sleeps
            except Exception as e:
                return e, sleeps

    def test_refusals_and_rate_limits_are_retried(self):
        for code in (403, 429, 503):
            result, sleeps = self.call(code, code, 200)
            self.assertEqual(result, {"ok": True}, code)
            self.assertEqual(len(sleeps), 2)

    def test_the_wait_the_server_asks_for_is_respected(self):
        _, sleeps = self.call(429, 200)
        self.assertGreaterEqual(sleeps[0], 7)

    def test_a_request_that_cannot_succeed_is_not_repeated(self):
        result, sleeps = self.call(404, 200)
        self.assertEqual((getattr(result, "code", None), sleeps), (404, []))

    def test_it_gives_up_after_a_few_tries(self):
        result, sleeps = self.call(403, 403, 403, 403, 200)
        self.assertEqual(getattr(result, "code", None), 403)
        self.assertLessEqual(len(sleeps), 3)


class PhpSource(unittest.TestCase):
    """PHP's advisories keep the score and attack path under cvss_severities, not under cvss."""

    def advisory(self, **over):
        return {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": None, "summary": "Remote code execution", "description": "d",
                "severity": "high", "published_at": days_ago(1).isoformat(), "updated_at": days_ago(1).isoformat(),
                "html_url": "https://example.test/a", "cvss": {"vector_string": None, "score": None},
                "cvss_severities": {"cvss_v3": {"vector_string": None, "score": None},
                                    "cvss_v4": {"vector_string": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H", "score": 8.7}}, **over}

    REMOTE = {"name": "remote", "tier": "patch_soon", "when": {"all": [
        T("attack_vector", "==", "network"), T("privileges_required", "==", "none"), T("cvss", ">=", 7.5)]}}
    PHP = {"name": "PHP", "tags": [], "match": T("product", "==", "PHP")}

    def alerts(self, advisory):
        found = sa.combine(sa.php_facts([advisory], days_ago(14)))
        return [(a["id"], a["tier"]) for a in run([self.REMOTE], found.values(), products=[self.PHP])]

    def test_score_and_attack_path_come_from_the_v4_block(self):
        self.assertEqual(self.alerts(self.advisory()), [("GHSA-aaaa-bbbb-cccc", "patch_soon")])

    def test_falls_back_to_v3_then_to_the_plain_cvss_block(self):
        v3 = self.advisory(cvss_severities={"cvss_v4": {"vector_string": None, "score": None},
                                            "cvss_v3": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "score": 9.8}})
        self.assertEqual(self.alerts(v3), [("GHSA-aaaa-bbbb-cccc", "patch_soon")])
        plain = self.advisory(cvss_severities=None, cvss={"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "score": 8.0})
        self.assertEqual(self.alerts(plain), [("GHSA-aaaa-bbbb-cccc", "patch_soon")])

    def test_a_full_page_inside_the_window_is_reported_as_possibly_incomplete(self):
        """The source returns at most one page. If that page is full and none of it is older than the window,
        there may be more advisories that were not read, and that must be said."""
        page = [self.advisory(ghsa_id=f"GHSA-{n:04d}-aaaa-bbbb") for n in range(100)]
        fake, seen = serve({"/security-advisories": page})
        with mock.patch.object(sa, "http_json", fake), self.assertRaises(sa.PartialSourceError) as caught:
            sa.src_php_advisories({}, [], days_ago(14), 5)
        self.assertEqual(len(caught.exception.facts), 100)
        self.assertEqual(seen[0][1]["per_page"], "100")
        older = page[:99] + [self.advisory(ghsa_id="GHSA-old0-aaaa-bbbb", updated_at=days_ago(30).isoformat())]
        fake, _ = serve({"/security-advisories": older})
        with mock.patch.object(sa, "http_json", fake):
            self.assertEqual(len(sa.src_php_advisories({}, [], days_ago(14), 5)), 99, "the page reached past the window: complete")

    def test_local_flaw_or_missing_score_does_not_pass_the_remote_rule(self):
        local = self.advisory(cvss_severities={"cvss_v4": {"vector_string": "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N", "score": 8.7}})
        self.assertEqual(self.alerts(local), [])
        self.assertEqual(self.alerts(self.advisory(cvss_severities=None)), [])


class CommandLine(unittest.TestCase):
    """A mistyped option must never turn into a real run that sends alerts and marks them as seen."""

    TEAMS = {"teams": {"webhook_url": "http://127.0.0.1:9/hook"}}

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        (self.dir / "rules.json").write_text(json.dumps(
            {"tiers": TIERS, "rules": [{"name": "r", "tier": "act_now", "when": T("cvss", ">=", 9)}]}), encoding="utf-8")
        (self.dir / "stack.json").write_text(json.dumps(
            {"products": [WIDGET], "state_path": "state.json", "log_path": "alerts.jsonl", "delivery": self.TEAMS}),
            encoding="utf-8")

    def invoke(self, *argv):
        """Run main() with the sources and delivery replaced by recorders. Returns (exit code, calls, output)."""
        calls, out = [], io.StringIO()
        fetch = lambda *a, **k: calls.append("fetch") or [sa.fact("x", "CVE-2026-1", [("Acme", "Widget")], "t", cvss=9.8)]
        send = lambda *a, **k: calls.append("deliver") or ({}, [])
        with mock.patch.dict(sa.SOURCES, {"only": fetch}, clear=True), mock.patch.dict(sa.SENDERS, {"teams":send}), \
                contextlib.redirect_stdout(out):
            code = sa.main([str(self.dir / "stack.json"), *argv])
        return code, calls, out.getvalue()

    def assert_refused(self, *argv):
        code, calls, out = self.invoke(*argv)
        self.assertEqual((code, calls), (2, []), f"{argv} must be refused before anything is fetched or sent")
        self.assertFalse((self.dir / "state.json").exists(), "nothing may be remembered")
        self.assertIn("--dry-run", out, "the usage text is shown")
        return out

    def test_a_normal_run_fetches_sends_and_remembers(self):
        # Control: proves the recorders see a real run, so the refusals below mean something.
        code, calls, _ = self.invoke()
        self.assertEqual((code, calls), (0, ["fetch", "deliver"]))
        self.assertIn("act_now|CVE-2026-1", json.loads((self.dir / "state.json").read_text(encoding="utf-8"))["seen"])

    def test_dry_run_fetches_but_sends_and_remembers_nothing(self):
        code, calls, _ = self.invoke("--dry-run")
        self.assertEqual((code, calls), (0, ["fetch"]))
        self.assertFalse((self.dir / "state.json").exists())

    def test_state_and_log_paths_have_defaults(self):
        (self.dir / "stack.json").write_text(json.dumps({"products": [WIDGET], "delivery": self.TEAMS}), encoding="utf-8")
        code, calls, _ = self.invoke()
        self.assertEqual((code, calls), (0, ["fetch", "deliver"]))
        self.assertTrue((self.dir / ".setpoint-state.json").exists())
        self.assertIn("CVE-2026-1", (self.dir / "alerts.jsonl").read_text(encoding="utf-8"))

    def test_a_partly_failed_source_still_alerts_and_is_reported(self):
        def partial(*a, **k):
            raise sa.PartialSourceError("page 3 failed", [sa.fact("x", "CVE-2026-1", [("Acme", "Widget")], "t", cvss=9.8)])
        sent, out = [], io.StringIO()
        def send(ch, alerts, errors, tiers, limit, timeout):
            sent.append(([a["id"] for a in alerts], errors))
        with mock.patch.dict(sa.SOURCES, {"flaky": partial}, clear=True), mock.patch.dict(sa.SENDERS, {"teams": send}), \
                contextlib.redirect_stdout(out):
            code = sa.main([str(self.dir / "stack.json")])
        self.assertEqual(sent, [(["CVE-2026-1"], ["flaky: page 3 failed"])])
        self.assertEqual(code, 1, "a run with a source problem must not report success")

    def test_dry_run_with_a_damaged_state_file_stops_before_fetching(self):
        (self.dir / "state.json").write_text('{"seen": {"a', encoding="utf-8")
        code, calls, out = self.invoke("--dry-run")
        self.assertEqual((code, calls), (2, []), "a clear error, and no minutes spent fetching first")
        self.assertIn("state", out.lower())

    def test_looking_reports_failure_when_a_source_was_down(self):
        def down(*a, **k):
            raise OSError("timed out")
        for argv in (["--dry-run"], ["--explain", "CVE-2026-1"]):
            out = io.StringIO()
            with mock.patch.dict(sa.SOURCES, {"catalogs": down}, clear=True), contextlib.redirect_stdout(out):
                code = sa.main([str(self.dir / "stack.json"), *argv])
            self.assertEqual(code, 1, argv)
        self.assertIn("catalogs", out.getvalue().split("CVE-2026-1")[-1],
                      "'not found' must name the source that could not be asked")

    def test_check_shows_warnings(self):
        (self.dir / "stack.json").write_text(json.dumps(
            {"products": [WIDGET, {"name": "Spare", "enabled": False, "match": T("vendor", "==", "x")}]}), encoding="utf-8")
        code, _, out = self.invoke("--check")
        self.assertEqual(code, 0)
        warning = [line for line in out.splitlines() if line.startswith("WARNING")]
        self.assertEqual(len(warning), 1)
        self.assertIn("'Spare'", warning[0])
        self.assertIn("not switched on", warning[0])

    def test_misspelled_option_is_refused(self):
        self.assertIn("--dryrun", self.assert_refused("--dryrun"))
        self.assert_refused("--dry-run", "--verbose")      # one bad option spoils an otherwise valid command

    def test_explain_without_an_id_is_refused(self):
        self.assert_refused("--explain")
        self.assert_refused("--explain", "--dry-run")      # the next option is not an ID

    def test_a_second_config_path_is_refused(self):
        self.assert_refused("other.json")

    def test_help_prints_usage_and_does_nothing(self):
        code, calls, out = self.invoke("--help")
        self.assertEqual((code, calls), (0, []))
        self.assertFalse((self.dir / "state.json").exists())
        self.assertEqual(set(re.findall(r"^ +(--[a-z-]+)\b", out, re.M)), alert_cli.OPTIONS)
        self.assertRegex(out, r"--explain ID\b")
        self.assertRegex(out, r"--test .*real message")
        self.assertRegex(out, r"\(no option\).*send.*sav")
        self.assertRegex(out, r"--watch .*send.*sav")
        self.assertIn("config/stack.json", out)
        self.assertLessEqual(len(out.splitlines()), 35)

    def test_help_points_to_the_configuration_reference(self):
        _, _, out = self.invoke("--help")
        for path in ("README.md", "docs/SOURCES.md", "src/schema/"):
            self.assertIn(path, out)
            self.assertTrue((HERE.parent / path).exists(), path)


def alert(n, tier="act_now"):
    return {"tier": tier, "id": f"CVE-2026-{n}", "stack": ["Widget"], "title": "Widget flaw " + "t" * 120,
            "why": ["Listed as exploited by: cisa-kev " + "w" * 100], "rules": ["r"],
            "link": f"https://example.test/{n}", "date": None, "score": None}


class MessageSize(unittest.TestCase):
    """A big batch must still produce a message the chat service will accept, and must not hide its tail."""

    def payload(self, sender, alerts, errors, limit):
        sent = {}
        with mock.patch.object(sa, "post_json", lambda url, payload, timeout: sent.update(payload)):
            sender({"url": "http://x"}, alerts, errors, TIERS, limit, 5)
        return sent

    def test_teams_message_does_not_grow_with_the_alerts_it_does_not_show(self):
        small = json.dumps(self.payload(sa.send_teams, [alert(n) for n in range(15)], [], 15))
        large = json.dumps(self.payload(sa.send_teams, [alert(n) for n in range(130)], ["euvd: down"], 15))
        self.assertIn("CVE-2026-14", large)
        self.assertNotIn("CVE-2026-15", large, "the 16th alert is not shown, so it must not be in the payload at all")
        self.assertIn("115 more", large)
        self.assertIn("euvd: down", large)
        self.assertLess(len(large), len(small) + 600)

    def test_slack_message_keeps_its_closing_lines_whatever_the_limit(self):
        sent = self.payload(sa.send_slack, [alert(n) for n in range(40)], ["euvd: down"], 30)
        blocks = sent["blocks"]
        self.assertLessEqual(len(blocks), 50, "Slack rejects more than 50 blocks")
        closing = json.dumps(blocks[-1])
        self.assertIn("euvd: down", closing)
        shown = sum("CVE-2026-" in json.dumps(b) for b in blocks)
        self.assertIn(f"{40 - shown} more", closing)
        self.assertEqual(shown, 24)


class RunHarness:
    """Whole runs, with the sources and the senders replaced by stand-ins and everything else real."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.state = self.dir / "state.json"
        self.facts = [sa.fact("x", "CVE-2026-1", [("Acme", "Widget")], "t", cvss=9.8)]
        self.source_error = None
        self.sent = []          # one entry per message: (channel, [alert ids], [errors])
        self.notices = []       # one entry per still-running message: (channel, title, [lines], [errors])
        self.broken_channels = set()
        (self.dir / "rules.json").write_text(json.dumps(
            {"tiers": TIERS, "rules": [{"name": "r", "tier": "act_now", "when": T("cvss", ">=", 9)}]}), encoding="utf-8")
        self.configure()

    def configure(self, delivery=CommandLine.TEAMS, **extra):
        (self.dir / "stack.json").write_text(json.dumps(
            {"products": [WIDGET], "state_path": "state.json", "log_path": "alerts.jsonl", "delivery": delivery, **extra}),
            encoding="utf-8")

    def go(self, *argv, at=None):
        def source(*a, **k):
            if self.source_error:
                raise OSError(self.source_error)
            return list(self.facts)

        def sender(name):
            def send(ch, alerts, errors, tiers, limit, timeout, notice=None):
                if name in self.broken_channels:
                    raise OSError("channel down")
                if notice:
                    self.notices.append((name, notice["title"], list(notice["lines"]), list(errors)))
                else:
                    self.sent.append((name, [a["id"] for a in alerts], list(errors)))
            return send
        out = io.StringIO()
        with mock.patch.dict(sa.SOURCES, {"feed": source}, clear=True), \
                mock.patch.dict(sa.SENDERS, {n: sender(n) for n in sa.SENDERS}), contextlib.redirect_stdout(out), \
                (sa.clock_set(at) if at else contextlib.nullcontext()):
            code = sa.main([str(self.dir / "stack.json"), *argv])
        self.output = out.getvalue()
        return code

    def saved(self):
        return json.loads(self.state.read_text(encoding="utf-8"))


class Runs(RunHarness, unittest.TestCase):
    # --- finding 11: a failure after sending must not cause repeats
    def test_alerts_are_not_resent_when_the_log_cannot_be_written(self):
        (self.dir / "alerts.jsonl").mkdir()                       # a folder where the log file should be
        self.assertEqual(self.go(), 1, "the log problem is reported as a failed run")
        self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], [])])
        self.assertIn("log", self.output.lower())
        self.go()
        self.assertEqual(len(self.sent), 1, "the alert was already sent; it must not go out again")

    def test_log_folder_is_created_when_missing(self):
        self.configure(log_path="logs/2026/alerts.jsonl")
        self.assertEqual(self.go(), 0)
        self.assertIn("CVE-2026-1", (self.dir / "logs" / "2026" / "alerts.jsonl").read_text(encoding="utf-8"))

    # --- finding 13: no usable channel
    def test_run_without_a_usable_channel_sends_and_remembers_nothing(self):
        self.configure(delivery={"slack": {"webhook_env": "SETPOINT_TEST_UNSET_VARIABLE"}})
        self.assertNotEqual(self.go(), 0)
        self.assertEqual(self.sent, [])
        self.assertFalse(self.state.exists(), "the alert must stay new so a correctly set up run can send it")
        self.assertIn("channel", self.output.lower())
        self.configure()
        self.go()
        self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], [])])

    def test_alerts_waiting_for_an_absent_channel_are_kept(self):
        self.configure(delivery={**CommandLine.TEAMS, "slack": {"webhook_url": "http://127.0.0.1:9/s"}})
        self.broken_channels = {"slack"}
        self.go()
        self.assertEqual(self.saved()["pending"]["slack"][0]["id"], "CVE-2026-1")
        self.configure()                                          # this run has no Slack channel at all
        self.go()
        self.assertEqual(self.saved()["pending"]["slack"][0]["id"], "CVE-2026-1", "still waiting, not discarded")
        self.configure(delivery={**CommandLine.TEAMS, "slack": {"webhook_url": "http://127.0.0.1:9/s"}})
        self.broken_channels = set()
        self.go()
        self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], []), ("slack", ["CVE-2026-1"], [])])
        self.assertEqual(self.saved()["pending"], {})

    # --- finding 17: overlapping runs
    def test_a_second_run_is_refused_while_one_is_in_progress(self):
        lock = self.dir / "state.json.lock"
        lock.write_text("held by another run", encoding="utf-8")
        self.assertEqual(self.go(), 0, "an overlap is normal for a scheduler, not a failure")
        self.assertEqual(self.sent, [])
        self.assertFalse(self.state.exists())
        self.assertTrue(lock.exists(), "the other run's lock is left alone")
        self.assertIn("another run", self.output.lower())

    def test_a_lock_left_by_a_crashed_run_is_taken_over(self):
        import os
        lock = self.dir / "state.json.lock"
        lock.write_text("crashed", encoding="utf-8")
        long_ago = lock.stat().st_mtime - 3 * 3600
        os.utime(lock, (long_ago, long_ago))
        self.assertEqual(self.go(), 0)
        self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], [])])
        self.assertFalse(lock.exists())

    def test_the_lock_is_released_after_a_run_and_after_a_crash(self):
        self.go()
        self.assertFalse((self.dir / "state.json.lock").exists())
        with mock.patch.object(sa, "apply_rules", side_effect=RuntimeError("bug")), self.assertRaises(RuntimeError):
            self.go()
        self.assertFalse((self.dir / "state.json.lock").exists())
        self.go("--dry-run")
        self.assertFalse((self.dir / "state.json.lock").exists())

    # --- the most urgent alerts come first, in the message and in the retry queue
    def test_a_new_urgent_alert_is_not_pushed_out_by_older_queued_ones(self):
        queued = [alert(n, "patch_soon") for n in range(15)]
        shown = []
        with mock.patch.dict(sa.SENDERS, {"teams": lambda ch, alerts, errors, tiers, limit, t: shown.extend(a["id"] for a in alerts[:limit])}), \
                contextlib.redirect_stdout(io.StringIO()):
            sa.deliver({"teams": {}}, [alert(99, "act_now")], [], {"teams": queued}, TIERS, 15, 5)
        self.assertEqual(shown[0], "CVE-2026-99", "ACT NOW leads the message")
        self.assertEqual(len(shown), 16)

    def test_a_long_retry_queue_preserves_the_entire_backlog(self):
        def down(*a, **k):
            raise OSError("down")
        backlog = [alert(n, "patch_soon") for n in range(250)]
        with mock.patch.dict(sa.SENDERS, {"teams": down}), contextlib.redirect_stdout(io.StringIO()):
            pending, _ = sa.deliver({"teams": {}}, [alert(900 + n, "act_now") for n in range(5)], [], {"teams": backlog}, TIERS, 15, 5)
        kept = [a["id"] for a in pending["teams"]]
        self.assertEqual(len(kept), 255)
        for n in range(5):
            self.assertIn(f"CVE-2026-{900 + n}", kept, "an urgent alert is never dropped to make room")

    # --- a state file that cannot be saved
    def test_if_nothing_can_be_remembered_nothing_is_sent(self):
        with mock.patch.object(sa, "write_state_file", side_effect=PermissionError("in use")), \
                mock.patch.object(sa.time, "sleep", lambda s: None):
            self.assertEqual(self.go(), 1)
        self.assertEqual(self.sent, [], "sending without being able to remember would repeat on every run")
        self.assertIn("state", self.output.lower())
        self.assertEqual(self.go(), 0)
        self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], [])], "once it can be saved, the alert goes out, once")

    def test_a_brief_lock_on_the_state_file_after_sending_does_not_cause_a_repeat(self):
        real, calls = sa.write_state_file, []

        def flaky(path, state):
            calls.append(1)
            if len(calls) == 2:                      # the save straight after sending fails once
                raise PermissionError("in use")
            real(path, state)
        with mock.patch.object(sa, "write_state_file", flaky), mock.patch.object(sa.time, "sleep", lambda s: None):
            self.assertEqual(self.go(), 0)
        self.go()
        self.assertEqual(len(self.sent), 1)

    def test_a_crash_between_remembering_and_sending_does_not_lose_the_alert(self):
        with mock.patch.object(sa, "deliver", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.go()
        self.go()
        self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], [])], "the alert was queued before the crash and goes out next run")

    # --- a run that takes longer than the lock's lifetime
    def test_a_slow_run_keeps_its_lock_alive(self):
        import os
        lock, ages = self.dir / "state.json.lock", []

        def slow_source(*a, **k):                     # the fetch "takes" three hours
            long_ago = lock.stat().st_mtime - 3 * 3600
            os.utime(lock, (long_ago, long_ago))
            return list(self.facts)
        send = lambda ch, alerts, *r: ages.append((datetime.now(timezone.utc).timestamp() - lock.stat().st_mtime) / 60)
        with mock.patch.dict(sa.SOURCES, {"feed": slow_source}, clear=True), mock.patch.dict(sa.SENDERS, {"teams": send}), \
                contextlib.redirect_stdout(io.StringIO()):
            sa.main([str(self.dir / "stack.json")])
        self.assertLess(ages[0], 5, "the lock was refreshed after the fetch, so another run cannot take it over mid-send")

    def test_a_run_does_not_delete_a_lock_that_another_run_has_taken_over(self):
        lock = self.dir / "state.json.lock"

        def taken_over(ch, alerts, *r):
            lock.write_text("another run's lock", encoding="utf-8")
        with mock.patch.dict(sa.SOURCES, {"feed": lambda *a, **k: list(self.facts)}, clear=True), \
                mock.patch.dict(sa.SENDERS, {"teams": taken_over}), contextlib.redirect_stdout(io.StringIO()):
            sa.main([str(self.dir / "stack.json")])
        self.assertEqual(lock.read_text(encoding="utf-8"), "another run's lock")

    # --- finding 20: a source that stays down
    def test_a_source_that_stays_down_is_announced_once_then_daily(self):
        self.facts, self.source_error = [], "timed out"
        self.assertEqual(self.go(at=NOW), 1)
        self.assertEqual(self.sent, [("teams", [], ["feed: OSError: timed out"])])
        self.assertEqual(self.go(at=NOW + timedelta(minutes=5)), 1, "still a failed run")
        self.assertEqual(len(self.sent), 1, "the same outage is not announced again straight away")
        self.go(at=NOW + timedelta(hours=25))
        self.assertEqual(len(self.sent), 2, "a day later it is repeated, so a long outage is not forgotten")

    def test_an_outage_that_ends_and_returns_is_announced_again(self):
        self.facts, self.source_error = [], "timed out"
        self.go()
        self.source_error = None
        self.assertEqual(self.go(), 0)
        self.source_error = "timed out"
        self.go()
        self.assertEqual([errors for _, _, errors in self.sent], [["feed: OSError: timed out"]] * 2)

    # --- a waiting period keeps a failure that clears by itself out of the channel
    GRACE = {**CommandLine.TEAMS, "error_grace_minutes": 30}

    def test_standalone_notice_only_reports_sources_that_have_waited(self):
        self.configure(self.GRACE)
        first, second = "feed: timeout", "other: timeout"
        for minutes, errors in ((0, [first]), (30, [first, second]), (60, [second])):
            with mock.patch.object(sa, "polling_batches", return_value=[([], errors, [], True)]):
                self.assertEqual(self.go(at=NOW + timedelta(minutes=minutes)), 1)
        self.assertEqual(self.sent, [("teams", [], [first]), ("teams", [], [second])])

    def test_source_grace_starts_when_the_first_batch_reports_the_error(self):
        self.configure(self.GRACE)
        def batches(*args):
            yield [], ["feed: timeout"], ["feed"], False
            with sa.clock_set(NOW + timedelta(minutes=40)):
                yield [], ["slow: timeout"], ["slow"], True
        with mock.patch.object(sa, "polling_batches", batches):
            self.assertEqual(self.go(at=NOW), 1)
        self.assertEqual(self.sent, [("teams", [], ["feed: timeout"])])

    def test_grace_includes_time_spent_processing_the_failing_batch(self):
        self.configure(self.GRACE)
        self.source_error = "timeout"
        now, judge = NOW, sa.judge
        def slow_judge(*args, **kwargs):
            nonlocal now
            now += timedelta(minutes=40)
            return judge(*args, **kwargs)
        with mock.patch.object(sa, "judge", slow_judge), mock.patch.object(sa, "clock", lambda: now):
            self.assertEqual(self.go(at=NOW), 1)
        self.assertEqual(self.sent, [("teams", [], ["feed: OSError: timeout"])])

    def test_a_second_outage_does_not_postpone_the_first_sources_reminder(self):
        self.configure(self.GRACE)
        first, second = "feed: timeout", "other: timeout"
        for minutes, errors in ((0, [first]), (30, [first]), (60, [first, second]),
                                (90, [first, second]), (24 * 60 + 30, [first, second])):
            with mock.patch.object(sa, "polling_batches", return_value=[([], errors, [], True)]):
                self.go(at=NOW + timedelta(minutes=minutes))
        self.assertEqual([errors for _, _, errors in self.sent], [[first], [second], [first]])

    def test_a_brief_source_failure_is_not_announced_by_itself(self):
        self.configure(self.GRACE)
        self.facts, self.source_error = [], "timed out"
        self.assertEqual(self.go(at=NOW), 1, "the run still reports the failure")
        self.assertEqual(self.go(at=NOW + timedelta(minutes=29)), 1)
        self.source_error = None
        self.assertEqual(self.go(at=NOW + timedelta(minutes=40)), 0)
        self.source_error = "timed out"                      # a second, separate blip starts its own wait
        self.go(at=NOW + timedelta(minutes=45))
        self.go(at=NOW + timedelta(minutes=74))
        self.assertEqual(self.sent, [])
        self.assertEqual(self.saved()["source_errors"]["names"], ["feed"], "health still sees the failing source")

    def test_a_source_failure_that_lasts_is_announced_once_then_daily(self):
        self.configure(self.GRACE)
        self.facts, self.source_error = [], "timed out"
        self.go(at=NOW)
        self.go(at=NOW + timedelta(minutes=30))
        self.assertEqual(self.sent, [("teams", [], ["feed: OSError: timed out"])])
        self.go(at=NOW + timedelta(minutes=35))
        self.assertEqual(len(self.sent), 1, "the same outage is not announced again straight away")
        self.go(at=NOW + timedelta(hours=24, minutes=31))
        self.assertEqual(len(self.sent), 2, "a day later it is repeated")

    def test_a_lasting_failure_is_announced_again_until_the_message_arrives(self):
        self.configure(self.GRACE)
        self.facts, self.source_error = [], "timed out"
        self.go(at=NOW)
        self.broken_channels = {"teams"}
        self.go(at=NOW + timedelta(minutes=30))
        self.broken_channels = set()
        self.go(at=NOW + timedelta(minutes=35))
        self.assertEqual(self.sent, [("teams", [], ["feed: OSError: timed out"])])

    def test_a_brief_failure_still_travels_with_a_new_alert_and_is_not_repeated(self):
        self.configure(self.GRACE)
        self.go(at=NOW - timedelta(days=1))                  # baseline
        partial = sa.PartialSourceError("page 3 failed", [sa.fact("x", "CVE-2026-2", [("Acme", "Widget")], "t", cvss=9.9)])
        send = lambda ch, alerts, errors, *r, **k: self.sent.append(("teams", [a["id"] for a in alerts], list(errors)))
        for minutes in (0, 30):
            with mock.patch.dict(sa.SOURCES, {"feed": mock.Mock(side_effect=partial)}, clear=True), \
                    mock.patch.dict(sa.SENDERS, {"teams": send}), contextlib.redirect_stdout(io.StringIO()), \
                    sa.clock_set(NOW + timedelta(minutes=minutes)):
                sa.main([str(self.dir / "stack.json")])
        self.assertEqual(self.sent[-1], ("teams", ["CVE-2026-2"], ["feed: page 3 failed"]))
        self.assertEqual(len([m for m in self.sent if m[2]]), 1, "already told alongside the alert")

    def test_the_waiting_period_must_be_a_number_of_minutes(self):
        self.configure({**CommandLine.TEAMS, "error_grace_minutes": "soon"})
        self.assertEqual(self.go("--check"), 2)
        self.assertIn("delivery.error_grace_minutes", self.output)

    def test_new_alerts_always_carry_the_current_source_problems(self):
        self.facts, self.source_error = [], "timed out"
        self.go()
        partial = sa.PartialSourceError("page 3 failed", [sa.fact("x", "CVE-2026-2", [("Acme", "Widget")], "t", cvss=9.9)])
        with mock.patch.dict(sa.SOURCES, {"feed": mock.Mock(side_effect=partial)}, clear=True), \
                mock.patch.dict(sa.SENDERS, {"teams": lambda ch, alerts, errors, *r: self.sent.append(("teams", [a["id"] for a in alerts], list(errors)))}), \
                contextlib.redirect_stdout(io.StringIO()):
            sa.main([str(self.dir / "stack.json")])
        self.assertEqual(self.sent[-1], ("teams", ["CVE-2026-2"], ["feed: page 3 failed"]))


def local(day, hour, minute=0):
    """A moment in December 2026 on this machine's own clock, which is what the daily message goes by."""
    return datetime(2026, 12, day, hour, minute).astimezone()


class StillRunning(RunHarness, unittest.TestCase):
    """The daily 'still running' message: without it, a tool that has stopped looks the same as a quiet week."""

    DAILY = {**CommandLine.TEAMS, "heartbeat": {"enabled": True, "hour": 8}}
    SLACK = {"webhook_url": "http://127.0.0.1:9/s"}

    def text(self, i=-1):
        return " ".join(self.notices[i][2])

    def test_it_is_off_unless_asked_for(self):
        self.go()
        self.configure(delivery={**CommandLine.TEAMS, "heartbeat": {"enabled": False, "hour": 8}})
        self.go()
        self.assertEqual(self.notices, [])

    def test_the_first_run_confirms_the_tool_works_and_says_what_it_did(self):
        self.configure(delivery=self.DAILY)
        self.assertEqual(self.go(at=local(10, 5)), 0)
        self.assertEqual(len(self.notices), 1, "sent at once, whatever the hour, so setup is confirmed")
        self.assertIn("running", self.notices[0][1].lower())
        self.assertIn("1 run(s)", self.text())
        self.assertIn("1 flaw(s)", self.text())
        self.assertIn("1 alert(s)", self.text())
        self.assertEqual(self.sent, [("teams", ["CVE-2026-1"], [])], "the alert itself still goes out as an alert")

    def test_it_is_sent_once_a_day_on_the_first_run_after_the_hour(self):
        self.configure(delivery=self.DAILY)
        self.go(at=local(10, 9))
        self.go(at=local(10, 15))
        self.assertEqual(len(self.notices), 1, "not twice on the same day")
        self.go(at=local(11, 7, 59))
        self.assertEqual(len(self.notices), 1, "not before the hour")
        self.go(at=local(11, 8, 1))
        self.assertEqual(len(self.notices), 2)
        self.assertIn("3 run(s)", self.text(), "the runs since the last message, this one included")
        self.assertIn("0 alert(s)", self.text(), "the one alert was counted in the first message")

    def test_a_day_that_was_missed_does_not_stop_the_next_one(self):
        self.configure(delivery=self.DAILY)
        self.go(at=local(10, 9))
        self.go(at=local(14, 6))
        self.assertEqual(len(self.notices), 1, "still before the hour")
        self.go(at=local(14, 9))
        self.assertEqual(len(self.notices), 2)

    def test_it_reports_source_problems_and_a_run_that_saw_nothing(self):
        self.configure(delivery=self.DAILY)
        self.facts, self.source_error = [], "timed out"
        self.assertEqual(self.go(at=local(10, 9)), 1)
        self.assertEqual(self.notices[0][3], ["feed: OSError: timed out"])
        self.assertIn("0 flaw(s)", self.text())

    def test_it_says_when_alerts_are_stuck_waiting_for_a_channel(self):
        self.configure(delivery={**self.DAILY, "slack": self.SLACK, "heartbeat": {"enabled": True, "hour": 8, "channel": "teams"}})
        self.broken_channels = {"slack"}
        self.go(at=local(10, 9))
        self.assertEqual([n[0] for n in self.notices], ["teams"])
        self.assertIn("1 alert(s) waiting for slack", self.text())

    def test_it_goes_to_the_named_channel_or_failing_that_to_one_that_works(self):
        self.configure(delivery={**self.DAILY, "slack": self.SLACK, "heartbeat": {"enabled": True, "hour": 8, "channel": "slack"}})
        self.go(at=local(10, 9))
        self.assertEqual([n[0] for n in self.notices], ["slack"], "one channel only, the one asked for")
        self.configure(delivery={**self.DAILY, "heartbeat": {"enabled": True, "hour": 8, "channel": "slack"}})
        self.go(at=local(11, 9))
        self.assertEqual([n[0] for n in self.notices], ["slack", "teams"], "Slack is not set up now: better some signal than none")

    def test_a_message_that_could_not_be_sent_is_tried_again_and_fails_the_run(self):
        self.configure(delivery=self.DAILY)
        self.broken_channels = {"teams"}
        self.assertEqual(self.go(at=local(10, 9)), 1)
        self.broken_channels = set()
        self.go(at=local(10, 10))
        self.assertEqual(len(self.notices), 1, "the same day, because the first attempt never arrived")
        self.assertIn("2 run(s)", self.text())
        self.assertIn("1 alert(s)", self.text(), "the count is kept until a message gets through")

    def test_a_failed_message_fails_the_run_even_when_nothing_else_went_wrong(self):
        self.configure(delivery=self.DAILY)
        self.go(at=local(10, 9))
        self.broken_channels = {"teams"}
        self.assertEqual(self.go(at=local(11, 9)), 1, "no alert was due, so the only failure is the daily message")
        self.assertIn("still-running", self.output)

    def test_the_last_message_time_survives_a_run_that_cannot_finish_saving(self):
        self.configure(delivery=self.DAILY)
        self.go(at=local(10, 9))
        real, calls = sa.write_state_file, []

        def first_only(path, state):
            calls.append(1)
            if len(calls) > 1:
                raise PermissionError("in use")
            real(path, state)
        with mock.patch.object(sa, "write_state_file", first_only), mock.patch.object(sa.time, "sleep", lambda s: None):
            self.go(at=local(10, 15))
        self.go(at=local(10, 16))
        self.assertEqual(len(self.notices), 1, "forgetting when it was last sent would send it again the same day")

    def test_a_dry_run_sends_none(self):
        self.configure(delivery=self.DAILY)
        self.go("--dry-run", at=local(10, 9))
        self.assertEqual(self.notices, [])

    def test_bad_settings_are_refused(self):
        for bad in ({"hour": 24}, {"hour": "8"}, {"hour": 7.5}, {"channel": "pager"}, {"enabled": "yes"}, "daily"):
            self.configure(delivery={**CommandLine.TEAMS, "heartbeat": bad})
            self.assertEqual(self.go(), 2, f"{bad!r} must be refused")
            self.assertEqual(self.sent, [])

    def test_channel_of_the_wrong_kind_is_a_named_configuration_error(self):
        """A list or object here used to end the run with a traceback instead of an explanation."""
        for bad in ([], ["teams"], {}, {"teams": True}, 5, True, None):
            with self.assertRaises(sa.ConfigError, msg=repr(bad)) as caught:
                sa.check_settings({"delivery": {"heartbeat": {"channel": bad}}})
            self.assertIn("delivery.heartbeat.channel", str(caught.exception))
        sa.check_settings({"delivery": {"heartbeat": {"channel": "slack"}}})
        sa.check_settings({"delivery": {"heartbeat": {"enabled": True}}})


class RealSendersShowTheNotice(unittest.TestCase):
    """The three real senders must put the notice's title and lines in what they send, not the alert headline."""
    NOTICE = {"title": "Setpoint is running", "lines": ["3 run(s) since yesterday", "All sources answered."]}

    def test_teams_and_slack_payloads_carry_the_notice(self):
        for name in ("teams", "slack"):
            posted = []
            with mock.patch.object(sa, "post_json", lambda url, payload, timeout: posted.append(payload)):
                sa.SENDERS[name]({"url": "http://127.0.0.1:9/x"}, [], ["feed: down"], TIERS, 15, 5, notice=self.NOTICE)
            body = json.dumps(posted[0].get("attachments") or posted[0]["blocks"])   # the formatted part people read
            for expected in ("Setpoint is running", "3 run(s) since yesterday", "All sources answered.", "feed: down"):
                self.assertIn(expected, body, name)
            self.assertNotIn("Patch-priority alerts", body, f"{name}: this is not an alert message")

    def test_email_carries_the_notice(self):
        sent = []

        class Smtp:
            def __init__(self, *a, **k): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def send_message(self, msg): sent.append(msg)
        with mock.patch.object(sa.smtplib, "SMTP", Smtp):
            sa.send_email({"smtp_host": "h", "security": "none", "from": "a@example.org", "to": ["b@example.org"]},
                          [], [], TIERS, 15, 5, notice=self.NOTICE)
        self.assertEqual(sent[0]["Subject"], "Setpoint is running")
        self.assertIn("3 run(s) since yesterday", sent[0].get_body(("plain",)).get_content())
        self.assertIn("All sources answered.", sent[0].get_body(("html",)).get_content())


PLATFORM = {"name": "Platform", "match": T("product", "matches", "^platform")}
SERVER = {"name": "Server", "includes": ["Platform"], "match": T("product", "matches", "^server")}
ADDON = {"name": "Add-on", "includes": ["Server"], "match": T("product", "matches", "^add-on")}


class Includes(unittest.TestCase):
    """A flaw in something a product is built on is often filed under that other thing, not under the product.
    A product can therefore name the products it includes; running it switches those on too."""

    def load(self, run, products, stack=None):
        return sa.load_config(Validation().write({"run": run, **(stack or {})}, Validation.RULES, products))

    def alerts_for(self, conf, product_name):
        flaw = finding(pairs=[("Acme", product_name)], exploited_sources=["cisa-kev"], exploited_at=days_ago(1))
        return [a["stack"] for a in sa.apply_rules({flaw["id"]: flaw}, conf)]

    def test_a_flaw_filed_under_an_included_product_alerts(self):
        alone = self.load(["Server"], [PLATFORM, {**SERVER, "includes": []}])
        self.assertEqual(self.alerts_for(alone, "Platform 11"), [], "without the link it is missed")
        linked = self.load(["Server"], [PLATFORM, SERVER])
        self.assertEqual(self.alerts_for(linked, "Platform 11"), [["Platform"]])
        self.assertEqual(self.alerts_for(linked, "Server 3"), [["Server"]])

    def test_the_link_runs_one_way_and_through_several_steps(self):
        only_platform = self.load(["Platform"], [PLATFORM, SERVER, ADDON])
        self.assertEqual([p["name"] for p in only_platform["products"]], ["Platform"], "running the base does not imply what is built on it")
        chain = self.load(["Add-on"], [PLATFORM, SERVER, ADDON])
        self.assertEqual(sorted(p["name"] for p in chain["products"]), ["Add-on", "Platform", "Server"])

    def test_products_that_include_each_other_do_not_loop(self):
        loop = self.load(["Server"], [{**PLATFORM, "includes": ["Server"]}, SERVER])
        self.assertEqual(sorted(p["name"] for p in loop["products"]), ["Platform", "Server"])

    def test_an_unknown_or_malformed_include_is_refused_by_name(self):
        with self.assertRaises(sa.ConfigError) as caught:
            self.load(["Server"], [PLATFORM, {**SERVER, "includes": ["Platfrom"]}])
        self.assertIn("Platfrom", str(caught.exception))
        self.assertIn("Server", str(caught.exception))
        for bad in ("Platform", [7], {"Platform": True}):
            with self.assertRaises(sa.ConfigError, msg=repr(bad)):
                self.load(["Server"], [PLATFORM, {**SERVER, "includes": bad}])

    def test_a_product_the_user_switched_off_stays_off_and_they_are_told(self):
        conf = self.load(["Server"], [{**PLATFORM, "enabled": False}, SERVER])
        self.assertEqual([p["name"] for p in conf["products"]], ["Server"])
        self.assertTrue(any("Platform" in w and "Server" in w for w in conf["warnings"]), conf["warnings"])

    def test_a_switched_off_product_brings_nothing_with_it(self):
        conf = self.load(["Server", "Add-on"], [PLATFORM, {**SERVER, "includes": []}, {**ADDON, "enabled": False, "includes": ["Platform"]}])
        self.assertEqual([p["name"] for p in conf["products"]], ["Server"])

    def test_the_user_can_cut_a_shipped_link_in_their_own_file(self):
        conf = self.load(["Server"], [PLATFORM, SERVER], stack={"products": [{**SERVER, "includes": []}]})
        self.assertEqual([p["name"] for p in conf["products"]], ["Server"])

    def test_the_check_says_why_a_product_is_on(self):
        path = Validation().write({"run": ["Server"]}, Validation.RULES, [PLATFORM, SERVER])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(sa.main([str(path), "--check"]), 0)
        line = next(l for l in out.getvalue().splitlines() if "Platform" in l and l.strip().startswith("on"))
        self.assertIn("Server", line, "the user did not list Platform; the check must say what switched it on")

    def test_shipped_catalog_links_a_web_server_to_the_system_it_is_part_of(self):
        conf = shipped(["IIS"])
        self.assertIn("Windows", [p["name"] for p in conf["products"]])
        flaw = finding(pairs=[("Microsoft", "Windows Server 2022")], exploited_sources=["cisa-kev"], exploited_at=days_ago(1))
        self.assertEqual([a["tier"] for a in sa.apply_rules({flaw["id"]: flaw}, conf)], ["act_now"])

    def test_opt_in_latest_listing_rule_can_still_show_both_dates(self):
        old, fresh = datetime(2022, 3, 25, tzinfo=timezone.utc), days_ago(2)
        facts = [sa.fact("a", "CVE-2012-9", [("PHP Group", "PHP")], "t", exploited_sources=["first-catalog"], exploited_at=old),
                 sa.fact("b", "CVE-2012-9", [("PHP Group", "PHP")], "t", exploited_sources=["later-catalog"], exploited_at=fresh)]
        findings = sa.combine(facts)
        for f in findings.values():
            sa.derive(f)
        cfg = shipped(["PHP"])
        self.assertEqual(sa.apply_rules(findings, cfg), [])
        cfg["rules"] = [{"name":"Latest listing", "tier":"act_now",
                         "when":T("exploited_listed_at", "within_days", 14),
                         "why":"First {exploited_first_at}, latest {exploited_listed_at}"}]
        alerts = sa.apply_rules(findings, cfg)
        self.assertEqual([a["tier"] for a in alerts], ["act_now"])
        why = " ".join(alerts[0]["why"])
        self.assertIn("2022-03-25", why, "when it was first known to be exploited")
        self.assertIn(fresh.date().isoformat(), why, "when the newest listing appeared")

    def test_every_shipped_link_points_at_a_real_product(self):
        catalog = json.loads((FIXTURES / "products.json").read_text(encoding="utf-8"))["products"]
        names = {p["name"] for p in catalog}
        links = [(p["name"], inc) for p in catalog for inc in p.get("includes", [])]
        self.assertGreater(len(links), 0)
        self.assertEqual([l for l in links if l[1] not in names or l[0] == l[1]], [])


class FirstSight(unittest.TestCase):
    """'New' means new to the tool, judged from its own memory, not from the dates sources supply.
    Each test drives whole runs on chosen days, with the sources and the sender replaced by stand-ins."""

    RULES = {"tiers": {"act_now": {"rank": 1, "label": "ACT NOW", "first_run": "send"},
                       "patch_soon": {"rank": 2, "label": "PATCH SOON", "first_run": "record"}},
             "rules": [{"name": "Exploited", "tier": "act_now", "when": {"all": [
                           T("exploited", "==", True), T("exploited_listed_at", "within_days", 14)]}},
                       {"name": "Critical", "tier": "patch_soon", "when": {"all": [T("cvss", ">=", 9), {"any": [
                           T("published", "within_days", 14), T("cvss_changed_at", "within_days", 14)]}]}}]}

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        (self.dir / "rules.json").write_text(json.dumps(self.RULES), encoding="utf-8")
        (self.dir / "stack.json").write_text(json.dumps(
            {"products": [WIDGET], "state_path": "state.json", "delivery": CommandLine.TEAMS}), encoding="utf-8")
        self.day0 = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
        self.sent, self.requests = [], []

    def at(self, day):
        return self.day0 + timedelta(days=day)

    def listing(self, n, catalog, claimed_day=None, complete=True):
        """Catalog `catalog` lists flaw n as exploited. claimed_day: the date the catalog itself gives, if any."""
        when = self.at(claimed_day) if claimed_day is not None else None
        return sa.fact("catalogs", f"CVE-2026-{n}", [("Acme", "Widget Server")], f"flaw {n}", exploited_sources=[catalog],
                       exploited_at=when, exploited_since={catalog: when} if when else None, listing_complete=complete)

    def flaw(self, n, published_day, cvss=None, **more):
        return sa.fact("disclosures", f"CVE-2026-{n}", [("Acme", "Widget Server")], f"flaw {n}",
                       published=self.at(published_day), cvss=cvss, **more)

    def run_on(self, day, facts, *argv):
        """One run on `day` with the sources returning `facts`. Returns the alerts sent as [(id, tier)]."""
        def source(opts, products, cutoff, timeout):
            self.requests.append({"day": day, "all_history": bool(opts.get("all_history")),
                                  "window_days": round((self.at(day) - cutoff).total_seconds() / 86400)})
            return list(facts)
        before = len(self.sent)
        send = lambda ch, alerts, errors, *rest: self.sent.extend((a["id"], a["tier"]) for a in alerts)
        with mock.patch.dict(sa.SOURCES, {"feed": source}, clear=True), mock.patch.dict(sa.SENDERS, {"teams": send}), \
                sa.clock_set(self.at(day)), contextlib.redirect_stdout(io.StringIO()):
            self.code = sa.main([str(self.dir / "stack.json"), *argv])
        return self.sent[before:]

    # --- the first run takes a baseline
    def test_first_run_sends_recent_urgent_alerts_and_records_the_rest_silently(self):
        facts = [self.listing(1, "cisa", claimed_day=-3), self.listing(2, "cisa", claimed_day=-400),
                 self.listing(3, "cisa"), self.flaw(4, published_day=-2, cvss=9.8)]
        self.assertEqual(self.run_on(0, facts), [("CVE-2026-1", "act_now")])
        self.assertEqual(self.run_on(1, facts), [], "nothing from the baseline may surface later")

    def test_first_run_treats_an_undated_mark_from_a_partial_source_as_history(self):
        # A source that shows only part of its history cannot say when this mark appeared. On the first run
        # that makes it existing history, not news; the same mark appearing later on a known flaw is news.
        marked = self.flaw(1, published_day=-200, cvss=7.0, exploited_sources=["vendor"])
        self.assertEqual(self.run_on(0, [marked]), [])
        self.assertEqual(self.run_on(1, [marked]), [])

    def test_first_run_asks_the_sources_for_their_whole_history(self):
        self.run_on(0, [])
        self.run_on(1, [])
        self.assertEqual([r["all_history"] for r in self.requests], [True, False])

    # --- after the baseline, a listing is new when the tool first sees it
    def test_a_backdated_or_undated_new_listing_still_alerts(self):
        self.run_on(0, [self.listing(1, "cisa", claimed_day=-3)])
        backdated = self.listing(2, "cisa", claimed_day=-6000)
        undated = self.listing(3, "cisa")
        self.assertEqual(sorted(self.run_on(1, [backdated, undated])), [("CVE-2026-2", "act_now"), ("CVE-2026-3", "act_now")])

    def test_an_old_listing_seen_again_with_fresh_dates_does_not_alert(self):
        self.run_on(0, [self.listing(1, "cisa", claimed_day=-400)])
        self.assertEqual(self.run_on(5, [self.listing(1, "cisa", claimed_day=5)]), [], "re-recording is not a new listing")

    def test_a_catalog_new_to_the_tool_is_baselined_not_flooded(self):
        self.run_on(0, [self.listing(1, "cisa", claimed_day=-400)])
        imported = [self.listing(n, "newcatalog", claimed_day=-900) for n in range(100, 130)] + [self.listing(99, "newcatalog")]
        self.assertEqual(self.run_on(3, imported), [], "an import of old entries must not look like 31 new attacks")
        self.assertEqual(self.run_on(4, imported + [self.listing(200, "newcatalog", claimed_day=-900)]),
                         [("CVE-2026-200", "act_now")], "once known, the catalog's next listing is new")

    def test_a_second_catalog_listing_an_already_alerted_flaw_does_not_repeat(self):
        known = [self.listing(50, "cisa", claimed_day=-400), self.listing(51, "other", claimed_day=-400)]
        self.run_on(0, known)
        self.assertEqual(self.run_on(1, known + [self.listing(1, "cisa")]), [("CVE-2026-1", "act_now")])
        self.assertEqual(self.run_on(2, known + [self.listing(1, "cisa"), self.listing(1, "other")]), [])

    # --- a source that only shows part of its history (it cannot be baselined completely)
    def test_partial_source_mark_appearing_on_a_flaw_already_seen_is_new(self):
        unmarked = self.flaw(1, published_day=-40, cvss=7.0)
        self.run_on(0, [unmarked])
        marked = self.flaw(1, published_day=-40, cvss=7.0, exploited_sources=["vendor"], exploited_at=self.at(-40))
        self.assertEqual(self.run_on(1, [marked]), [("CVE-2026-1", "act_now")])

    def test_partial_source_old_mark_on_a_flaw_never_seen_before_is_not_new(self):
        self.run_on(0, [])
        old = self.flaw(1, published_day=-400, cvss=7.0, exploited_sources=["vendor"], exploited_at=self.at(-400))
        self.assertEqual(self.run_on(1, [old]), [])

    def assessment(self, n, claimed_day=None):
        """A second source's own record of flaw n, carrying a mark from a catalog it shows only in part."""
        when = self.at(claimed_day) if claimed_day is not None else None
        return sa.fact("records", f"CVE-2026-{n}", [("Acme", "Widget Server")], f"flaw {n}",
                       exploited_sources=["assessor"], exploited_at=when)

    def test_an_old_dated_mark_in_a_record_never_read_before_is_not_new(self):
        # The flaw is known through another catalog, but this source's record of it was never read, so
        # nothing shows the mark was absent before. Its own old date stands.
        known = self.listing(1, "cisa", claimed_day=-400)
        self.assertEqual(self.run_on(0, [known]), [])
        self.assertEqual(self.run_on(1, [known, self.assessment(1, claimed_day=-399)]), [])
        self.assertEqual(self.run_on(2, [known, self.assessment(1, claimed_day=-399)]), [])

    def test_a_recent_or_undated_mark_in_a_record_never_read_before_still_alerts(self):
        known = [self.listing(1, "cisa", claimed_day=-400), self.listing(2, "cisa", claimed_day=-400)]
        self.run_on(0, known)
        self.assertEqual(sorted(self.run_on(1, known + [self.assessment(1, claimed_day=0), self.assessment(2)])),
                         [("CVE-2026-1", "act_now"), ("CVE-2026-2", "act_now")])

    def test_an_old_dated_mark_added_to_a_record_read_before_is_new(self):
        known = self.listing(1, "cisa", claimed_day=-400)
        unmarked = sa.fact("records", "CVE-2026-1", [("Acme", "Widget Server")], "flaw 1")
        self.run_on(0, [known, unmarked])
        self.assertEqual(self.run_on(1, [known, self.assessment(1, claimed_day=-399)]), [("CVE-2026-1", "act_now")])

    # --- a score that arrives late
    def test_a_flaw_scored_critical_long_after_publication_alerts_when_the_score_appears(self):
        self.run_on(0, [])
        for day in (1, 8, 15, 19):                      # the tool keeps running; the flaw stays unscored
            self.assertEqual(self.run_on(day, [self.flaw(1, published_day=1)]), [])
        # Day 20: published 19 days ago, so the publication window has passed. Only the new score can trigger.
        self.assertEqual(self.run_on(20, [self.flaw(1, published_day=1, cvss=9.8)]), [("CVE-2026-1", "patch_soon")])
        self.assertEqual(self.run_on(21, [self.flaw(1, published_day=1, cvss=9.8)]), [])

    def test_an_old_critical_flaw_merely_seen_for_the_first_time_does_not_alert(self):
        self.run_on(0, [])
        self.assertEqual(self.run_on(1, [self.flaw(1, published_day=-300, cvss=9.8)]), [])

    # --- a pause longer than the normal window
    def test_after_a_long_pause_the_gap_is_fetched_and_judged_as_if_no_time_had_passed(self):
        self.run_on(0, [])
        self.run_on(1, [])
        during_pause = [self.flaw(1, published_day=5, cvss=9.8), self.listing(2, "cisa", claimed_day=4)]
        sent = self.run_on(25, during_pause)
        self.assertEqual(sorted(sent), [("CVE-2026-1", "patch_soon"), ("CVE-2026-2", "act_now")])
        resumed = self.requests[-1]
        self.assertTrue(resumed["all_history"])
        self.assertGreaterEqual(resumed["window_days"], 24, "the fetch must reach back to the last run")

    def test_dry_run_looks_but_does_not_learn(self):
        known = [self.listing(50, "cisa", claimed_day=-400)]
        self.run_on(0, known)
        self.assertEqual(self.run_on(1, known + [self.listing(1, "cisa")], "--dry-run"), [])
        self.assertEqual(self.run_on(2, known + [self.listing(1, "cisa")]), [("CVE-2026-1", "act_now")],
                         "had the dry run remembered the listing, the real run would have stayed silent")


class Schema(unittest.TestCase):
    """The JSON Schemas in schema/ must describe exactly the vocabulary the engine accepts."""

    def load(self, name):
        return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))

    def test_schema_vocabulary_matches_the_engine(self):
        rules = self.load("rules")["$defs"]["test"]["properties"]
        self.assertEqual(set(rules["field"]["enum"]), set(sa.FIELDS))
        self.assertEqual(set(rules["op"]["enum"]), set(sa.OPS))
        for name in ("products", "stack"):
            product_fields = set(self.load(name)["$defs"]["test"]["properties"]["field"]["enum"])
            self.assertEqual(product_fields, {f for f in sa.FIELDS if not f.startswith("stack.")})

    def test_source_guide_covers_the_schema_and_reader_choices(self):
        fields = self.load("source")["properties"]
        guide = (HERE.parent / "docs" / "SOURCES.md").read_text(encoding="utf-8")
        terms = set(re.findall(r"`([^`\n]+)`", guide))
        required = set(fields) - {"$schema"}
        required.update(fields["type"]["enum"], fields["cve_scope"]["enum"])
        required.update({"include_default_sources", "selectors.ids", "selectors.severity",
                         "json_fields.score", "json_fields.severity", "td[label=Published]"})
        self.assertEqual(required - terms, set(), "Source settings missing from the guide")
        evidence = {"reported_packages", "assessment_source", "assessment_description",
                    "confidentiality_impact", "integrity_impact", "availability_impact"}
        self.assertEqual(evidence - terms, set(), "Assessment fields missing from the guide")

    def test_schema_settings_match_the_engine(self):
        beat = self.load("stack")["properties"]["delivery"]["properties"]["heartbeat"]["properties"]
        self.assertEqual(set(beat["channel"]["enum"]), set(sa.SENDERS))
        self.assertEqual((beat["hour"]["minimum"], beat["hour"]["maximum"]), (0, 23))
        for name in ("products", "stack"):
            props = self.load(name)["$defs"]["product"]["properties"]
            self.assertIn("includes", props, name)
            self.assertIn("exclude_products", props, name)
            self.assertIn("installed_versions", props, name)
            self.assertIn("version_pattern", props, name)
        sources = self.load("stack")["properties"]["sources"]
        for source in [*sources["properties"].values(), sources["additionalProperties"]]:
            self.assertIn("min_records", source["properties"])
            self.assertIn("max_age_days", source["properties"])
        self.assertIn("url", sources["additionalProperties"]["required"])


class Randomised(unittest.TestCase):
    VALUES = [None, True, False, 0, 9.8, -1, "", "critical", "Microsoft", ["a", "b"], [], NOW, days_ago(400),
              {"name": "x", "tags": ["t"]}, {"tags": None}, 10 ** 12, "(", "\\"]

    def random_condition(self, rng, depth=0):
        if depth < 3 and rng.random() < 0.4:
            kind = rng.choice(["all", "any", "not"])
            if kind == "not":
                return {"not": self.random_condition(rng, depth + 1)}
            return {kind: [self.random_condition(rng, depth + 1) for _ in range(rng.randint(1, 3))]}
        field = rng.choice(sorted(sa.FIELDS))
        op = rng.choice(sorted(sa.LIST_OPS) if field in sa.LIST_FIELDS else list(sa.OPS))
        value = {"matches": rng.choice(["a", r"\bx\b", ["^m", "t$"], "."]), "in": rng.choice([[], ["a", 1, None]]),
                 "exists": rng.choice([True, False])}.get(op)
        if op in (">", ">=", "<", "<=", "within_days", "older_than_days"):
            value = rng.choice([0, 7.5, 14, -3])
        elif op in ("==", "!=", "contains"):
            value = rng.choice([None, True, 9, "critical", "t"])
        return T(field, op, value)

    def random_facts(self, rng):
        return {f.split(".")[0]: rng.choice(self.VALUES) for f in sa.FIELDS if rng.random() < 0.8}

    def test_groups_combine_their_parts_correctly(self):
        """all / any / not must agree with their parts for any conditions and any facts, however odd the facts."""
        rng = random.Random(20261212)
        for _ in range(3000):
            a, b, facts = self.random_condition(rng), self.random_condition(rng), self.random_facts(rng)
            ea, eb = sa.evaluate(a, facts), sa.evaluate(b, facts)
            self.assertIs(sa.evaluate({"all": [a, b]}, facts), ea and eb)
            self.assertIs(sa.evaluate({"any": [a, b]}, facts), ea or eb)
            self.assertIs(sa.evaluate({"not": a}, facts), not ea)
            self.assertIs(sa.evaluate({"not": {"any": [a, b]}}, facts), (not ea) and (not eb))

    def well_formed(self, cond):
        """An independent statement of what a condition may look like."""
        if not isinstance(cond, dict):
            return False
        groups = [k for k in ("all", "any", "not") if k in cond]
        if groups:
            if len(groups) != 1 or "field" in cond:
                return False
            if groups[0] == "not":
                return self.well_formed(cond["not"])
            parts = cond[groups[0]]
            return isinstance(parts, list) and bool(parts) and all(self.well_formed(c) for c in parts)
        field, op = cond.get("field"), cond.get("op")
        return isinstance(field, str) and isinstance(op, str) and field in sa.FIELDS and op in sa.OPS and "value" in cond

    def test_malformed_conditions_are_refused_and_only_well_formed_ones_accepted(self):
        rng = random.Random(7)
        junk = [None, 1, "x", [], {}, [1], {"a": 1}, True]
        keys = ["field", "op", "value", "all", "any", "not", "extra"]
        accepted = refused = 0
        for _ in range(6000):
            if rng.random() < 0.3:      # pure junk
                cond = {k: rng.choice(junk + sorted(sa.FIELDS)[:3] + list(sa.OPS)[:3]) for k in rng.sample(keys, rng.randint(0, 4))}
            else:                       # a valid condition, usually damaged in one place
                cond = dict(self.random_condition(rng))
                damage = rng.choice(["none", "drop", "field", "op", "value", "extra", "group"])
                if damage == "drop":
                    del cond[rng.choice(sorted(cond))]
                elif damage in ("field", "op", "value"):
                    cond[damage] = rng.choice(junk)
                elif damage == "extra":
                    cond["extra"] = rng.choice(junk)
                elif damage == "group":
                    cond[rng.choice(["all", "any", "not"])] = rng.choice(junk + [[self.random_condition(rng)]])
            try:
                sa.validate_condition(cond, "fuzz", allow_stack=True)   # any error other than ConfigError fails the test
            except sa.ConfigError:
                refused += 1
                self.assertFalse(self.well_formed(cond) and self.types_ok(cond), f"refused a valid condition: {cond}")
                continue
            accepted += 1
            self.assertTrue(self.well_formed(cond), f"accepted a malformed condition: {cond}")
        self.assertGreater(accepted, 20, "the generator must produce some valid conditions for this test to mean anything")
        self.assertGreater(refused, 1000)

    def types_ok(self, cond):
        """Value types each operator needs (only called for single tests that are otherwise well formed)."""
        if "field" not in cond:
            return False          # groups made of junk are judged by well_formed alone
        op, value = cond["op"], cond["value"]
        if cond["field"] in ("exploited_sources", "sources", "stack.tags") and op not in ("contains", "matches", "exists"):
            return False
        if op in (">", ">=", "<", "<=", "within_days", "older_than_days"):
            return isinstance(value, (int, float))
        if op == "matches":
            return isinstance(value, str) and value != "("
        if op == "in":
            return isinstance(value, list)
        return True


if __name__ == "__main__":
    unittest.main()
