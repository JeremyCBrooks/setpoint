"""Comparing installed versions with published ranges. Expected answers never come from the code under test."""
import json
import unittest
from pathlib import Path

import version_claims as vc

PAIRS = Path(__file__).parent / "fixtures" / "version_pairs.json"


def status(entry, version, supported=True):
    return vc.compare(vc.from_cve([entry]), [(version, supported)])[0]


def entry(*versions, default=None):
    made = {"vendor": "Acme", "product": "Widget", "versions": list(versions)}
    return {**made, "defaultStatus": default} if default else made


def affected(low, **high):
    return {"version": low, "status": "affected", **high}


class PublishedRecords(unittest.TestCase):
    def test_real_records_match_the_answers_read_from_them(self):
        cases = json.loads(PAIRS.read_text(encoding="utf-8"))["cases"]
        self.assertGreaterEqual(sum(len(c["expect"]) for c in cases), 100)
        for case in cases:
            for version, expected in case["expect"].items():
                with self.subTest(id=case["id"], product=case["affected"]["product"], version=version):
                    self.assertEqual(status(case["affected"], version), expected)


class Doubt(unittest.TestCase):
    def test_an_unlisted_version_is_cleared_only_while_it_is_supported(self):
        record = entry(affected("8.3.0", lessThan="8.3.8"), default="unaffected")
        self.assertEqual(status(record, "7.0.5"), "not_affected")
        self.assertEqual(status(record, "7.0.5", supported=False), "unknown")
        self.assertEqual(status(record, "8.3.8", supported=False), "not_affected")   # the fix itself is a statement

    def test_one_old_version_decides_for_all(self):
        record = vc.from_cve([entry(affected("0", lessThan="8.3.8"), default="unaffected")])
        self.assertEqual(vc.compare(record, [("8.3.9", True), ("8.3.7", True)])[0], "affected")
        self.assertEqual(vc.compare(record, [("8.3.9", True), ("8.3", True)])[0], "unknown")
        self.assertEqual(vc.compare(record, [])[0], "unknown")

    def test_publishers_who_disagree_leave_the_version_affected(self):
        fixed = vc.from_cve([entry(affected("0", lessThan="8.3.8"), default="unaffected")])
        wider = vc.from_expressions("Acme", "Widget", ["< 8.3.12"])
        self.assertEqual(vc.compare(fixed, [("8.3.9", True)])[0], "not_affected")
        self.assertEqual(vc.compare(fixed + wider, [("8.3.9", True)])[0], "affected")
        unread = vc.from_expressions("Acme", "Widget", ["before the spring release"])
        self.assertEqual(vc.compare(fixed + unread, [("8.3.9", True)])[0], "unknown")

    def test_status_changes_inside_a_range(self):
        record = entry(affected("5.0", lessThan="*", changes=[{"at": "5.4.2", "status": "unaffected"},
                                                              {"at": "6.0.0", "status": "affected"}]))
        for version, expected in (("5.4.1", "affected"), ("5.4.2", "not_affected"), ("6.0.0", "affected"),
                                  ("4.9", "unknown")):
            with self.subTest(version=version):
                self.assertEqual(status(record, version), expected)

    def test_a_two_part_fix_does_not_clear_the_rest_of_its_major_version(self):
        self.assertEqual(status(entry(affected("8.0", lessThan="8.2")), "8.5"), "unknown")

    def test_malformed_versions_never_clear_or_crash(self):
        for bad in (None, 7, {"status": "affected"}, {"version": ["1"], "status": "affected"},
                    affected("1.0.0", lessThan=None), affected("1.0.0", lessThan="1.0.5-rc1"),
                    affected("1.0.0", lessThan="1.0.5", changes=[3]), {"version": "1.0", "status": "maybe"}):
            with self.subTest(bad=bad):
                self.assertEqual(status(entry(bad, default="unaffected"), "9.0.0"), "unknown")

    def test_distribution_packages_are_not_compared_as_upstream_versions(self):
        for order in ("rpm", "deb"):
            record = entry(affected("0", lessThan="8.3.6", versionType=order), default="unaffected")
            self.assertEqual(status(record, "8.3.9"), "unknown")


class OtherFormats(unittest.TestCase):
    def test_text_ranges(self):
        for text, inside, outside in ((">= 8.3.0, < 8.3.38", "8.3.37", "8.3.38"), ("< 8.2.37", "8.2.36", "8.2.37"),
                                      (">=7.6.0|<7.6.8", "7.6.7", "7.6.8")):
            with self.subTest(text=text):
                made = vc.from_expressions("v", "p", [text])
                self.assertEqual(vc.compare(made, [(inside, True)])[0], "affected")
                self.assertEqual(vc.compare(made, [(outside, True)])[0], "not_affected")
        whole = vc.from_expressions("v", "p", ["8.0 all versions"], ["8.2.1"])
        self.assertEqual(vc.compare(whole, [("8.0.99", True)])[0], "affected")
        self.assertEqual(vc.compare(whole, [("8.2.1", True)])[0], "not_affected")
        self.assertEqual(vc.compare(whole, [("8.1.0", True)])[0], "unknown")

    def nvd(self, *matches, status="Analyzed"):
        return vc.from_nvd({"vulnStatus": status, "configurations": [{"nodes": [{"operator": "OR", "negate": False,
                            "cpeMatch": [{"vulnerable": True, **m} for m in matches]}]}]})

    def test_nvd_configurations(self):
        php = "cpe:2.3:a:php:php:{}:*:*:*:*:*:*:*"
        made = self.nvd({"criteria": php.format("*"), "versionEndExcluding": "5.3.12"},
                        {"criteria": php.format("*"), "versionStartIncluding": "5.4.0", "versionEndExcluding": "5.4.2"},
                        {"criteria": "cpe:2.3:o:debian:debian_linux:6.0:*:*:*:*:*:*:*"})
        self.assertEqual([m[:2] for m in made], [["php", "php"], ["debian", "debian linux"]])
        for version, expected in (("5.3.11", "affected"), ("5.4.1", "affected"), ("5.4.2", "not_affected"),
                                  ("8.3.38", "not_affected")):
            self.assertEqual(vc.compare(made[:1], [(version, True)])[0], expected, version)
        self.assertEqual(vc.compare(made[:1], [("8.3.38", False)])[0], "unknown")

    def test_nvd_entries_without_a_usable_version_or_analysis_do_not_clear(self):
        php = "cpe:2.3:a:php:php:{}:*:*:*:*:*:*"
        self.assertEqual(self.nvd({"criteria": php.format("5.3.0:*")}, status="Awaiting Analysis"), [])
        for version in ("-:*", "8.0.0:rc1"):
            self.assertEqual(vc.compare(self.nvd({"criteria": php.format(version)}), [("8.3.1", True)])[0], "unknown")
        self.assertEqual(vc.compare(self.nvd({"criteria": php.format("*:*")}), [("8.3.1", True)])[0], "affected")


class Text(unittest.TestCase):
    def test_ranges_read_as_plain_text(self):
        made = vc.from_cve([entry(affected("0", lessThan="8.2.37"), affected("8.3.0", lessThan="8.3.38"))])
        self.assertEqual(vc.describe(made), "< 8.2.37, 8.3.0 to < 8.3.38")
        many = vc.from_cve([entry(*(affected(f"9.16.{n}") for n in range(1, 40)))])
        self.assertEqual(vc.describe(many), "39 listed versions")
        self.assertEqual(vc.describe(vc.from_cve([entry(affected("n/a"))])), "")


if __name__ == "__main__":
    unittest.main()
