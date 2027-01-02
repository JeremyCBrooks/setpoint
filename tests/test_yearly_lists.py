"""Publishers that start an empty list every January: a quiet start is no failure, a broken page still is."""
import json
import unittest
from datetime import datetime, timedelta, timezone

import project_layout
import setpoint as sa

ROW = ("<tr class='advisory-row'><td class='advisory-title-cell'><a href='/advisories/ZDI-27-001/'>Example flaw</a></td>"
       "<td data-label='CVE'>CVE-2027-1001</td><td data-label='CVSS'>7.8</td><td data-label='Published'>2027-01-08</td></tr>")
PAGE = "<html><table id='advisories-table' aria-label='Published Advisories Table'><tbody>{}</tbody></table></html>"
ITEM = ("<item><title>ZDI-27-001: Example flaw</title><link>https://www.zerodayinitiative.com/advisories/ZDI-27-001/</link>"
        "<description>CVE-2027-1001</description><pubDate>Fri, 08 Jan 2027 00:00:00 -0600</pubDate></item>")
FEED = "<rss version='2.0'><channel><title>ZDI: Published Advisories</title>{}</channel></rss>"
LISTS = {"zdi": FEED, "zdi_disclosures": PAGE}


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


class YearlyLists(unittest.TestCase):
    def read(self, name, body, when, **over):
        """The shipped definition, read through the live collector."""
        opts = {**json.loads((project_layout.ROOT / "config" / "sources" / f"{name}.json").read_text(encoding="utf-8")), "products": [],
                "_name": name, **over}
        with sa.clock_set(at(when)):
            return sa.src_advisory(opts, [], at(when) - timedelta(days=14), 5, lambda *a, **k: body.encode())

    def test_an_empty_list_in_january_is_a_quiet_read(self):
        for name, page in LISTS.items():
            for when in ("2027-01-01", "2028-01-31T23:59"):
                with self.subTest(name, when=when):
                    self.assertEqual(self.read(name, page.format(""), when), [])

    def test_the_same_empty_list_fails_at_any_other_time(self):
        for name, page in LISTS.items():
            for when in ("2027-02-01", "2026-12-31T23:59"):
                with self.subTest(name, when=when), self.assertRaisesRegex(ValueError, "no items"):
                    self.read(name, page.format(""), when)

    def test_another_page_in_january_still_fails(self):
        for name, body in (("zdi", "<rss version='2.0'><channel><title>Maintenance</title></channel></rss>"),
                           ("zdi", "<html><title>Published Advisories</title></html>"),
                           ("zdi_disclosures", "<h1>Sign in</h1>")):
            with self.subTest(body), self.assertRaises(ValueError):
                self.read(name, body, "2027-01-02")

    def test_a_changed_row_in_january_is_not_taken_for_an_empty_list(self):
        for old in ("advisory-title-cell", "advisory-row"):
            with self.subTest(old), self.assertRaises(ValueError):
                self.read("zdi_disclosures", PAGE.format(ROW.replace(old, "renamed")), "2027-01-09")

    def test_the_first_advisory_of_the_year_is_read(self):
        for name, page in LISTS.items():
            rows = self.read(name, page.format(ROW if name == "zdi_disclosures" else ITEM), "2027-01-09")
            self.assertEqual([r["id"] for r in rows], ["CVE-2027-1001"], name)

    def test_a_source_without_the_setting_never_accepts_an_empty_list(self):
        with self.assertRaisesRegex(ValueError, "no items"):
            self.read("zdi", FEED.format(""), "2027-01-02", empty_list=None)

    def test_mistakes_in_the_setting_are_named(self):
        source = {"type": "rss", "url": "https://example.org/feed", "products": []}
        for value in ("01-31", {}, {"until": "01-31"}, {"until": "31-01", "contains": "x"}, {"until": "02-30", "contains": "x"},
                      {"until": "01-31", "contains": " "}, {"until": "01-31", "contains": "x", "extra": 1}):
            with self.subTest(value), self.assertRaisesRegex(sa.ConfigError, "empty_list"):
                sa.check_settings({"sources": {"feed": {**source, "empty_list": value}}})
        sa.check_settings({"sources": {"feed": {**source, "empty_list": {"until": "02-29", "contains": "x"}}}})


if __name__ == "__main__":
    unittest.main()
