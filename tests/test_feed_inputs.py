"""Exercise the feed boundaries without using the network or editable settings."""
import contextlib
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_identity import A, B, RULES, feed
from .test_rules import NOW, days_ago, conf


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


HTML = {"type":"html", "url":"https://vendor.example/index", "issue_links":True,
        "selectors":{"item":"article.notice", "link":"a", "title":"h2", "date":"time", "description":"p"},
        "products":[{"pattern":"Widget", "vendor":"Acme", "product":"Widget"}]}
ROW = f"""<article class="new notice"><a href="/news/item/?utm_source=copy"><h2>Widget &amp;
<b>fix</b></h2></a><time datetime="{NOW.isoformat()}">Today</time>
<p>Update {A}</p><script>{B}</script></article>"""
class Inputs(unittest.TestCase):
    def test_html_replays_with_rss_once_and_separates_multiple_ids(self):
        rows = sa.advisory_facts("page", HTML, "<aside>"+B+"</aside>"+ROW, days_ago(1))
        self.assertEqual([(r["id"],r["title"],r["advised_at"]) for r in rows],[(A,"Widget & fix",NOW)])
        self.assertEqual(rows[0]["issue_link"], feed()[0]["issue_link"])
        replay = bt.with_advisories({}, {}, rows+feed(ids=A), {**conf(RULES),"cfg":{}}, days_ago(1),NOW)
        self.assertEqual([a["tier"] for a in replay[A]],["patch_soon"])
        many = sa.advisory_facts("page",HTML,ROW.replace(A,A+" "+B),days_ago(1))
        self.assertEqual([r["id"] for r in many],[A,B])

    def test_partial_page_and_changed_layout_are_visible(self):
        for broken in (ROW.replace("/news/item/", "javascript:bad"), ROW.replace("h2","h4"),
                       ROW.replace(NOW.isoformat(),"yesterday"),ROW.split("</article>")[0]):
            with self.assertRaises(sa.PartialSourceError) as ctx:
                sa.advisory_facts("page", HTML, broken+ROW, days_ago(1))
            self.assertEqual([r["id"] for r in ctx.exception.facts],[A])
        with self.assertRaisesRegex(ValueError,"no items"):
            sa.advisory_facts("page",HTML,"<h1>Sign in</h1>",days_ago(1))

    def test_date_format_uses_explicit_offset_and_cutoff(self):
        opts = {**HTML,"date_format":"%d.%m.%Y %H:%M %z","date_zones":{"CET":"+0100"}}
        page = ROW.replace(NOW.isoformat(),"13.12.2026 13:00 CET")
        self.assertEqual(sa.advisory_facts("news",opts,page,NOW)[0]["advised_at"],NOW)
        self.assertEqual(sa.advisory_facts("news",opts,page.replace("13:00","12:59"),NOW),[])

    def test_settings_reject_ambiguous_or_unsupported_sources(self):
        for bad in ({"selectors":{}},{"selectors":{**HTML["selectors"],"link":"a > *"}},
                    {"date_pattern":"("},{"date_pattern":""},{"date_format":"%Q"},{"date_zones":{"ZZ":"123"}},{"url":"https://"}):
            with self.assertRaisesRegex(sa.ConfigError,"sources.news"):
                sa.check_settings({"sources":{"news":{**HTML,**bad}}})
    def test_schema_covers_new_settings(self):
        props = json.loads((SCHEMAS/"stack.schema.json").read_text())["properties"]
        src = props["sources"]["additionalProperties"]["properties"]
        self.assertTrue({"date_format","date_zones"} <= src.keys())
        self.assertEqual(set(src["selectors"]["properties"]),set(HTML["selectors"]) | {"ids","score","severity"})
    def test_official_collection_reports_changed_description_and_keeps_title(self):
        opts = {"sources":{"news":HTML}}
        state = {}
        body = ROW.replace("Widget", "Widget "+A).replace("<p>","<aside>").replace("</p>","</aside>")
        with patch.dict(sa.SOURCES,{},clear=True), patch.object(sa.feed_io,"read_feed",return_value=body), \
                contextlib.redirect_stdout(io.StringIO()):
            rows, errors = sa.collect({**conf(RULES),"cfg":opts},5,days_ago(1),False,state)
        self.assertEqual([r["id"] for r in rows],[A])
        self.assertEqual(state["polled"],["news"])
        self.assertIn("description",str(errors))
        self.assertIn("retry_from",state["coverage"]["news"])
