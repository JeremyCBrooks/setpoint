"""Publications, registry and source comparison. All inputs are local and fictional."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import setpoint as sa
from project_layout import SCHEMAS
import backtest as bt
from .test_identity import A, B, URL, RULES, initial
from .test_rules import NOW, FIXTURES, conf, days_ago, T

LAB = {"name":"lab", "category":"research","type":"json","url":"https://vendor.example/feed",
       "poll_minutes":30,"enabled":True,"issue_links":True,
       "products":[{"pattern":"Widget","vendor":"Acme","product":"Widget"}]}
ITEM = {"title":"Widget disclosure","url":URL,"date_published":NOW.isoformat(),
        "content_text":"References https://other.example/context https://news.example/extra"}
def body(*items, **kw):
    return json.dumps({"items":items, **kw}).encode()


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


class Registry(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = self.root/"stack.json"
        self.cfg.write_text(json.dumps({"sources_dir":"labs","run":["Windows"],
             "products_path":str(FIXTURES/"products.json"),"rules_path":str(FIXTURES/"rules.json")}))
        self.folder = self.root/"labs"
        self.folder.mkdir()
        self.file = self.folder/"one.json"
        self.file.write_text(json.dumps(LAB))

    def test_directory_merges_polling_and_health_without_changing_configuration(self):
        cfg = sa.load_config(self.cfg)
        with patch.dict(sa.SOURCES,{},clear=True),patch.object(sa.feed_io,"read_feed",return_value=body(ITEM)), \
                contextlib.redirect_stdout(io.StringIO()):
            state = {}
            rows,errors=sa.collect(cfg,5,days_ago(1),False,state)
            self.assertFalse(errors)
            self.assertEqual([r["advisory_source"] for r in rows],["lab"])
            self.assertEqual(state["coverage"]["lab"]["count"],1)
            self.assertEqual(sa.collect(cfg,5,days_ago(1),False,state),([],[]))
        self.assertNotIn("sources",json.loads(self.cfg.read_text()))

    def test_collision_invalid_option_and_missing_directory_fail_visibly(self):
        other=self.folder/"two.json"
        other.write_text(json.dumps(LAB))
        with self.assertRaisesRegex(sa.ConfigError,"lab"):
            sa.load_config(self.cfg)
        for invalid in ({"poll_mintues":3},{"type":"typo"},{"json_fields":{"typo":"a"}},
                        {"max_pages":0},{"article_selector":"script > p"},{"signals":{"x":"["}},
                        {"products_from":"missing"},{"category":{}},{"url":"https://user@example.org/feed"},
                        {"name":"_hidden"},{"type":"rss","items_path":"data"}):
            other.write_text(json.dumps({**LAB,"name":"two",**invalid}))
            with self.subTest(invalid=invalid),self.assertRaisesRegex(sa.ConfigError,"two|hidden"):
                sa.load_config(self.cfg)
        self.cfg.write_text(self.cfg.read_text().replace('"labs"','"absent"'))
        with self.assertRaisesRegex(sa.ConfigError,'absent'):
            sa.load_config(self.cfg)

    def test_removed_observer_flags_cannot_start_a_run(self):
        with patch.object(sa,"load_config") as load,contextlib.redirect_stdout(io.StringIO()):
            for option in ("--observe","--observe-watch"):
                self.assertEqual(sa.main([option]),2)
            load.assert_not_called()

    def test_metadata_signals_and_versions_are_local_and_never_confirm_exploitation(self):
        opts={**LAB,"signals":{"disclosure":"disclos"},
              "products":[{**LAB["products"][0],"version_pattern":r"Widget (\d+)"}]}
        row,=sa.advisory_facts("lab",opts,body({**ITEM,"title":"Widget 4 disclosure "+A}),days_ago(1))
        self.assertEqual(row["pairs"],[("Acme","Widget 4")])
        self.assertFalse(row["exploited_sources"])
        rule={"name":"research","tier":"patch_soon","when":{"all":[T("advisory_category","==","research"),
                                                            T("advisory_signals","contains","disclosure")]}}
        cfg={**conf([rule]),"cfg":{}}
        self.assertEqual([d["id"] for d in sa.judge(cfg,initial(),[row],NOW,False)[1]],[A])
        other={**row,"advisory_category":"unrelated","sources":["elsewhere"]}
        self.assertFalse(sa.judge(cfg,initial(),[other,{**row,"advisory_signals":[]}],NOW,False)[1])

    def test_primary_permalink_matches_even_with_references_and_later_id(self):
        xml=f"""<rss><channel><item><title>Widget</title><pubDate>{days_ago(2).isoformat()}</pubDate>
        <link>{URL}?utm_source=copy</link><description>{ITEM["content_text"]}</description></item></channel></rss>"""
        first=sa.advisory_facts("one",{**LAB,"type":"rss"},xml,days_ago(4))
        second=sa.advisory_facts("two",LAB,body({**ITEM,"external_url":"https://more.example/extra"}),days_ago(4))
        self.assertEqual(first[0]["id"],second[0]["id"])
        third=sa.advisory_facts("third",LAB,body({**ITEM,"title":"Widget "+A}),days_ago(4))
        sent=bt.replay_records(first+second+third,{**conf(RULES),"cfg":{}},days_ago(4),NOW)
        self.assertEqual([(vid,a["when"]) for vid,a in sent],[(A,days_ago(2))])

    def test_external_reference_preserves_cve_but_does_not_replace_primary_link(self):
        data=body({**ITEM,"external_url":"https://more.example/news/"+B})
        rows=sa.advisory_facts("lab",LAB,data,days_ago(1))
        self.assertEqual([(r["id"],r["link"]) for r in rows],[(B,URL)])

    def test_research_priority_requires_impact_and_matching_product(self):
        cfg=sa.load_config(FIXTURES/"stack.json")
        opts={**LAB,"products":[{"pattern":"Windows","vendor":"Microsoft","product":"Windows"}]}
        def decide(title):
            row,=sa.advisory_facts("lab",opts,body({**ITEM,"title":title}),days_ago(1))
            return [r["tier"] for r in sa.judge(cfg,initial(),[row],NOW,False)[1]]
        self.assertEqual(decide("Windows Remote Code Execution Vulnerability"),["patch_soon"])
        self.assertFalse(decide("Widget Remote Code Execution Vulnerability"))
        self.assertFalse(decide("Windows research conference highlights"))

    def test_background_mention_cannot_borrow_a_research_headline(self):
        cfg=sa.load_config(FIXTURES/"stack.json")
        opts={**LAB,"products":[]}
        related=sa.fact("vendor",A,[("Microsoft","Windows")])
        def decide(title):
            row,=sa.advisory_facts("lab",opts,body({**ITEM,"title":title,"content_text":"Related "+A}),days_ago(1))
            return [r["tier"] for r in sa.judge(cfg,initial(),[row,related],NOW,False)[1]]
        self.assertEqual(decide("Research workflow for RCE"),[])
        self.assertEqual(decide("Remote code execution "+A),["patch_soon"])

    def test_json_paths_explicit_ids_and_partial_data(self):
        opts={**LAB,"items_path":"results.entries","json_fields":{"title":"label","link":"details.permalink",
              "date":"posted","description":"body","ids":"ids"},"cve_scope":"explicit"}
        raw={"label":"Widget","posted":NOW.isoformat(),"ids":[A],"details":{"permalink":"/news/item"},
             "body":"Background "+B}
        data=json.dumps({"results":{"entries":[{},raw]}})
        with self.assertRaises(sa.PartialSourceError) as caught:
            sa.advisory_facts("lab",opts,data,days_ago(1))
        self.assertEqual([(r["id"],r["link"]) for r in caught.exception.facts],[(A,URL)])

    def test_page_ceiling_and_failed_archive_keep_previous_pages(self):
        opts={**LAB,"_name":"lab","max_pages":2,"archive_urls":["https://vendor.example/archive"]}
        def read(url,timeout):
            if url.endswith("archive"):
                raise OSError("offline")
            return body({**ITEM,"title":A if url.endswith("/feed") else B},
                        next_url="/page2" if url.endswith("/feed") else "/page3")
        with patch.object(sa.feed_io,"read_feed",side_effect=read), self.assertRaises(sa.PartialSourceError) as err:
            sa.src_advisory(opts,[],days_ago(1),5)
        self.assertEqual([r["id"] for r in err.exception.facts],[A,B])
        self.assertIn("page",str(err.exception))
        self.assertIn("offline",str(err.exception))

    def test_unnumbered_bulletin_joins_existing_urgent_cve_before_delivery(self):
        self.file.write_text(json.dumps({**LAB, "type":"rss", "cve_scope":"primary",
            "id_pattern":r"LAB-\d+", "article_selector":".advisory", "article_cve_fallback":True}))
        opts = sa.load_config(self.cfg)["cfg"]["sources"]["lab"]
        rss = f"""<rss><channel><item><title>Critical Widget update</title><guid>LAB-21</guid>
            <link>{URL}</link><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>"""
        pages = {LAB["url"]: rss, URL: f'<main class="advisory">{A} and {A.lower()}</main><aside>{B}</aside>'}
        rows = sa.src_advisory(dict(opts, _name="lab"), [], days_ago(1), 5, read=lambda url, _: pages[url])
        state = initial()
        cfg = conf(RULES)
        cfg["cfg"] = {"sources":{"lab": opts}}
        proof = sa.fact("catalog", A, [("Acme","Widget")], exploited_sources=["catalog"], exploited_at=NOW)
        _, urgent = sa.judge(cfg, state, [proof], NOW, False)
        self.assertEqual([a["tier"] for a in urgent], ["act_now"])
        state["seen"]["act_now|" + A] = NOW.isoformat()
        findings, new = sa.judge(cfg, state, rows, NOW, False)
        self.assertEqual(new, [])
        self.assertIn("lab", findings[A]["sources"])
        self.assertEqual(state["aliases"]["LAB-21"], A)

    def test_article_fallback_separates_identifier_from_adjacent_numeric_fields(self):
        opts = {**LAB, "_name":"lab", "article_selector":"main", "article_cve_fallback":True}
        for html in ("<p>CVE-<b>2026</b>-1111</p><p>2026 update</p>",
                     f"<table><tr><td>{A}</td><td>9.8</td></tr></table>"):
            with self.subTest(html=html):
                pages = {LAB["url"]:body(ITEM), URL:f"<main>{html}</main>"}
                rows = sa.src_advisory(opts, [], days_ago(1), 5, read=lambda url, _: pages[url])
                self.assertEqual([r["id"] for r in rows], [A])

    def test_article_fallback_keeps_ambiguous_notices_and_skips_known_ids(self):
        opts = {**LAB, "_name":"lab", "article_selector":"main", "article_cve_fallback":True,
                "max_articles":1, "cve_scope":"primary"}
        listing = body({**ITEM, "url":URL + "/known", "content_text":A}, ITEM)
        pages = {LAB["url"]:listing, URL:f"<main>{A} and {B}</main>"}
        with patch.object(sa.feed_io, "read_feed", side_effect=lambda url, _: pages[url]) as read:
            rows = sa.src_advisory(opts, [], days_ago(1), 5)
        self.assertEqual([call.args[0] for call in read.call_args_list], [LAB["url"], URL])
        self.assertEqual(rows[0]["id"], A)
        self.assertTrue(rows[1]["id"].startswith("URL-"))
        state = initial()
        _, new = sa.judge(conf(RULES), state, rows, NOW, False)
        self.assertEqual({a["id"] for a in new}, {A, rows[1]["id"]})
        self.assertNotIn(B, state["aliases"].values())

    def test_article_fallback_only_supplies_identity_and_allows_later_escalation(self):
        opts = {**LAB, "_name":"lab", "article_selector":"main", "article_cve_fallback":True,
                "score_pattern":r"CVSS ([\d.]+)", "signals":{"urgent":"urgent"}}
        pages = {LAB["url"]:body(ITEM), URL:f"<main>{A} urgent CVSS 10.0</main>"}
        rows = sa.src_advisory(opts, [], days_ago(1), 5, read=lambda url, _: pages[url])
        self.assertEqual([(r["id"], r["cvss"], r["advisory_signals"]) for r in rows], [(A, None, [])])
        state = initial()
        _, first = sa.judge(conf(RULES), state, rows, NOW, False)
        self.assertEqual([(a["id"],a["tier"]) for a in first], [(A,"patch_soon")])
        state["seen"]["patch_soon|" + A] = NOW.isoformat()
        proof = sa.fact("catalog", A, [("Acme","Widget")], exploited_sources=["catalog"], exploited_at=NOW)
        _, later = sa.judge(conf(RULES), state, [proof], NOW, False)
        self.assertEqual([(a["id"],a["tier"]) for a in later], [(A,"act_now")])

    def test_article_fallback_retains_bulletin_on_failed_or_untrusted_detail(self):
        opts = {**LAB, "_name":"lab", "article_selector":"main", "article_cve_fallback":True}
        data = body(ITEM, {**ITEM, "url":"https://other.example/post"})
        def read(url, timeout):
            if url == LAB["url"]:
                return data
            if url != URL:
                self.fail("cross-origin read")
            raise OSError("offline")
        with self.assertRaises(sa.PartialSourceError) as err:
            sa.src_advisory(opts, [], days_ago(1), 5, read=read)
        self.assertIn("offline", str(err.exception))
        self.assertIn("origin", str(err.exception))
        self.assertEqual(len({r["id"] for r in err.exception.facts}), 2)

    def test_article_fallback_rejects_incompatible_extraction_modes(self):
        for opts in ({"article_cve_fallback":"yes"}, {"article_cve_fallback":True, "cve_scope":"headline"},
                     {"article_cve_fallback":True, "issue_links":False}):
            with self.subTest(opts=opts), self.assertRaisesRegex(ValueError, "article_cve_fallback"):
                sa.source_registry.validate({**LAB, "article_selector":"main", **opts})

    def test_structured_feed_cannot_silently_ignore_article_fallback(self):
        self.file.write_text(json.dumps({"type":"cisa", "name":"lab", "url":LAB["url"],
            "article_selector":"main", "issue_links":True, "article_cve_fallback":True}))
        with self.assertRaisesRegex(sa.ConfigError, "article_cve_fallback"):
            sa.load_config(self.cfg)

    def test_linked_article_reads_scoped_text_and_refuses_cross_origin(self):
        opts={**LAB,"_name":"lab","article_selector":"main.post","max_articles":2}
        def read(url,timeout):
            if url==LAB["url"]:
                return body(ITEM,{**ITEM,"url":"https://other.example/post"})
            if url==URL:
                return f'<main class="post">Update {A}</main><aside>{B}</aside>'.encode()
            raise AssertionError("followed an unexpected link")
        with patch.object(sa.feed_io,"read_feed",side_effect=read), self.assertRaises(sa.PartialSourceError) as err:
            sa.src_advisory(opts,[],days_ago(1),5)
        rows=err.exception.facts
        self.assertIn(A,[r["id"] for r in rows])
        self.assertNotIn(B,[r["id"] for r in rows])
        self.assertIn("origin",str(err.exception))

    def test_background_cves_do_not_acquire_the_article_identity(self):
        opts={**LAB,"cve_scope":"headline"}
        raw={**ITEM,"title":"Widget "+A,"content_text":"Related articles "+B}
        rows=sa.advisory_facts("lab",opts,body(raw),days_ago(1))
        self.assertEqual([r["id"] for r in rows],[A])
        self.assertIn(B,rows[0]["advisory_text"])

    def test_source_report_detects_earlier_duplicate_and_unique_alerts(self):
        import source_report as sr
        cfg={**conf(RULES),"cfg":{}}
        def entry(name,vid,days):
            return sa.advisory_facts(name,LAB,body({**ITEM,"title":"Widget "+vid,"url":URL+vid,
                         "date_published":days_ago(days).isoformat()}),days_ago(7))
        lab=entry("lab",A,5)+entry("lab",B,3)
        rows=sr.compare(cfg,{"lab":lab+lab,"control":entry("control",A,1)},days_ago(7),NOW,{A:days_ago(2)})
        self.assertEqual([rows["lab"][key] for key in ("first","unique","duplicates","advanced","lead_days")],
                         [2,1,2,1,[3]])
        self.assertEqual(rows["control"]["first"],0)

    def test_upgrade_same_publisher_http_links_only_by_explicit_choice(self):
        xml=f"""<rss><channel><item><title>Widget</title><pubDate>{NOW.isoformat()}</pubDate>
        <link>http://vendor.example/news/item</link></item></channel></rss>"""
        opts={**LAB,"type":"rss"}
        self.assertEqual(sa.advisory_facts("lab",opts,xml,days_ago(1)),[])
        opts["https_links"]=True
        self.assertEqual(sa.advisory_facts("lab",opts,xml,days_ago(1))[0]["link"],URL)
        self.assertFalse(sa.advisory_facts("lab",opts,xml.replace("vendor.","foreign."),days_ago(1)))

    def test_custom_rss_identifiers_and_month_names(self):
        rss="""<rss><channel><item><report_id>LAB-20</report_id><title>Widget</title>
            <date>December 12, 2026</date></item></channel></rss>"""
        opts={**LAB,"type":"rss","rss_fields":{"id":"report_id"},"id_pattern":r"LAB-\d+",
              "link_template":"https://vendor.example/report/{id}"}
        rows=sa.advisory_facts("lab",opts,rss,days_ago(2))
        self.assertEqual([(r["id"],r["link"]) for r in rows],[("LAB-20","https://vendor.example/report/LAB-20")])

    def test_reference_comparison_does_not_backdate_later_cve(self):
        import source_report as sr
        rows=sa.advisory_facts("lab",LAB,body({**ITEM,"date_published":days_ago(4).isoformat()}),days_ago(7))
        ref={URL:{A,B}}
        dates={A:days_ago(1),B:days_ago(5)}
        stats=sr.publication_stats(rows,dates,ref)
        self.assertEqual(stats["early"],{A:3})
        self.assertEqual(stats["cited"],{A,B})
        self.assertTrue(rows[0]["id"].startswith("URL-"))

    def test_only_configured_alternate_citation_hosts_match_and_date_the_exact_link(self):
        import source_report as sr
        early=sa.advisory_facts("lab",LAB,body({**ITEM,"title":A,"date_published":days_ago(5).isoformat()}),days_ago(7))
        later=sa.advisory_facts("lab",LAB,body({**ITEM,"title":A,"url":URL+"/two"}),days_ago(7))
        refs={"https://alt.example/news/item/two":{A}}
        self.assertEqual(sr.publication_stats(early+later,{A:days_ago(1)},refs)["cited"],set())
        stat=sr.publication_stats(early+later,{A:days_ago(1)},refs,["alt.example"])
        self.assertEqual(stat["cited"],{A})
        self.assertEqual(stat["cited_early"],{})
        self.assertEqual(stat["early"],{A:4})

    def test_archive_adds_history_without_repeating_current_links(self):
        import source_report as sr
        cfg=sa.load_config(self.cfg)
        archives=self.root/"history"
        archives.mkdir()
        (archives/"lab.json").write_text(json.dumps({**LAB,"url":"https://vendor.example/history"}))
        def read(url,timeout):
            if url.endswith("history"):
                return body(ITEM,{**ITEM,"title":"Earlier "+A,"url":URL+"/older"})
            return body(ITEM)
        data,err,_=sr.collect(cfg,days_ago(7),read=read,archives=archives)
        self.assertFalse(err)
        self.assertEqual([r["link"] for r in data["lab"]],[URL,URL+"/older"])

    def test_archive_index_keeps_only_public_dates_and_cna_citations(self):
        import source_report as sr
        import zipfile
        p=self.root/"entries.zip"
        record={"cveMetadata":{"state":"PUBLISHED","cveId":A,"datePublished":NOW.isoformat()},
                "containers":{"cna":{"references":[{"url":URL+"?utm_source=x"}]}}}
        with zipfile.ZipFile(p,"w") as out:
            out.writestr("cves/2026/1xxx/"+A+".json",json.dumps(record))
            out.writestr("cves/2026/1xxx/"+B+".json",json.dumps({"cveMetadata":{"state":"REJECTED"}}))
        dates,refs=sr.reference_index(p,days_ago(5),NOW)
        self.assertEqual(dates,{A:NOW})
        self.assertEqual(dict(refs),{URL:{A}})

    def test_run_history_counts_only_actual_attempts_in_the_window(self):
        import alert_history
        db=self.root/"history.sqlite"
        state={"aliases":{},"coverage":{},"polled":["research"]}
        for day,errors in ((10,["research: missing"]),(3,["research: partial"]),(1,[])):
            alert_history.record(db,state,{},lambda _:[],[],errors,days_ago(day).isoformat())
        self.assertEqual(alert_history.source_counts(db,days_ago(5),NOW),{"research":(2,1)})

    def test_removing_a_registered_source_stops_old_evidence_firing(self):
        settings=sa.load_config(self.cfg)["cfg"]
        rows=sa.advisory_facts("lab",settings["sources"]["lab"],body({**ITEM,"title":"Widget "+A}),days_ago(1))
        state=initial()
        sa.judge({**conf(RULES),"cfg":settings},state,rows,NOW,False)
        settings["sources"].pop("lab")
        other=sa.fact("independent",A,[("Acme","Widget")])
        self.assertFalse(sa.judge({**conf(RULES),"cfg":settings},state,[other],NOW,False)[1])

    def test_mapping_can_be_reused_without_a_directory_and_cycles_are_rejected(self):
        data={k:v for k,v in LAB.items() if k not in ("name","poll_minutes")}
        self.cfg.write_text(json.dumps({"products_path":str(FIXTURES/"products.json"),
            "rules_path":str(FIXTURES/"rules.json"),"sources":{"first":data,
            "other":{"type":"rss","url":URL,"products_from":"first"}}}))
        cfg=sa.load_config(self.cfg)["cfg"]
        self.assertEqual(cfg["sources"]["other"]["products"][0]["vendor"],"Acme")
        payload=json.loads(self.cfg.read_text())
        del payload["sources"]["first"]["products"]
        payload["sources"]["first"]["products_from"]="other"
        self.cfg.write_text(json.dumps(payload))
        with self.assertRaisesRegex(sa.ConfigError,"products_from"):
            sa.load_config(self.cfg)


    def test_local_and_shared_product_mappings_stay_separate(self):
        cfg={"products_path":str(FIXTURES/"products.json"),"rules_path":str(FIXTURES/"rules.json"),
             "sources":{"shared":{"type":"rss","url":URL,"products":[{"pattern":"Shared","vendor":"Shared","product":"Web"}]},
                        "local":{"type":"rss","url":URL,"products_from":"shared",
                                 "products":[{"pattern":"Local","vendor":"Local","product":"Client"}]}}}
        self.cfg.write_text(json.dumps(cfg))
        sources=sa.load_config(self.cfg)["cfg"]["sources"]
        self.assertEqual([p["vendor"] for p in sources["local"]["products"]],["Shared","Local"])
        self.assertEqual([p["vendor"] for p in sources["shared"]["products"]],["Shared"])
        cfg["sources"]["shared"]["products_from"]="local"
        self.cfg.write_text(json.dumps(cfg))
        with self.assertRaisesRegex(sa.ConfigError,"products_from"):
            sa.load_config(self.cfg)

    def test_one_article_cited_by_two_cves_is_one_early_publication(self):
        import source_report as sr
        row=sa.advisory_facts("lab",LAB,body({**ITEM,"date_published":days_ago(3).isoformat()}),days_ago(5))
        stat=sr.publication_stats(row,{A:NOW,B:days_ago(1)},{URL:{A,B}})
        self.assertEqual(stat["early_articles"],1)
        self.assertEqual(stat["cited_early"],{A:3,B:2})

    def test_schema_covers_registry_settings(self):
        schema=SCHEMAS
        registry=json.loads((schema/"source.schema.json").read_text(encoding="utf8"))
        props=json.loads((schema/"stack.schema.json").read_text(encoding="utf8"))["properties"]
        self.assertIn("sources_dir",props)
        self.assertNotIn("social",props)
        self.assertFalse(registry["additionalProperties"])
        fields=registry["properties"]
        self.assertEqual(set(fields["type"]["enum"]),set(sa.CONFIGURED_TYPES) | set(sa.STRUCTURED_READERS))
        for field in ("article_selector","max_articles","max_pages","archive_urls","json_fields",
                      "category","products_from","signals","items_path","cve_scope","poll_minutes","link_template","rss_fields","https_links","citation_hosts"):
            self.assertIn(field,fields)
