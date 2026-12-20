"""Source configuration, chronology and replay use the production readers offline."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_rules import NOW, days_ago, FIXTURES


class ConfiguredReaders(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.repo = {"type":"github_advisories", "vendor":"Example", "product":"Platform",
                     "url":"https://advisories.example/repo"}
        self.cfg = {"include_default_sources":False, "sources":{"upstream":self.repo}}

    def test_named_repository_runs_alone_and_replays_as_itself(self):
        urls=[]
        def fetch(url, *args):
            urls.append(url)
            return [{"ghsa_id":"GHSA-1234-5678-1234", "cve_id":"CVE-2026-1234",
                     "severity":"critical", "published_at":NOW.isoformat(),"updated_at":NOW.isoformat()}]
        conf={"cfg":self.cfg,"products":[]}
        with patch.object(sa,"http_json",side_effect=fetch):
            rows, errors = sa.collect(conf,1,days_ago(2),False,{"coverage":{}})
            historical,failed,partial=bt.fetch_sources(conf,{},days_ago(2),quiet=True)
        self.assertEqual(urls,["https://advisories.example/repo?per_page=100"]*2)
        self.assertFalse(errors or failed or partial)
        for results in (rows,historical):
            self.assertEqual([(r["sources"],r["pairs"],r["severity"]) for r in results],
                             [(["upstream"],[("Example","Platform")],"critical")])

    def test_custom_cvrf_settings_bind_index_flag_origin_and_revision(self):
        opts={"type":"cvrf","url":"https://data.example/releases","vendor":"Example",
              "exploitation_source":"tracker","revision_pattern":"incident confirmed",
              "record_url":"https://advisory.example/{id}"}
        self.cfg["sources"]={"updates":opts}
        sa.check_settings(self.cfg)
        doc={"Vulnerability":[{"CVE":"CVE-2026-1111","RevisionHistory":[
            {"Date":days_ago(9).isoformat()},{"Date":days_ago(1).isoformat(),
            "Description":{"Value":"Incident confirmed"}}],
            "Threats":[{"Type":1,"Description":{"Value":"Exploited:Yes"}}]}]}
        index={"value":[{"CvrfUrl":"https://data.example/report","CurrentReleaseDate":NOW.isoformat()}]}
        with patch.object(sa,"http_json",side_effect=[index,doc]) as fetch:
            rows,err=sa.collect({"cfg":self.cfg,"products":[]},1,days_ago(15),False,{"coverage":{}})
        self.assertFalse(err)
        self.assertEqual(fetch.call_args_list[0].args[0],opts["url"])
        self.assertEqual([(r["sources"],r["link"],r["exploited_since"]) for r in rows],
                         [(["updates"],"https://advisory.example/CVE-2026-1111",{"tracker":days_ago(1)})])

    def test_bad_options_fail_before_collection(self):
        for name, value in (("record_url","http://data.example/{id}"),("record_url","https://data.example/"),
                            ("revision_pattern","("),("revision_pattern",".*"),("url","file:///local")):
            with self.subTest(name=name,value=value),self.assertRaisesRegex(sa.ConfigError,name):
                sa.check_settings({"sources":{"msrc":{name:value}}})
        with self.assertRaisesRegex(sa.ConfigError,"include_default_sources"):
            sa.check_settings({"include_default_sources":"false"})
        with self.assertRaisesRegex(sa.ConfigError,"product"):
            sa.check_settings({"sources":{"other":{**self.repo,"product":""}}})

    def test_provider_defaults_can_be_replaced(self):
        opts={"enabled":True, "url":"https://local.example/details/{id}",
              "record_url":"https://local.example/records/{id}"}
        vid="CVE-2026-10001"
        response={"cveMetadata":{"cveId":vid},"containers":{"cna":{"affected":[{"vendor":"Other","product":"App"}]}}}
        with patch.object(sa,"http_json",return_value=response) as fetch:
            rows,errors=sa.enrich({"cfg":{"enrichment":opts}},{"unresolved":{vid:{}}},3)
        self.assertFalse(errors)
        self.assertEqual((fetch.call_args.args[0],rows[0]["link"]),
                         ("https://local.example/details/"+vid,"https://local.example/records/"+vid))

    def test_conservative_replay_does_not_backdate_a_catalog_entry(self):
        conf=sa.load_config(FIXTURES/"stack.json")
        conf["cfg"]["sources"]={"mirror":{"replay_from_recorded":True}}
        row=sa.fact("mirror","CVE-2026-105519",[("Microsoft","Windows")],
                    exploited_sources=["other"],exploited_at=days_ago(1),
                    exploited_since={"other":days_ago(4)},listing_complete=True)
        self.assertEqual(bt.replay_records([row],conf,days_ago(6),days_ago(2)),[])
        self.assertEqual(bt.replay_records([row],conf,days_ago(6),NOW)[0][1]["when"],days_ago(1))
        row["observed_at"]=days_ago(2)
        self.assertEqual(bt.replay_records([row],conf,days_ago(6),NOW)[0][1]["when"],days_ago(2))

    def test_registered_repository_and_changed_endpoint_invalidate_cached_data(self):
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)
            (base/"readers").mkdir()
            (base/"readers"/"library.json").write_text(json.dumps({**self.repo,"poll_minutes":15}))
            (base/"settings.json").write_text(json.dumps({"sources_dir":"readers",
                "include_default_sources":False, "rules_path":str(FIXTURES/"rules.json"),
                "products_path":str(FIXTURES/"products.json")}))
            conf=sa.load_config(base/"settings.json")
            self.assertEqual(conf["cfg"]["poll_minutes"],{"library":15})
            expected={"source_overrides":{"library":{"enabled":True}}}
            cache=base/"cache"
            with patch.object(sa,"http_json",return_value=[{"ghsa_id":"GHSA-abc","severity":"critical",
                                         "updated_at":NOW.isoformat()}]):
                rows,_=bt.load_or_fetch(conf,expected,cache,days_ago(1),False)
                self.assertEqual(rows[0]["sources"],["library"])
                conf["cfg"]["sources"]["library"]["url"]="https://example.org/other"
                with self.assertRaisesRegex(bt.IncompleteFetch,"source"):
                    bt.load_or_fetch(conf,expected,cache,days_ago(1),False)

    def test_vendor_rating_and_score_stay_with_their_own_products(self):
        conf=sa.load_config(FIXTURES/"stack.json",run=["Windows"])
        ids=["1","2"]
        doc={"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows Server"},
                                              {"ProductID":"2","Value":"Other platform"}]},
             "Vulnerability":[]}
        for i, (windows, other) in enumerate([("Critical","Important"),("Important","Critical")]):
            doc["Vulnerability"].append({"CVE":"CVE-2026-1000"+str(i),
                "RevisionHistory":[{"Date":NOW.isoformat()}],
                "ProductStatuses":[{"ProductID":ids,"Type":3}],
                "Threats":[{"Type":3,"ProductID":[pid],"Description":{"Value":rating}}
                           for pid,rating in zip(ids,[windows,other])],
                "CVSSScoreSets":[{"ProductID":["1"],"BaseScore":8.1},{"ProductID":["2"],"BaseScore":9.6}]})
        rows=sa.msrc_facts(doc,days_ago(5))
        alerts=sa.apply_rules(sa.combine(rows),conf)
        self.assertEqual([(a["id"],a["tier"],a["score"]) for a in alerts],
                         [("CVE-2026-10000","patch_soon",8.1)])
        self.assertEqual([v for v,_ in bt.replay_records(rows,conf,days_ago(2),NOW)],["CVE-2026-10000"])

    def test_disabled_implicit_sources_do_not_produce_offline_warnings(self):
        conf=sa.load_config(FIXTURES/"stack.json")
        conf["cfg"].update(include_default_sources=False,sources={})
        sample={"start":days_ago(2).isoformat(),"end":NOW.isoformat(),
                "items":[],"catalog":[],"targets":{},"early":{"CVE-2026-1234":"silent"},
                "msrc":[{"id":"CVE-2026-1234","pair":["Microsoft","Windows"],
                         "cvss":9.9,"published":days_ago(1).isoformat()}]}
        lines,failed=bt.warning_benchmark(conf,sample)
        self.assertEqual(failed,0,lines)

    def test_named_database_does_not_inherit_another_sources_exploitation_credit(self):
        opts={"type":"euvd","url":"https://db.example/list","exploitation_source":"regional"}
        cfg={"include_default_sources":False,"sources":{"region":opts}}
        sa.check_settings(cfg)
        row={"aliases":"CVE-2026-1234","exploitedSince":days_ago(1).isoformat()}
        with patch.object(sa,"http_json",return_value={"items":[row],"total":1}):
            facts,errors=sa.collect({"cfg":cfg,"products":[]},1,NOW,False,{"coverage":{}})
        self.assertFalse(errors)
        self.assertEqual([(x["sources"],x["exploited_sources"]) for x in facts],
                         [(["region"],["regional"])])

    def test_vendor_critical_disclosures_need_the_right_product_on_publication_day(self):
        conf=sa.load_config(FIXTURES/"stack.json",run=["Windows","IIS","PHP"])
        sample=sa.read_object(FIXTURES/"critical_disclosures.json")
        # These PHP records carry a Critical label without a numeric score.
        filtered,missed=bt.disclosure_benchmark(conf,sample)
        self.assertEqual(missed,9)
        self.assertIn("- PHP passed 0/9",filtered)
        # Exercise the vendor reader against the original unfiltered benchmark too.
        conf["ignores"]=[]
        lines,failed=bt.disclosure_benchmark(conf,sample)
        self.assertEqual(failed,0,lines[:8])
        for group in ("Windows passed 297/297","IIS passed 3/3","PHP passed 9/9"):
            self.assertIn(group," ".join(lines))
        conf["cfg"]["sources"]={"php_advisories":{"enabled":False}}
        self.assertEqual(bt.disclosure_benchmark(conf,sample)[1],9)
        sample["cases"][0]["date"]="2025-12-13"
        self.assertEqual(bt.disclosure_benchmark(conf,sample)[1],10)

    def test_removed_structured_source_cannot_supply_a_score(self):
        conf=sa.load_config(FIXTURES/"stack.json",run=["Windows"])
        conf["cfg"].update(include_default_sources=False,sources={"one":self.repo,"two":self.repo})
        state={"seen":{}, "listings":{}, "flaws":{}}
        first=sa.fact("one","CVE-2026-1111",[],published=NOW,cvss=9.9)
        second=sa.fact("two",first["id"],[("Microsoft","Windows")],published=NOW)
        self.assertEqual(sa.judge(conf,state,[first],NOW,False)[1],[])
        del conf["cfg"]["sources"]["one"]
        self.assertEqual(sa.judge(conf,state,[second],NOW,False)[1],[])

    def test_windows_is_not_every_application_running_on_windows(self):
        labels={
            "CVE-2026-26119":("Windows Admin Center","Windows Admin Center"),
            "CVE-2026-96240":("Microsoft Identity Manager on Windows Server 2022","Microsoft Identity Manager"),
            "CVE-2026-114169":("Raw Image Extension on Windows 10 version 1809","Raw Image Extension"),
            "CVE-2026-108400":("HEVC Video Extensions from Device Manufacturer on Windows 11","HEVC Video Extensions"),
            "CVE-2026-81352":("Web Media Extensions on Windows 10","Web Media Extensions"),
            "CVE-2026-23666":("Microsoft .NET Framework 4.8 on Windows 10",".NET / ASP.NET")}
        rows=[sa.fact("test",v,[("Microsoft",label)],published=NOW,severity="critical")
              for v,(label,_) in labels.items()]
        windows=sa.load_config(FIXTURES/"stack.json",run=["Windows"])
        self.assertEqual(sa.apply_rules(sa.combine(rows),windows),[])
        selected=sa.load_config(FIXTURES/"stack.json",run=[p for _,p in labels.values()])
        hits=sa.apply_rules(sa.combine(rows),selected)
        self.assertEqual({a["id"]:a["stack"] for a in hits},{v:[p] for v,(_,p) in labels.items()})

    def test_source_settings_in_both_schemas(self):
        schema=SCHEMAS
        props=json.loads((schema/"stack.schema.json").read_text())["properties"]
        registry=json.loads((schema/"source.schema.json").read_text())["properties"]
        self.assertIn("include_default_sources",props)
        for k in ("record_url","replay_from_recorded","revision_pattern","exploitation_source","vendor","product"):
            self.assertIn(k,registry)
            self.assertIn(k,props["sources"]["additionalProperties"]["properties"])
