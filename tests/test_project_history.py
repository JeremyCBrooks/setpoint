"""Independent tests for catalog scoring, repository history and source identity."""
import unittest
from unittest.mock import patch
import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_identity import A, B
from .test_rules import NOW, days_ago, FIXTURES


class ProjectHistory(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.opts = {"_name":"example","url":"https://example.org/feed","vendor":"Widget",
                     "product":"Runtime","max_pages":3}
        self.page = [{"ghsa_id":f"GHSA-abcd-1234-{i:04d}", "updated_at":NOW.isoformat(),
                      "published_at":NOW.isoformat(),"severity":"high"} for i in range(100)]

    def test_cursor_reads_old_page_only_on_configured_origin(self):
        def read(url, timeout, headers, **kw):
            if "after=" in url:
                self.assertTrue(url.startswith(self.opts["url"]+"?"))
                self.assertIn("after=more%3D",url)
                return [self.page[0],{**self.page[1],"ghsa_id":"GHSA-abcd-1234-4321"}]
            kw['response_headers']['Link'] = '<https://example.org/numeric?after=more%3D>; rel="next"'
            return self.page
        with patch.object(sa,"http_json",side_effect=read):
            rows = sa.src_php_advisories(self.opts,[],days_ago(30),1)
        self.assertEqual(len(rows),101)
        self.assertEqual(rows[-1]["id"],"GHSA-abcd-1234-4321")

    def test_bad_cursor_or_failed_page_keeps_readable_advisories(self):
        for url in ("https://elsewhere.example/?after=x","https://example.org/other?after=x"):
            def read(request,timeout,headers,**kw):
                if 'after=' in request:
                    self.assertTrue(request.startswith(self.opts['url']))
                    raise OSError('offline')
                kw['response_headers']['Link'] = '<'+url+'>; rel="next"'
                return self.page
            with patch.object(sa,'http_json',side_effect=read),self.assertRaises(sa.PartialSourceError) as caught:
                sa.src_php_advisories(self.opts,[],days_ago(30),1)
            self.assertEqual(len(caught.exception.facts),100)

    def test_project_advisory_reference_requires_one_unambiguous_trusted_link(self):
        link = 'https://github.com/example/tools/security/advisories/GHSA-abcd-1234-1111'
        repo = sa.php_facts([{**self.page[0],"html_url":link,"ghsa_id":link.split('/')[-1],
                             "published_at":days_ago(2).isoformat(),"severity":"critical"}],
                            days_ago(30),("Microsoft","Windows"),"repo")
        def hits(references):
            db = sa.euvd_fact({"aliases":A+" GHSA-abcd-1234-2222", "references":references,
                    "datePublished":NOW.isoformat(),"baseScore":9.5,
                    "enisaIdProduct":[{"product":{"vendor":{"name":"Microsoft"},"name":"Windows"}}]})
            cfg=sa.load_config(FIXTURES/'stack.json',run=['Windows'])
            return [i for i,a in bt.replay_records(repo+[db],cfg,days_ago(30),NOW)]
        self.assertEqual(hits(link),[A])
        self.assertEqual(len(hits(link+'\n'+link.replace('1111','3333'))),2)
        self.assertEqual(len(hits(link.replace('github.com','other.example'))),2)

    def test_scoring_requires_target_and_tracks_multiple_tier_decisions(self):
        cases=[{"id":A,"alias":"GHSA-a","product":"Widget","listed":"2026-03-02"},
               {"id":B,"product":"Widget","listed":"2026-03-02"}]
        sent={"GHSA-a":[dict(tier="review",products=["Widget"],when=sa.parse_dt("2026-03-01"))],
              A:[dict(tier=t,products=["Widget"],when=sa.parse_dt("2026-03-02")) for t in ("review","urgent")],
              B:[dict(tier="urgent",products=["Other"],when=sa.parse_dt("2026-03-01"))]}
        rows=bt.score_cohort(cases,sent,"urgent")
        self.assertEqual([(r["lead"],r["urgent"],r["duplicates"]) for r in rows],[(1,True,1),(None,False,0)])

    def test_extended_reader_settings_in_schemas(self):
        root=SCHEMAS
        for key in ('reference_pattern','max_pages'):
            self.assertIn(key,sa.read_object(root/'source.schema.json')['properties'])
            self.assertIn(key,sa.read_object(root/'stack.schema.json')['properties']['sources']['additionalProperties']['properties'])

    def test_padding_keeps_assessment_on_its_own_product(self):
        cfg=sa.load_config(FIXTURES/'stack.json',run=['SolarWinds','Oracle WebLogic / E-Business Suite'])
        def alert(vendor,product):
            facts=[sa.fact("euvd",A,[(vendor,product)],published=NOW,cvss=9.8),
                   sa.fact("euvd",A,[("SolarWinds","Web Help Desk")],published=NOW,cvss=2)]
            return [(vid,r['products']) for vid,r in bt.replay_records(facts,cfg,days_ago(1),NOW)]
        self.assertEqual(alert("Other","Web Help Desk "),[])
        self.assertEqual(alert("SolarWinds "," Web Help Desk "),[(A,["SolarWinds"])])

    def test_component_and_sibling_product(self):
        cfg=sa.load_config(FIXTURES/'stack.json',run=['Oracle WebLogic / E-Business Suite'])
        facts=[sa.fact("euvd",vid,[("Oracle Corporation",label)],published=NOW,cvss=9.8)
               for vid,label in [(A,"Oracle Payments"),(B,"PeopleSoft Enterprise PeopleTools")]]
        self.assertEqual([vid for vid,_ in bt.replay_records(facts,cfg,days_ago(1),NOW)],[A])

    def test_release_is_an_independent_early_warning(self):
        data=sa.read_object(FIXTURES/"critical_kev_development.json")
        cfg=sa.load_config(FIXTURES/'stack.json',run=['GitLab'])
        cfg["cfg"]["sources"]={"cisa":{"type":"cisa"},"gitlab_releases":{
            "type":"rss","title_pattern":"Patch Release","rss_fields":{"description":"content"},
            "products":[{"vendor":"GitLab","product":"GitLab","pattern":"GitLab"}],
            "issue_pattern":r"(?P<id>CVE-\d{4}-\d+) - .*?CVSS \d+\.\d+",
            "score_pattern":r"CVSS (\d+\.\d+)"}}
        data["inputs"]={n:data["inputs"][n] for n in cfg["cfg"]["sources"]}
        data["cases"]=[c for c in data["cases"] if c["id"]=="CVE-2026-85706"]
        self.assertEqual(bt.critical_cohort(cfg,data)[0]["first"],"2026-09-10")
        cfg["cfg"]["sources"]["gitlab_releases"]["enabled"]=False
        row=bt.critical_cohort(cfg,data)[0]
        self.assertEqual(row["lead"],0)
        self.assertTrue(row["urgent"])
        cfg["cfg"]["sources"]["cisa"]["enabled"]=False
        self.assertIsNone(bt.critical_cohort(cfg,data)[0]["lead"])

    def test_benchmark_reports_lost_public_reader_and_undated_evidence(self):
        data=sa.read_object(FIXTURES/"critical_kev_development.json")
        data["inputs"]={"lost_public_reader":[]}
        cfg=sa.load_config(FIXTURES/'stack.json')
        cfg["cfg"]["sources"]={"euvd":{"type":"euvd"}}
        with self.assertRaisesRegex(sa.ConfigError,"lost_public_reader"):
            bt.critical_cohort(cfg,data)
        data["inputs"]={"euvd":[{"aliases":A,"baseScore":9.8}]}
        with self.assertRaisesRegex(sa.ConfigError,"euvd"):
            bt.critical_cohort(cfg,data)
