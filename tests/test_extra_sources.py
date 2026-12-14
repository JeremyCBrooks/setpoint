"""Replay and collection contracts for additional public data. No real credentials or requests."""
import gzip
import hashlib
import io
import json
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_publications import document, A, B
from .test_rules import NOW, days_ago, FIXTURES, conf, T

URL = "https://feed.example/data"


class PublicData(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.cve = {"type":"cve_changes", "url":URL, "record_base":"https://feed.example/",
                    "ssvc_provider":"agency", "exploitation_source":"assessor"}
        self.backup = {"type":"kev_backup", "url":URL, "token_env":"TEST_CATALOG_TOKEN",
                       "download_host":"archive.example", "exploitation_source":"catalogue"}
        self.scores = {"type":"epss_csv", "url":URL, "max_age_days":2}

    def collect(self, opts, evidence=None):
        cfg = {"include_default_sources":False, "sources":{"extra":opts}}
        sa.check_settings(cfg)
        return sa.collect({"cfg":cfg,"products":[]}, 1, days_ago(7), False, {"evidence":evidence or {}})

    def test_vocab(self):
        for file in ("stack","source"):
            props = sa.read_object(SCHEMAS/(file+".schema.json"))["properties"]
            if file=="stack":
                props = props["sources"]["additionalProperties"]["properties"]
            for name in ("ssvc_provider","token_env","download_host","epss_csv","kev_backup"):
                self.assertIn(name,props["type"]["enum"] if name in ("epss_csv","kev_backup") else props)
        for data, key in (({**self.cve,"ssvc_provider":True},"ssvc_provider"),
                          ({**self.backup,"token_env":"123 secret"},"token_env"),
                          ({**self.backup,"download_host":"https://invalid"},"download_host"),
                          ({**self.scores,"token_env":"ENV"},"token_env")):
            with self.assertRaisesRegex(sa.ConfigError,key):
                sa.check_settings({"sources":{"custom":data}})

    def assessment(self, status, org="agency"):
        obj = document(A, 3)
        content = {"id":A,"version":"2.0.3","timestamp":days_ago(2).isoformat(),
                   "options":[{"Exploitation":status},{"Automatable":"yes"},{"Technical Impact":"total"}]}
        obj["containers"]["adp"] = [{"providerMetadata":{"orgId":org},
            "metrics":[{"other":{"type":"ssvc","content":content}}, {"cvssV3_1":{"baseScore":10}}]}]
        return obj

    def test_ssvc_distinguishes_poc_and_uses_record_update_for_replay(self):
        opts = sa.reader_options("changes",self.cve)
        def rows(status,org="agency"):
            return sa.cna_facts(self.assessment(status,org),opts)
        self.assertFalse(sa.combine(rows("active","elsewhere"))[A]["exploited"])
        poc = sa.combine(rows("poc"))[A]
        self.assertFalse(poc["exploited"])
        self.assertIn("exploitation_poc",[s for r in poc["records"] for s in r.get("advisory_signals",[])])
        active = rows("active")
        item = sa.combine(active)[A]
        self.assertEqual((item["exploited_sources"],item["cvss"]),(["assessor"],3))
        self.assertEqual(item["exploited_first_at"], days_ago(2))
        settings=sa.load_config(FIXTURES/"stack.json",run=["SolarWinds"])
        settings["cfg"].update(include_default_sources=False,sources={"changes":self.cve})
        self.assertEqual([(hit["tier"],hit["when"]) for _,hit in bt.replay_records(active,settings,days_ago(3),NOW)],
                         [("act_now",days_ago(1))])

    def test_bad_assessment_keeps_primary_record_and_reports_partial(self):
        obj=self.assessment("active")
        obj["containers"]["adp"][0]["metrics"][0]["other"]["content"]["id"]=B
        batch={"fetchTime":NOW.isoformat(),"numberOfChanges":1,"new":[obj["cveMetadata"]],"updated":[]}
        with patch("cve_changes.log_entries",return_value=[batch]),patch("feed_io.read_feed",return_value=json.dumps(obj)):
            rows, errors=self.collect(self.cve)
        self.assertEqual([(r["id"],r["cvss"],r["exploited_sources"]) for r in rows],[(A,3,[])])
        self.assertIn("SSVC",str(errors))

    def test_removing_provider_stops_retained_assessments_on_the_next_join(self):
        settings=conf([{"name":"known","tier":"act_now","when":T("exploited","==",True)}])
        opts=sa.reader_options("primary",self.cve)
        settings["cfg"]={"sources":{"primary":opts}}
        state={"seen":{},"flaws":{},"listings":{}}
        rows=sa.cna_facts(self.assessment("active"),opts)
        sa.judge(settings,state,rows,NOW,False)
        del opts["ssvc_provider"]
        merged,hits=sa.judge(settings,state,[sa.fact("new",A,[("Acme","Widget Server")])],NOW,False)
        self.assertFalse(merged[A]["exploited"])
        self.assertFalse(hits)

    def test_unreadable_assessment_cannot_starve_another_changed_cve(self):
        broken=self.assessment("active")
        broken["containers"]["adp"][0]["metrics"][0]["other"]["content"]["options"]=[]
        docs={A:broken,B:document(B)}
        batch={"fetchTime":NOW.isoformat(),"numberOfChanges":2,
               "new":[obj["cveMetadata"] for obj in docs.values()],"updated":[]}
        cfg={"include_default_sources":False,"sources":{"updates":dict(self.cve,max_records=1)}}
        state={}
        def poll():
            return sa.collect({"cfg":cfg,"products":[]},1,days_ago(1),False,state)
        with patch("cve_changes.log_entries",return_value=[batch]),patch("feed_io.read_feed",
                side_effect=lambda url,_:json.dumps(docs[Path(url).stem])):
            first,errors=poll()
            second,more=poll()
        self.assertTrue(errors and more)
        self.assertEqual([r["id"] for r in first+second],[A,B])

    def test_backup_retains_good_rows_and_never_forwards_credentials(self):
        f=io.BytesIO()
        with zipfile.ZipFile(f,"w") as z:
            z.writestr("list.json",json.dumps([{"vendorProject":"Acme","product":"Widget Server",
                "cve":[A,B],"date_added":days_ago(3).isoformat(),"cisa_date_added":NOW.isoformat()},{}]))
        data=f.getvalue()
        manifest={"data":[{"url":"https://archive.example/latest?signature=private",
                            "sha256":hashlib.sha256(data).hexdigest()}]}
        with patch.dict("os.environ",TEST_CATALOG_TOKEN="sample"),patch("feed_io.read_feed",
                side_effect=[json.dumps(manifest),data]) as read:
            rows, errors=self.collect(self.backup)
        self.assertEqual([(r["id"],r["exploited_since"]) for r in rows],
                         [(A,{"catalogue":days_ago(3)}),(B,{"catalogue":days_ago(3)})])
        self.assertTrue(errors)
        self.assertNotIn("sample",str(read.call_args_list[1]))
        self.assertNotIn("private",str(errors))

    def test_backup_missing_key_and_untrusted_archive_report_failure(self):
        with patch.dict("os.environ",TEST_CATALOG_TOKEN=""),patch("feed_io.read_feed") as read:
            self.assertIn("TEST_CATALOG_TOKEN",str(self.collect(self.backup)[1]))
            read.assert_not_called()
        with patch.dict("os.environ",TEST_CATALOG_TOKEN="sample"),patch("feed_io.read_feed",
                return_value=json.dumps({"data":[{"url":"https://elsewhere.example/?secret","sha256":"a"*64}]})) as read:
            issues=self.collect(self.backup)[1]
            self.assertTrue(issues)
            self.assertNotIn("secret",str(issues))
            self.assertEqual(read.call_count,1)

    def test_epss_joins_new_and_known_ids_locally_and_replaces_stale_high_scores(self):
        raw=f"#model_version:v1,score_date:{days_ago(1).isoformat()}\ncve,epss,percentile\n{A},0.02,0.4\n{B},0.74,0.9\nCVE-2026-9988,0.88,0.99\n"
        cfg={"sources":{"extra":self.scores,"primary":{"type":"catalog","url":URL}}, "include_default_sources":False}
        primary=sa.fact("primary",B,[("Acme","Widget Server")])
        with patch("feed_io.read_feed",return_value=gzip.compress(raw.encode())) as read, \
                patch.dict(sa.STRUCTURED_READERS,catalog=lambda *a:[primary]):
            rows,errors=sa.collect({"cfg":cfg,"products":[]},1,days_ago(5),False,{"evidence":{A:[]}})
        self.assertFalse(errors)
        self.assertEqual(read.call_args.args[0],URL)
        stale=sa.fact("old",A,[],epss=.99)
        for observations in ([stale]+rows,rows+[stale]):
            merged=sa.combine(observations)
            self.assertEqual({k:f["epss"] for k,f in merged.items()},{A:.02,B:.74})
        policy=conf([{"name":"probability","tier":"act_now","when":T("epss",">=",.5)}])
        self.assertEqual([a["id"] for a in sa.apply_rules(merged,policy)],[B])

    def test_bad_probability_does_not_hide_valid_scores(self):
        raw=f"#score_date:{NOW.isoformat()}\ncve,epss,percentile\n{A},nan,0.1\n{B},0,0\n"
        with patch("feed_io.read_feed",return_value=gzip.compress(raw.encode())):
            rows,errors=self.collect(self.scores,{A:[],B:[]})
        self.assertEqual([(r["id"],r["epss"]) for r in rows],[(B,0)])
        self.assertTrue(errors)

    def test_expired_score_cannot_trigger_on_new_product_evidence(self):
        cfg=conf([{"name":"probability","tier":"act_now","when":T("epss",">=",.5)}])
        cfg["cfg"]={"sources":{"scores":self.scores}}
        state={"seen":{},"flaws":{},"listings":{}}
        old=dict(sa.fact("scores",A,[],updated=days_ago(4),epss=.99),daily_score=True)
        with sa.clock_set(days_ago(4)):
            sa.judge(cfg,state,[old],days_ago(4),False)
        found,hits=sa.judge(cfg,state,[sa.fact("primary",A,[("Acme","Widget Server")])],NOW,False)
        self.assertIsNone(found[A]["epss"])
        self.assertFalse(hits)

    def test_stale_or_suspiciously_short_download_is_incomplete_even_with_no_matches(self):
        for date,limit in ((days_ago(3),1),(days_ago(1),2)):
            raw=f"#score_date:{date.isoformat()}\ncve,epss,percentile\n{A},0.1,0.1\n"
            with patch("feed_io.read_feed",return_value=gzip.compress(raw.encode())):
                rows,errors=self.collect({**self.scores,"min_records":limit})
            self.assertTrue(errors)
            self.assertFalse(rows)

    def test_score_join_preserves_known_issues_on_partial_file(self):
        raw=f"#score_date:{NOW.isoformat()}\ncve,epss,percentile\n{A},0.5,0.1\n{B},0.2,0.3\n{A},0.8,0.4\n"
        with patch("feed_io.read_feed",return_value=gzip.compress(raw.encode())):
            rows,errors=self.collect(self.scores,{A:[],B:[]})
        self.assertTrue(errors)
        self.assertEqual([(r["id"],r["epss"]) for r in rows],[(B,.2)])

    def test_backtest_only_joins_scores_on_their_own_day(self):
        cfg=conf([{"name":"probability","tier":"act_now","when":T("epss",">=",.5)}])
        cfg["cfg"]={"include_default_sources":False,"sources":{
            "extra":self.scores,"primary":{"type":"catalog","url":URL}}}
        primary=sa.fact("primary",A,[("Acme","Widget Server")],published=days_ago(3))
        raw=f"#score_date:{days_ago(1).isoformat()}\ncve,epss,percentile\n{A},0.89,0.94\n"
        with patch("feed_io.read_feed",return_value=gzip.compress(raw.encode())), \
                patch.dict(sa.STRUCTURED_READERS,catalog=lambda *a:[primary]):
            rows,failed,partial=bt.fetch_sources(cfg,{},days_ago(5),quiet=True)
        self.assertFalse(failed or partial)
        self.assertEqual([(vid,hit["when"]) for vid,hit in bt.replay_records(rows,cfg,days_ago(5),NOW)],
                         [(A,days_ago(1))])

    def test_catalog_replay_cannot_claim_a_warning_before_mirror_receipt(self):
        cfg=conf([{"name":"known","tier":"act_now","when":T("exploited","==",True)}])
        cfg["cfg"]={"include_default_sources":False,"sources":{
            "combined":{"type":"catalog","url":URL,"replay_from_recorded":True}}}
        snapshot={"status":{"exploited":True},"vulnerability":{"vulnId":A},
                  "timestamps":{"recorded_at":days_ago(1).isoformat(),"asserted_at":days_ago(4).isoformat()},
                  "evidence":[{"source":"other","details":{"vendorProject":"Acme","product":"Widget Server"}}]}
        sample={"start":days_ago(6).isoformat(),"end":NOW.isoformat(),"urgent":"act_now",
                "inputs":{"combined":[snapshot]},
                "cases":[{"id":A,"product":cfg["products"][0]["name"],"listed":days_ago(4).isoformat()}]}
        result=bt.critical_cohort(cfg,sample)[0]
        self.assertEqual((result["lead"],result["urgent"],result["urgent_first"]),(-3,False,"2026-12-12"))
