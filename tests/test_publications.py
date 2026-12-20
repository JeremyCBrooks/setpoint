"""Primary CVE publication tests. No deployment settings, delivery or network."""
import io
import json
import unittest
import zipfile
from datetime import timedelta
from unittest.mock import patch
import setpoint as sa
from project_layout import SCHEMAS
import backtest as bt
from .test_rules import NOW, FIXTURES, days_ago
from .test_identity import A, B


def document(key, score=9.8):
    return {"cveMetadata":{"cveId":key,"state":"PUBLISHED","datePublished":days_ago(2).isoformat(),
                           "dateUpdated":days_ago(1).isoformat()},
            "containers":{"cna":{"affected":[
                {"vendor":"Microsoft","product":"Windows","versions":[{"status":"unaffected"}]},
                {"vendor":"SolarWinds","product":"Web Help Desk","versions":[{"status":"affected"}]}],
                "metrics":[{"cvssV3_1":{"baseScore":score,"vectorString":"CVSS:3.1/AV:N"}}]}}}


class Publications(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.cfg=sa.load_config(FIXTURES/"stack.json",run=["SolarWinds","Windows"])
        self.settings={"type":"cve_changes","url":"https://example.org/deltaLog.json",
                       "record_base":"https://example.org/cves/","pause_seconds":0,
                       "bulk_after":1,"archive_template":"https://example.org/{date}/{hour}.zip",
                       "max_records":5,"initial_hours":48}
        self.cfg["cfg"].update(include_default_sources=False,sources={"primary":self.settings})

    def test_assessment_and_affected_products_only(self):
        small=document(B,3)
        small['containers']['adp']=[{"metrics":[{"cvssV3_1":{"baseScore":10}}]}]
        data={"start":days_ago(5).isoformat(),"end":NOW.isoformat(),"urgent":"act_now",
              "inputs":{"primary":[document(A),small]},
              "cases":[{"id":vid,"listed":NOW.date().isoformat(),"product":"SolarWinds","cvss":10}
                       for vid in (A,B)]}
        result=bt.critical_cohort(self.cfg,data)
        self.assertEqual([r["lead"]for r in result],[2,None])
        data["cases"][0]["product"]="Windows"
        self.assertIsNone(bt.critical_cohort(self.cfg,data)[0]["lead"])
        data["cases"][0]["product"]="SolarWinds"
        data["inputs"]["primary"][0]["observed_at"]=days_ago(1).isoformat()
        self.assertEqual(bt.critical_cohort(self.cfg,data)[0]["lead"],1)

    def test_partial_retries_only_unresolved_and_combines_archive_with_late_changes(self):
        import cve_changes as changes
        checkpoint={}
        stamp=days_ago(1).isoformat()
        updates=[{"fetchTime":stamp,"new":[{"cveId":k,"dateUpdated":stamp} for k in (A,B)],
                  "updated":[],"error":[],"numberOfChanges":2}]
        files=io.BytesIO()
        with zipfile.ZipFile(files,"w")as z:
            z.writestr("deltaCves/"+A+".json",json.dumps(document(A)))
            z.writestr("deltaCves/"+B+".json",json.dumps(document(A)))
        def get(url,timeout):
            self.assertTrue(url.endswith("/"+B+".json"))
            return json.dumps(document(B)).encode()
        def poll():
            return sa.gather(lambda n:{**self.settings,"_coverage":checkpoint},[],days_ago(2),2,
                             say=lambda _:None,readers=sa.structured_readers(self.cfg["cfg"]))
        with patch.object(changes,"log_entries",return_value=updates), \
                patch.object(changes,"read_archive",return_value=files.getvalue()), \
                patch.object(sa.feed_io,"read_feed",side_effect=OSError("offline")):
            rows,failed,partial=poll()
            self.assertEqual(([r['id']for r in rows],list(partial)),([A],["primary"]))
        with patch.object(changes,"log_entries",return_value=updates), \
                patch.object(sa.feed_io,"read_feed",side_effect=get):
            rows,failed,partial=poll()
            self.assertEqual(([r['id']for r in rows],failed,partial),([B],{},{}))
            self.assertEqual(poll(),([],{},{}))

    def test_wrong_identifier_and_invalid_snapshot_cannot_pass(self):
        import cve_changes as changes
        updates=[{"fetchTime":NOW.isoformat(),"new":[{"cveId":B,"dateUpdated":NOW.isoformat()}],
                  "updated":[],"error":[],"numberOfChanges":1}]
        with patch.object(changes,"log_entries",return_value=updates), \
                patch.object(sa.feed_io,"read_feed",return_value=json.dumps(document(A)).encode()):
            rows,failed,partial=sa.gather(lambda n:self.settings,[],days_ago(2),2,
                say=lambda _:None,readers=sa.structured_readers(self.cfg["cfg"]))
            self.assertEqual((rows,list(partial)),([],["primary"]))
        with self.assertRaisesRegex(sa.ConfigError,"archive_template"):
            sa.check_settings({"sources":{"other":{**self.settings,"archive_template":"http://other/file"}}})

    def test_profile_schema_and_options(self):
        for file in ["source","stack"]:
            options=sa.read_object(SCHEMAS/(file+".schema.json"))["properties"]
            if file=="stack":
                options=options["sources"]["additionalProperties"]["properties"]
            self.assertIn("cve_changes",options["type"]["enum"])
            for name in ("archive_template","archive_redirect","record_base","bulk_after","max_records","initial_hours"):
                self.assertIn(name,options)

    def test_one_project_reference_reconciles_a_renamed_id(self):
        u="https://github.com/group/app/security/advisories/GHSA-aaaa-1111-bbbb"
        obj=document(A)
        cfg=self.cfg
        cfg["cfg"]["sources"]["project"]={"type":"github_advisories"}
        opts=sa.reader_options("primary",self.settings)
        gh=sa.php_facts([dict(ghsa_id=u.split('/')[-1],html_url=u,severity="critical",
                              published_at=days_ago(3).isoformat())],days_ago(5),("SolarWinds","Web Help Desk"),"project")
        def alerts(links):
            obj['containers']['cna']['references']=[{"url":link} for link in links]
            return [v for v,_ in bt.replay_records(gh+sa.cna_facts(obj,opts),cfg,days_ago(5),NOW)]
        self.assertEqual(alerts([u]),[A])
        self.assertEqual(len(alerts([u,u.replace("1111","2222")])),2)

    def test_csaf_never_assigns_sibling_score_or_unaffected_product(self):
        doc={"document":{"tracking":{"initial_release_date":days_ago(1).isoformat(),
                                     "current_release_date":NOW.isoformat()}},
             "product_tree":{"branches":[{"name":"Microsoft","category":"vendor",
                 "branches":[dict(category="product_name",name="Windows",product=dict(product_id="w"))]},
                 {"name":"SolarWinds","category":"vendor",
                 "branches":[dict(category="product_name",name="Web Help Desk",product=dict(product_id="s"))]}]},
             "vulnerabilities":[{"cve":A,"product_status":{"known_affected":["w","s"]},
                                 "scores":[{"products":["w"],"cvss_v3":{"baseScore":4}},
                                           {"products":["s"],"cvss_v3":{"baseScore":9.8}}]},
                                {"cve":B,"product_status":{"known_not_affected":["w"]},
                                 "scores":[{"products":["w"],"cvss_v3":{"baseScore":10}}]}]}
        cfg=self.cfg
        cfg["cfg"]["sources"]={"ics":{"type":"csaf","url":"https://example.org/changes.csv","pause_seconds":0}}
        feed=b'"2026/good.json","'+NOW.isoformat().encode()+b'"\n"../bad.json","'+NOW.isoformat().encode()+b'"\n'
        def read(url,timeout):
            if url.endswith("/changes.csv"):return feed
            self.assertEqual(url,"https://example.org/2026/good.json")
            return json.dumps(doc).encode()
        with patch.object(sa.feed_io,"read_feed",side_effect=read):
            rows,failed,partial=sa.gather(lambda k:cfg["cfg"]["sources"][k],[],days_ago(3),2,
                say=lambda _:None,readers=sa.structured_readers(cfg["cfg"]))
        self.assertIn("ics",partial)
        self.assertEqual([(k,a["products"])for k,a in bt.replay_records(rows,cfg,days_ago(3),NOW)],
                         [(A,["SolarWinds"])])

    def test_exclusion_is_scoped_and_unknown_names_fail(self):
        from contextlib import redirect_stdout
        cfg=self.cfg
        data={"start":days_ago(5).isoformat(),"end":NOW.isoformat(),"urgent":"act_now",
              "inputs":{"primary":[document(A)]},
              "cases":[{"id":A,"listed":NOW.date().isoformat(),"product":"SolarWinds"}]}
        output=io.StringIO()
        with redirect_stdout(output):
            bt.report_cohort(cfg,data,"Test",{"primary"})
            with self.assertRaisesRegex(sa.ConfigError,"bad"):
                bt.report_cohort(cfg,data,"Test",{"bad"})
        self.assertIn("silent 1",output.getvalue())
        self.assertNotIn("enabled",self.settings)

    def test_installed_application_is_affected_without_rating_the_host(self):
        import csaf_reader
        tree={"branches":[{"name":vendor,"category":"vendor","branches":[
              {"category":"product_name","name":label,"product":{"product_id":key}}]}
              for vendor,label,key in [("Microsoft","Windows","os"),("SolarWinds","Web Help Desk","app")]],
              "relationships":[{"category":"installed_on","product_reference":"app",
                    "relates_to_product_reference":"os","full_product_name":{"product_id":"deployment"}}]}
        doc={"document":{"tracking":{"initial_release_date":NOW.isoformat(),"current_release_date":NOW.isoformat()}},
             "product_tree":tree,"vulnerabilities":[{"cve":A,"product_status":{"known_affected":["deployment"]},
                "scores":[{"products":["deployment"],"cvss_v3":{"baseScore":10}}]}]}
        items=csaf_reader.observations(doc,"https://example.org/report","primary",sa.fact,sa.PartialSourceError)
        self.assertEqual([(k,a["products"])for k,a in bt.replay_records(items,self.cfg,days_ago(1),NOW)],
                         [(A,["SolarWinds"])])

    def test_package_only_cna_record_does_not_block_other_records_or_infer_vendor(self):
        opts=sa.reader_options("primary",self.settings)
        item=document(A)
        item["containers"]["cna"]["affected"]=[{"packageName":"Windows","defaultStatus":"affected"}]
        rows=sa.cna_facts(item,opts)
        self.assertEqual(rows[0]["pairs"],[("","Windows")])
        self.assertEqual(bt.replay_records(rows,self.cfg,days_ago(3),NOW),[])
        item["containers"]["cna"]["affected"]=[{"packageName":"Windows","vendor":"Microsoft",
                                              "defaultStatus":"unaffected"}]
        self.assertEqual(sa.cna_facts(item,opts),[])

    def change_poll(self, checkpoint, batches, *, unavailable=(), **limits):
        import cve_changes as changes
        opts = dict(self.settings, _coverage=checkpoint, bulk_after=50, **limits)
        data = batches if isinstance(batches, bytes) else json.dumps(batches).encode()
        def get(url, timeout):
            key = url.rsplit("/", 1)[1][:-5]
            if key in unavailable:
                raise OSError("record not published yet")
            return json.dumps(document(key)).encode()
        with patch.object(changes.request,"build_opener") as opener, patch.object(sa.feed_io,"read_feed",get):
            opener.return_value.open.return_value = io.BytesIO(data)
            rows,failed,partial = sa.gather(lambda _: opts,[],days_ago(2),2,say=lambda _: None,
                                            readers={"primary":sa.src_cve_changes})
        self.assertFalse(failed)
        return [r["id"] for r in rows],partial.get("primary","")

    def change_batch(self, hours, *ids):
        return {"fetchTime":(NOW-timedelta(hours=hours)).isoformat(), "numberOfChanges":len(ids),
                "new":[{"cveId":key,"dateUpdated":days_ago(1).isoformat()} for key in ids], "updated":[]}

    def test_new_changes_share_the_poll_with_an_older_backlog(self):
        checkpoint = {}
        c, d, e = ("CVE-2026-3333", "CVE-2026-4444", "CVE-2026-5555")
        log = [self.change_batch(2, A, B, c, d), self.change_batch(48)]
        self.assertEqual(self.change_poll(checkpoint, log, max_records=2)[0], [A, B])
        log.insert(0, self.change_batch(1, e))
        ids, problem = self.change_poll(checkpoint, log, max_records=2)
        self.assertCountEqual(ids, [c, e])
        self.assertIn("1 changed records awaiting retry", problem)
        self.assertEqual(self.change_poll(checkpoint, log, max_records=2), ([d], ""))

    def test_consecutive_failures_cannot_block_the_other_queue(self):
        unavailable = (B, "CVE-2026-3333", "CVE-2026-4444")
        for retries, fresh in (((A,), unavailable), (unavailable, (A,))):
            with self.subTest(retries=retries):
                checkpoint = {"primary": {"pending": {k: days_ago(1).isoformat() for k in retries}}}
                log = [self.change_batch(1, *fresh), self.change_batch(48)]
                ids, problem = self.change_poll(checkpoint, log, max_records=6, unavailable=unavailable)
                self.assertEqual(ids, [A])
                self.assertIn("3 changed records awaiting retry", problem)
                self.assertCountEqual(checkpoint["primary"]["pending"], unavailable)

    def test_current_hour_archive_can_clear_a_burst_before_the_hour_ends(self):
        import cve_changes as changes
        from urllib.error import HTTPError
        now = NOW.replace(minute=40)
        stamp = NOW.replace(hour=11, minute=58).isoformat()
        batch = self.change_batch(0, A, B)
        files = io.BytesIO()
        with zipfile.ZipFile(files, "w") as archive:
            for change in batch["new"]:
                change["dateUpdated"] = stamp
                item = document(change["cveId"])
                item["cveMetadata"]["dateUpdated"] = stamp
                archive.writestr("deltaCves/" + change["cveId"] + ".json", json.dumps(item))
        for available in ("12", "11"):
            def download(url, *args):
                if url.endswith("/" + available + ".zip"):
                    return files.getvalue()
                raise HTTPError(url, 404, "not published yet", {}, None)
            opts = {**self.settings, "_coverage":{}, "max_records":1}
            with self.subTest(hour=available), sa.clock_set(now), patch.object(changes, "log_entries", return_value=[batch]), \
                    patch.object(changes, "read_archive", download), patch.object(sa.feed_io, "read_feed", side_effect=OSError):
                rows, failed, partial = sa.gather(lambda _:opts, [], days_ago(2), 2, say=lambda _:None,
                                                  readers={"primary":sa.src_cve_changes})
                self.assertEqual(([r["id"] for r in rows], failed, partial), ([A, B], {}, {}))

    def test_midnight_backlog_does_not_refetch_an_exhausted_delta_zip(self):
        import cve_changes as changes
        now = NOW.replace(hour=0, minute=15)
        stamp = (now - timedelta(minutes=30)).isoformat()
        ids = (A, B, "CVE-2026-3333")
        batch = {"fetchTime":stamp, "new":[{"cveId":k,"dateUpdated":stamp} for k in ids],
                 "updated":[], "numberOfChanges":3}
        def get(url, timeout):
            item = document(url.rsplit("/", 1)[1][:-5])
            item["cveMetadata"]["dateUpdated"] = stamp
            return json.dumps(item).encode()
        empty = io.BytesIO()
        with zipfile.ZipFile(empty, "w"):
            pass
        coverage = {}
        opts = {**self.settings, "_coverage":coverage, "max_records":1}
        with sa.clock_set(now), patch.object(changes, "log_entries", return_value=[batch]), \
                patch.object(changes, "read_archive", return_value=empty.getvalue()) as download, \
                patch.object(sa.feed_io, "read_feed", get):
            for i, vid in enumerate(ids):
                rows, failed, partial = sa.gather(lambda _:opts, [], days_ago(2), 2, say=lambda _:None,
                                                  readers={"primary":sa.src_cve_changes})
                self.assertEqual(([r["id"] for r in rows], failed, bool(partial)), ([vid], {}, i < 2))
        self.assertEqual(download.call_count, 1)

    def test_bad_batch_retries_holes_without_starving_new_or_repaired_records(self):
        checkpoint = {}
        older = self.change_batch(4)
        hole = dict(self.change_batch(3),numberOfChanges=1)
        log = [self.change_batch(2,A),hole,older,self.change_batch(48)]
        ids,problem = self.change_poll(checkpoint,log,max_records=1)
        self.assertEqual(ids,[A])
        self.assertIn("incomplete change batch",problem)
        self.assertEqual(checkpoint["primary"]["cursor"],older["fetchTime"])
        self.assertEqual(self.change_poll(checkpoint,log)[0],[])
        fresh = self.change_batch(1,B)
        self.assertEqual(self.change_poll(checkpoint,[fresh]+log,max_records=1)[0],[B])
        repaired = [fresh,log[0],self.change_batch(3,"CVE-2026-3333"),older]
        self.assertEqual(self.change_poll(checkpoint,repaired),(["CVE-2026-3333"],""))
        self.assertEqual(self.change_poll(checkpoint,repaired),([],""))

    def test_oldest_damaged_batch_preserves_siblings_and_retries_the_missing_section(self):
        broken = self.change_batch(2,A)
        del broken["updated"]
        checkpoint = {}
        ids,problem = self.change_poll(checkpoint,[broken])
        self.assertEqual(ids,[A])
        self.assertIn("gap",problem)
        ids,problem = self.change_poll(checkpoint,[broken])
        self.assertEqual(ids,[])
        self.assertNotIn("gap",problem)
        self.assertIn("incomplete change batch",problem)
        self.assertEqual(self.change_poll(checkpoint,[self.change_batch(2,A,B)]),([B],""))

    def test_unrepaired_batch_ages_out_once_without_skipping_surrounding_records(self):
        checkpoint = {}
        hole = dict(self.change_batch(46,A),error=["incomplete"])
        older = self.change_batch(47)
        ids,problem = self.change_poll(checkpoint,[hole,older,self.change_batch(48)])
        self.assertEqual(ids,[A])
        self.assertIn("incomplete change batch",problem)
        log = [self.change_batch(1,B),hole,self.change_batch(46.5,"CVE-2026-3333"),older]
        with sa.clock_set(NOW+timedelta(hours=3)):
            ids,problem = self.change_poll(checkpoint,log)
            self.assertEqual(ids,[B,"CVE-2026-3333"])
            self.assertIn("gap",problem)
            self.assertIn(hole["fetchTime"],problem)
            self.assertIn("not recovered",problem)
            self.assertEqual(self.change_poll(checkpoint,log),([],""))
        self.assertEqual(checkpoint["primary"]["cursor"],log[0]["fetchTime"])
        self.assertFalse(checkpoint["primary"].get("completed"))

    def test_rotated_log_reports_gap_once_and_drains_pending(self):
        checkpoint = {}
        log = [self.change_batch(2,A,B)]
        ids,problem = self.change_poll(checkpoint,log,max_records=1)
        self.assertEqual(ids,[A])
        self.assertIn("gap",problem)
        self.assertIn("not recovered",problem)
        self.assertEqual(self.change_poll(checkpoint,log,max_records=1),([B],""))
        self.assertEqual(self.change_poll(checkpoint,log),([],""))

    def test_read_limit_reports_gap_but_truncation_does_not_skip_unseen_history(self):
        import cve_changes as changes
        log = [self.change_batch(2,A),self.change_batch(3,B),self.change_batch(48)]
        fragment = json.dumps(log[:1])[:-1].encode() + b","
        checkpoint = {}
        ids,problem = self.change_poll(checkpoint,fragment)
        self.assertEqual(ids,[A])
        self.assertIn("incomplete",problem)
        self.assertEqual(self.change_poll(checkpoint,log),([B],""))
        checkpoint = {}
        with patch.object(changes,"LIMIT",len(fragment)):
            ids,problem = self.change_poll(checkpoint,fragment)
        self.assertEqual(ids,[A])
        self.assertIn("gap",problem)
        self.assertIn("limit",problem)
        self.assertEqual(self.change_poll(checkpoint,log),([],""))

    def test_change_log_caps_and_drains_a_burst(self):
        import cve_changes as changes
        self.settings.update(max_records=1,bulk_after=10)
        checkpoint={}
        date=days_ago(1).isoformat()
        entry={"fetchTime":date,"new":[{"cveId":v,"dateUpdated":date} for v in (A,B)],
               "updated":[],"error":[],"numberOfChanges":2}
        blob=json.dumps([entry,{**entry,"fetchTime":days_ago(4).isoformat()}]).encode()
        class Reply:
            def open(self,*a,**kw):return io.BytesIO(blob)
        def get(url,t):
            return json.dumps(document(A if A in url else B)).encode()
        with patch.object(changes.request,"build_opener",return_value=Reply()), \
                patch.object(sa.feed_io,"read_feed",side_effect=get):
            def poll():
                return sa.gather(lambda n:{**self.settings,"_coverage":checkpoint},[],days_ago(2),2,
                                 say=lambda _:None,readers=sa.structured_readers(self.cfg["cfg"]))
            first,failed,partial=poll()
            self.assertIn("primary",partial)
            second,failed,partial=poll()
            self.assertEqual(([r["id"] for r in first+second],failed,partial),([A,B],{},{}))
            self.assertEqual(poll(),([],{},{}))

    def test_bad_index_item_does_not_discard_siblings_or_request_arbitrary_urls(self):
        import cve_changes as changes
        stamp=days_ago(1).isoformat()
        updates=[{"fetchTime":stamp,"new":[{"cveId":"../foo","dateUpdated":stamp},
            {"cveId":A,"dateUpdated":stamp,"githubLink":"https://untrusted.example/"}],
            "updated":[],"error":[],"numberOfChanges":2}]
        def get(url,t):
            self.assertEqual(url,"https://example.org/cves/2026/1xxx/"+A+".json")
            return json.dumps(document(A)).encode()
        with patch.object(changes,"log_entries",return_value=updates),patch.object(sa.feed_io,"read_feed",side_effect=get):
            rows,failed,partial=sa.gather(lambda n:self.settings,[],days_ago(2),2,
                say=lambda _:None,readers=sa.structured_readers(self.cfg["cfg"]))
            self.assertEqual(([r["id"]for r in rows],list(partial)),([A],["primary"]))

    def test_index_only_config_must_have_type_and_https_url(self):
        with self.assertRaisesRegex(sa.ConfigError,"url"):
            sa.check_settings({"sources":{"ics_advisories":{"type":"csaf"}}})
        with self.assertRaisesRegex(sa.ConfigError,"type"):
            sa.check_settings({"sources":{"ics_advisories":{"url":"https://example.org/changes.csv"}}})
