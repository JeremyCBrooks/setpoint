"""Independent protocol and isolation checks, using only frozen inputs."""
from unittest import TestCase
from unittest.mock import patch
import json
import csaf_reader as cr
import setpoint as sa
from project_layout import SCHEMAS
import backtest as bt
from .test_rules import FIXTURES, NOW, days_ago
from .test_identity import A, B


def family(name,pid):
    return {"category":"product_family","name":name,"branches":[
        {"category":"product_version","name":"1","product":{"product_id":pid}}]}


def sample():
    return {"document":{"tracking":{"initial_release_date":days_ago(2).isoformat(),
                                     "current_release_date":days_ago(1).isoformat()}},
            "product_tree":{"branches":[{"name":"Oracle","category":"vendor",
                "branches":[family("PeopleSoft","p"),family("WebLogic","w")]}]},
            "vulnerabilities":[{"cve":A,"product_status":{"known_affected":["p","w"]},
                "scores":[{"products":["p"],"cvss_v3":{"baseScore":4.1}},
                          {"products":["w"],"cvss_v3":{"baseScore":9.7}}]}]}


class DirectVendors(TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.cfg=sa.load_config(FIXTURES/'stack.json',run=['Oracle PeopleSoft','Oracle WebLogic / E-Business Suite'])
        self.opts={"_name":"sample","type":"csaf","url":"https://example.org/rss","max_pages":3,
                   "pause_seconds":0,"index_format":"rss","document_pattern":r"/bulletins/(?P<id>[\w.-]+)",
                   "document_template":"https://example.org/files/{id}/{id}.json"}

    def alerts(self,rows):
        return [(k,a["products"]) for k,a in bt.replay_records(rows,self.cfg,days_ago(5),NOW)]

    def test_affected_endpoints_keep_their_scores_and_report_unknown_products(self):
        doc = sample()
        doc["vulnerabilities"][0]["product_status"] = {
            "first_affected":["w"], "last_affected":["p","missing"], "known_affected":["p"]}
        with self.assertRaisesRegex(sa.PartialSourceError, "1 unreadable") as caught:
            cr.observations(doc,"","sample",sa.fact,sa.PartialSourceError)
        rows = caught.exception.facts
        self.assertCountEqual([(r["pairs"],r["cvss"]) for r in rows],
                              [([("Oracle","PeopleSoft")],4.1),([("Oracle","WebLogic")],9.7)])
        self.assertEqual(self.alerts(rows),[(A,["Oracle WebLogic / E-Business Suite"])])
        doc["vulnerabilities"][0]["product_status"] = {"last_affected":["w"]}
        rows = cr.observations(doc,"","sample",sa.fact,sa.PartialSourceError)
        self.assertEqual(self.alerts(rows),[(A,["Oracle WebLogic / E-Business Suite"])])

    def test_malformed_endpoint_does_not_drop_known_products(self):
        doc = sample()
        doc["vulnerabilities"][0]["product_status"] = {"known_affected":["w"],"first_affected":"p"}
        with self.assertRaises(sa.PartialSourceError) as caught:
            cr.observations(doc,"","sample",sa.fact,sa.PartialSourceError)
        self.assertEqual([r["pairs"] for r in caught.exception.facts],[[("Oracle","WebLogic")]])

    def test_investigation_replaces_prior_confirmation_without_rating_a_sibling(self):
        doc = sample()
        state = {"_inputs":[]}
        def update(when):
            rows = cr.observations(doc,"https://example.org/report","sample",sa.fact,sa.PartialSourceError)
            return list(sa.remember_evidence(state,rows,when,None))
        self.assertEqual(self.alerts(update(days_ago(1))),[(A,["Oracle WebLogic / E-Business Suite"])])
        doc["document"]["tracking"]["current_release_date"] = NOW.isoformat()
        doc["vulnerabilities"][0]["product_status"] = {"under_investigation":["w"]}
        rows = update(NOW)
        self.assertEqual(sa.combine(rows),{},"only doubt about the versions is left, which is no finding")
        self.assertEqual([row["pairs"] for row in state["evidence"][A]],[[]])
        # A recorded replay needs the withdrawal even though rules must not see it.
        replayed = {"_inputs":[]}
        for saved in state["_inputs"]:
            list(sa.remember_evidence(replayed,[sa.restore_record(saved)],NOW,None))
        self.assertEqual([row["pairs"] for row in replayed["evidence"][A]],[[]])
        sibling = sa.fact("other",A,[("Oracle","PeopleSoft")],cvss=4,published=NOW)
        self.assertEqual(self.alerts(rows+[sibling]),[])

    def revision(self, link, status, product, when):
        doc = sample()
        doc["vulnerabilities"][0]["product_status"] = {status:[product]}
        doc["document"]["tracking"]["current_release_date"] = when.isoformat()
        rows = cr.observations(doc,"https://example.org/"+link,"sample",sa.fact,sa.PartialSourceError)
        return [dict(row,observed_at=when) for row in rows]

    def test_different_documents_survive_incremental_polls_and_partial_reads(self):
        first = self.revision("one","known_affected","w",days_ago(2))
        for status,expected in [("under_investigation",["Oracle WebLogic / E-Business Suite"]),
                                ("known_affected",["Oracle PeopleSoft","Oracle WebLogic / E-Business Suite"])]:
            for partial in (False,True):
                with self.subTest(status=status,partial=partial):
                    state = {"seen":{}, "listings":{}, "flaws":{}}
                    second = self.revision("two",status,"p",days_ago(1))
                    sa.judge(self.cfg,state,first,days_ago(2),False)
                    sa.judge(self.cfg,state,[dict(r,_partial=partial) for r in second],days_ago(1),False)
                    listed = sa.fact("kev",A,[],exploited_sources=["kev"],exploited_at=NOW)
                    _,hits = sa.judge(self.cfg,state,[listed],NOW,False)
                    self.assertEqual([(a["tier"],sorted(a["stack"])) for a in hits],[("act_now",expected)])

    def test_retraction_replaces_only_its_own_document_in_live_and_replayed_history(self):
        first = self.revision("one","known_affected","w",days_ago(2))
        other = self.revision("two","known_affected","p",days_ago(2))
        listed = sa.fact("kev",A,[],exploited_sources=["kev"],exploited_at=NOW)
        for status in ("known_not_affected","fixed","under_investigation"):
            revised = self.revision("one",status,"w",days_ago(1))
            for legacy in (False,True):
                with self.subTest(status=status,legacy=legacy):
                    state = {"seen":{}, "listings":{}, "flaws":{}}
                    _,initial = sa.judge(self.cfg,state,first+other,days_ago(2),False)
                    self.assertEqual([a["tier"] for a in initial],["patch_soon"])
                    state["pending"] = {"teams":initial}
                    if legacy:
                        for row in state["evidence"][A]:
                            row.pop("document_scoped",None)
                    sa.judge(self.cfg,state,revised,days_ago(1),False)
                    _,hits = sa.judge(self.cfg,state,[listed],NOW,False)
                    self.assertEqual([(a["tier"],a["stack"]) for a in hits],[("act_now",["Oracle PeopleSoft"])])
                    self.assertEqual(state["seen"],{})
            with self.subTest(replay=status):
                self.assertEqual(self.alerts(first+other+revised+[listed]),
                                 [(A,["Oracle WebLogic / E-Business Suite"]),(A,["Oracle PeopleSoft"])])

    def test_replay_without_observation_dates_uses_the_revision_date_for_a_retraction(self):
        rows = (self.revision("one","known_affected","w",days_ago(2)) +
                self.revision("one","known_not_affected","w",days_ago(1)))
        for row in rows:
            row.pop("observed_at")
        rows.append(sa.fact("kev",A,[],exploited_sources=["kev"],exploited_at=NOW))
        self.assertEqual(self.alerts(rows),[(A,["Oracle WebLogic / E-Business Suite"])])
        self.assertEqual(bt.replay_records(rows,self.cfg,days_ago(1),NOW),[])

    def test_comparison_does_not_count_an_escalation_after_withdrawal(self):
        rows = (self.revision("one","known_affected","w",days_ago(2)) +
                self.revision("one","known_not_affected","w",days_ago(1)))
        rows.append(sa.fact("kev",A,[],exploited_sources=["kev"],exploited_at=NOW))
        counts = bt.alternative_counts({"exclude_group":"other","compare_tier":"act_now"},
                                       [{"cve":A,"advised":NOW}],rows,self.cfg,days_ago(3),NOW)
        self.assertEqual(counts,(0,0,1))

    def test_negative_document_does_not_supply_unrelated_dates_or_sources(self):
        from .test_rules import T, conf
        policy = conf([dict(name=field, tier="patch_soon", when=T(field,op,value), why=field)
                       for field,op,value in (("sources","contains","sample"),("updated","within_days",7),
                                              ("published","within_days",7))])
        for age,score,expected in [(60,9.8,[]),(1,None,["updated","published"])]:
            when = days_ago(age)
            original = sa.fact("other",A,[("Acme","Widget")],published=when,updated=when,cvss=score)
            original["observed_at"] = NOW
            for status in ("known_not_affected","under_investigation","fixed"):
                with self.subTest(age=age,status=status):
                    change = self.revision("one",status,"p",NOW)
                    rows = change+[original]
                    finding = sa.combine(rows)[A]
                    self.assertEqual((finding["sources"],finding["published"],finding["updated"]),
                                     (["other"],when,when))
                    state = {"seen":{}, "listings":{}, "flaws":{}}
                    _,alerts = sa.judge(policy,state,rows,NOW,False)
                    self.assertEqual([name for hit in alerts for name in hit["rules"]],expected)
                    before = json.dumps(state["evidence"])
                    self.assertEqual(sa.judge(policy,state,change,NOW,False),({},[]))
                    self.assertEqual(json.dumps(state["evidence"]),before)
                    self.assertEqual([a["rule"] for _,a in bt.replay_records(rows,policy,days_ago(3),NOW)],
                                     expected[:1])

    def test_legacy_document_reread_keeps_the_original_observation(self):
        state = {"_inputs":[]}
        rows = self.revision("one","known_affected","p",days_ago(1))
        rows[0].pop("observed_at")
        list(sa.remember_evidence(state,rows,days_ago(1),None))
        state["evidence"][A][0].pop("document_scoped",None)
        reread, = sa.remember_evidence(state,rows,NOW,None)
        self.assertEqual(reread["observed_at"],days_ago(1))

    def test_unreadable_status_cannot_retract_a_document(self):
        doc = sample()
        doc["vulnerabilities"][0]["product_status"] = {"known_affected":None,"under_investigation":["p"]}
        with self.assertRaises(sa.PartialSourceError) as caught:
            cr.observations(doc,"https://example.org/one","sample",sa.fact,sa.PartialSourceError)
        self.assertEqual([(row["pairs"],row.get("retract_document")) for row in caught.exception.facts],[([],None)])
        self.assertEqual(sa.combine(caught.exception.facts),{})

    def test_family_scoped_scores_and_no_version_duplicates(self):
        d=sample()
        d["product_tree"]["branches"][0]["branches"][1]["category"]="product"
        d["vulnerabilities"][0]["scores"][1]["products"]=["WebLogic"]
        def parse():
            return cr.observations(d,"https://example.org/1","sample",sa.fact,sa.PartialSourceError,
                                   {"score_by_name":True})
        self.assertEqual(self.alerts(parse()),[(A,["Oracle WebLogic / E-Business Suite"])])
        d["vulnerabilities"][0]["scores"][1]["products"]=["Web"]
        self.assertEqual(self.alerts(parse()),[])

    def test_rss_links_only_supply_validated_tokens_and_failed_items_are_visible(self):
        items=['https://outside.example/bulletins/one','/bulletins/one','/bulletins/..','/bulletins/failed']
        data=('<rss><channel>'+''.join(f'<item><link>{u}</link><pubDate>{NOW.isoformat()}</pubDate></item>'
                                      for u in items)+'</channel></rss>').encode()
        visited=[]
        def read(url,t):
            visited.append(url)
            if url==self.opts['url']:return data
            if url.endswith('failed.json'):raise OSError
            return json.dumps(sample()).encode()
        with patch.object(sa.feed_io,"read_feed",side_effect=read),self.assertRaises(sa.PartialSourceError)as ctx:
            sa.src_csaf(self.opts,[],days_ago(4),1)
        self.assertEqual(self.alerts(ctx.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])
        self.assertCountEqual(visited,[self.opts["url"],"https://example.org/files/one/one.json",
                                      "https://example.org/files/failed/failed.json"])

    def test_html_index_date_and_template(self):
        opts={**self.opts,"index_format":"html","date_format":"%d %B %Y","lowercase_id":True,
              "document_pattern":r'href="/(?P<id>[\w-]+)\.html">.*?</a> (?P<date>\d+ \w+ \d{4})'}
        data=b'<a href="/Old.html">update</a> 1 January 2020 <a href="/New.html">update</a> 11 December 2026'
        def read(url,t):
            if url==opts["url"]:return data
            self.assertEqual(url,"https://example.org/files/new/new.json")
            return json.dumps(sample()).encode()
        with patch.object(sa.feed_io,"read_feed",side_effect=read):
            self.assertEqual(self.alerts(sa.src_csaf(opts,[],days_ago(5),1)),[(A,["Oracle WebLogic / E-Business Suite"])])

    def test_configuration_and_documentation(self):
        opts={k:v for k,v in self.opts.items() if not k.startswith("_")}
        for key,value in [("document_template","https://{id}.example.org/report"),
                          ("document_pattern",".*"),("index_format","custom"),("score_by_name","False")]:
            with self.assertRaisesRegex(sa.ConfigError,key):
                sa.check_settings({"sources":{"test":{**opts,key:value}}})
        with self.assertRaisesRegex(sa.ConfigError,"date_pattern"):
            sa.check_settings({"sources":{"vendor":{"type":"json","url":"https://example.org/",
                                                    "date_pattern":"("}}})
        for name in ["stack","source"]:
            props=sa.read_object(SCHEMAS/(name+".schema.json"))["properties"]
            if name=="stack":props=props["sources"]["additionalProperties"]["properties"]
            for key in ("index_format","document_pattern","document_template","score_by_name","lowercase_id"):
                self.assertIn(key,props)

    def test_valid_informational_csaf_and_unlabelled_cve(self):
        doc=sample()
        del doc["product_tree"]
        doc["vulnerabilities"]=[{"cve":A,"title":"Awaiting product details"}]
        facts=cr.observations(doc,"https://example.org/report","sample",sa.fact,sa.PartialSourceError)
        self.assertEqual([f["id"] for f in facts],[A])
        self.assertEqual(self.alerts(facts),[])
        doc["document"]["category"]="csaf_informational_advisory"
        del doc["vulnerabilities"]
        self.assertEqual(cr.observations(doc,"https://example.org/report","sample",sa.fact,sa.PartialSourceError),[])

    def test_placeholder_document_is_empty_but_a_missing_issue_list_is_not(self):
        # Some publishers post a title-only placeholder for third-party flaws: no issue and no product.
        doc=sample()
        doc["document"]["category"]="Vendor Advisories"
        del doc["vulnerabilities"]
        named=json.loads(json.dumps(doc))
        doc["product_tree"]={"branches":[]}
        self.assertEqual(cr.observations(doc,"https://example.org/report","sample",sa.fact,sa.PartialSourceError),[])
        # Naming products without any issue is a damaged advisory and must stay visible.
        index=(f'<rss><channel><item><link>/bulletins/one</link><pubDate>{NOW.isoformat()}</pubDate></item>'
               '</channel></rss>').encode()
        for body,problem in [(doc,None),(named,"1 CSAF problem")]:
            with self.subTest(problem=problem):
                read=lambda url,t:index if url==self.opts["url"] else json.dumps(body).encode()
                with patch.object(sa.feed_io,"read_feed",side_effect=read):
                    if problem:
                        with self.assertRaisesRegex(sa.PartialSourceError,problem):
                            sa.src_csaf(self.opts,[],days_ago(4),1)
                    else:
                        self.assertEqual(sa.src_csaf(self.opts,[],days_ago(4),1),[])

    def test_table_cells_are_scoped_to_one_issue(self):
        opts={"type":"html","url":"https://example.org/","selectors":{"item":"tr","title":"td[label=Product]",
              "link":"a","ids":"td[label=CVE]","date":"td[label=Published]","score":"td[label=Base Score]"},
              "cve_scope":"explicit","score_pattern":r"^(\d+(?:\.\d+)?)$",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        html=f"""<tr><td label="Product"><a href="/one">WebLogic</a></td><td label="Published">2026-12-11</td>
                <td label="CVE">{A}</td><td label="Base Score">9.5</td><td>See {B}</td></tr>"""
        sa.check_settings({"sources":{"vendor":opts}})
        rows=sa.advisory_facts("vendor",opts,html,days_ago(4))
        self.assertEqual(self.alerts(rows),[(A,["Oracle WebLogic / E-Business Suite"])])
        self.assertEqual(self.alerts(sa.advisory_facts("vendor",opts,html.replace(A,A+" "+B),days_ago(4))),[])

        opts["title_pattern"]="WebLogic"
        for label in ["CVE","Base Score","Product"]:
            with self.subTest(label=label):
                with self.assertRaises(sa.PartialSourceError) as exc:
                    sa.advisory_facts("vendor",opts,html+html.replace(f'label="{label}"','label="Renamed"'),days_ago(4))
                self.assertEqual(self.alerts(exc.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])

    def test_structured_list_joins_only_the_named_product_section(self):
        opts={"type":"json","url":"https://example.org/search","items_path":"docs","json_fields":{
              "title":"title","link":"path","date":"summary","description":"summary","score":"rating"},
              "section_suffix":"#affected","date_pattern":r"[A-Z][a-z]+ \d+, \d{4}",
              "title_pattern":"^Notice","score_pattern":r"^(\d+(?:\.\d+)?)$",
              "match_description":True,"cve_scope":"headline",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        data=[{"title":"Notice "+A,"path":"one","rating":9.4,"summary":"Published December 11, 2026"},
              {"title":"Notice "+B,"path":"two","rating":9.8,"summary":"Published December 10, 2026"},
              {"title":"Affected","path":"one#affected","summary":"WebLogic"},
              {"title":"History","path":"two#prior","summary":"WebLogic"}]
        opts["link_base"]="https://example.org/docs/"
        sa.check_settings({"sources":{"vendor":opts}})
        self.assertEqual(sa.advisory_facts("vendor",opts,json.dumps({"docs":data}),days_ago(4))[0]["link"],
                         "https://example.org/docs/one")
        self.assertEqual(self.alerts(sa.advisory_facts("vendor",opts,json.dumps({"docs":data}),days_ago(4))),
                         [(A,["Oracle WebLogic / E-Business Suite"])])

        del data[1]["rating"]
        with self.assertRaises(sa.PartialSourceError) as exc:
            sa.advisory_facts("vendor",opts,json.dumps({"docs":data}),days_ago(4))
        self.assertEqual(self.alerts(exc.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])

    def test_mapping_surfaces(self):
        for name in ("source","stack"):
            obj=sa.read_object(SCHEMAS/(name+".schema.json"))["properties"]
            if name=="stack":obj=obj["sources"]["additionalProperties"]["properties"]
            self.assertIn("section_suffix",obj)
            self.assertIn("score",obj["json_fields"]["properties"])
            self.assertIn("ids",obj["selectors"]["properties"])
            self.assertIn("severity",obj["selectors"]["properties"])

    def test_revised_vendor_score_cannot_appear_at_original_publication(self):
        cfg=self.cfg
        cfg['cfg']['sources']={"vendor":{"type":"cvrf","vendor":"Oracle"}}
        data={"start":days_ago(6).isoformat(),"end":NOW.isoformat(),"urgent":"act_now",
              "inputs":{"vendor":[{"observed_at":days_ago(1).isoformat(),
                "ProductTree":{"FullProductName":[{"ProductID":"p","Value":"WebLogic"}]},
                "Vulnerability":[{"CVE":A,"RevisionHistory":[{"Date":days_ago(5).isoformat()},
                    {"Date":days_ago(1).isoformat()}],"ProductStatuses":[{"Type":3,"ProductID":["p"]}],
                    "CVSSScoreSets":[{"BaseScore":9.8,"ProductID":["p"]}]}]}]},
              "cases":[{"id":A,"listed":NOW.date().isoformat(),"product":"Oracle WebLogic / E-Business Suite"}]}
        self.assertEqual(bt.critical_cohort(cfg,data)[0]["lead"],1)

    def test_date_from_detail_only_when_publisher_date_is_present(self):
        opts={"type":"html","url":"https://example.org/","selectors":{"item":"a","title":"a","link":"a"},
              "date_from_article":True,"date_pattern":r"(?<=Released: )\d+ [A-Z][a-z]+ \d{4}",
              "date_format":"%d %b %Y","article_selector":"main","score_pattern":r"Score: (\d+)",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        sa.check_settings({"sources":{"vendor":opts}})
        data=f'<a href="/advisory">WebLogic {A}</a>'
        detail="Released: 10 Dec 2026 Score: 10"
        rows=sa.advisory_facts("vendor",opts,data,days_ago(5),lambda u:detail)
        self.assertEqual([(v,str(a["when"].date()))for v,a in bt.replay_records(rows,self.cfg,days_ago(5),NOW)],
                         [(A,"2026-12-10")])
        with self.assertRaises((ValueError,sa.PartialSourceError)):
            sa.advisory_facts("vendor",opts,data,days_ago(5),lambda u:detail+detail)

    def test_date_only_in_mixed_publisher_history(self):
        from advisory_feed import feed_date
        self.assertEqual(str(feed_date("05 Oct 2026")),"2026-10-05 00:00:00+00:00")
        self.assertEqual(str(feed_date("Tue, Dec 01 2026 10:00 PST").astimezone(NOW.tzinfo)),
                         "2026-12-01 18:00:00+00:00")

    def test_bulletin_revision_cannot_backdate_a_score(self):
        cfg=self.cfg
        cfg['cfg']['sources']={"vendor":{"type":"json","items_path":"","url":"https://example.org/",
            "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}],
            "score_pattern":r"Score (\d+)" }}
        data={"start":days_ago(6).isoformat(),"end":NOW.isoformat(),"urgent":"act_now",
              "inputs":{"vendor":[{"observed_at":days_ago(1).isoformat(),"listing":[
              {"title":"WebLogic "+A,"date_published":days_ago(5).isoformat(),"content_text":"Score 10"}]}]},
              "cases":[{"id":A,"listed":NOW.date().isoformat(),"product":"Oracle WebLogic / E-Business Suite"}]}
        self.assertEqual(bt.critical_cohort(cfg,data)[0]["lead"],1)

    def test_one_bulletin_does_not_lend_a_score_to_another_product(self):
        opts={"type":"rss","url":"https://example.org/feed","match_description":True,
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}],
              "issue_pattern":r"(?P<id>CVE-\d{4}-\d+) [0-9.]+ \w+",
              "score_pattern":r" (\d+[.]\d+) ","article_selector":"article"}
        page={"title":"Vendor bulletin","pubDate":NOW.isoformat(),"link":"https://example.org/notice",
              "article":f"<article>{B} 10.0 Other {A} 9.8 WebLogic</article>"}
        self.assertEqual(self.alerts(bt.bulletin_records("vendor",opts,[page],days_ago(1))),
                         [(A,["Oracle WebLogic / E-Business Suite"])])

    def test_semantic_header_and_isolated_row_severity(self):
        opts={"type":"html","url":"https://example.org/",
              "selectors":{"item":"tr","title":"a","link":"a","date":"time","severity":".level"},
              "cve_scope":"headline",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        header="<tr><th>Severity</th><th>Issue</th></tr>"
        row=f'<tr><td class="level">Critical</td><td><a href="/{A}">WebLogic</a></td><td><time>2026-12-11</time></td></tr>'
        def read(content):
            return sa.advisory_facts("vendor",opts,content,days_ago(4))
        self.assertEqual(self.alerts(read(header+row)),[(A,["Oracle WebLogic / E-Business Suite"])])
        self.assertEqual(self.alerts(read(row.replace("WebLogic", "WebLogic "+B))),[])
        with self.assertRaises(sa.PartialSourceError) as ctx:
            read(row+"<tr><td>Incomplete</td></tr>")
        self.assertEqual(self.alerts(ctx.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])
        with self.assertRaises(ValueError):
            read(header)
        sa.check_settings({"sources":{"vendor":opts}})

    def test_adjacent_table_date_does_not_extend_identifier(self):
        opts={"type":"html","url":"https://example.org/","cve_scope":"explicit",
              "selectors":{"item":"tr","title":"a","link":"a","date":"time","ids":"tr"},
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        row=f'<tr><td><a href="/1">WebLogic</a></td><td>{A}</td><td><time>2026-12-11</time></td></tr>'
        rows=sa.advisory_facts("vendor",opts,row,days_ago(4))
        self.assertEqual([r["id"] for r in rows],[A])

    def test_later_catalog_rating_respects_observation_and_source_availability(self):
        cfg=self.cfg
        cfg["cfg"]["sources"]={"euvd":{"type":"euvd"}}
        cfg["cfg"]["available_from"]={"euvd":days_ago(1).isoformat()}
        record={"id":"EUVD-2026-1234","aliases":A,"baseScore":9.8,
                "datePublished":days_ago(5).strftime("%b %d, %Y, %I:%M:%S %p"),
                "enisaIdProduct":[{"product":{"name":"WebLogic","vendor":{"name":"Oracle"}}}],
                "observed_at":days_ago(2).isoformat()}
        data={"start":days_ago(6).isoformat(),"end":NOW.isoformat(),"urgent":"act_now",
              "inputs":{"euvd":[record]},
              "cases":[{"id":A,"listed":NOW.date().isoformat(),"product":"Oracle WebLogic / E-Business Suite"}]}
        self.assertEqual(bt.critical_cohort(cfg,data)[0]["lead"],1)
        cfg["cfg"].pop("available_from")
        self.assertEqual(bt.critical_cohort(cfg,data)[0]["lead"],2)
        record["observed_at"]=days_ago(7).isoformat()
        with self.assertRaisesRegex(sa.ConfigError,"euvd"):
            bt.critical_cohort(cfg,data)

    def test_later_feed_edit_never_moves_to_the_posts_original_date(self):
        opts={"type":"rss","url":"https://example.org/","article_selector":"main",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}],
              "score_pattern":r"Rating (\d+[.]\d+)"}
        cfg=self.cfg
        cfg["cfg"]["sources"]={"publisher":opts}
        notices=[{"title":"WebLogic "+key, "pubDate":days_ago(5).isoformat(),
                  "link":"https://example.org/post", "article":f"<main>Rating {rating}</main>"}
                 for key,rating in [(A,"9.5"),(B,"4.0")]]
        notices[0]["observed_at"]=days_ago(1).isoformat()
        data={"start":days_ago(6).isoformat(),"end":NOW.isoformat(),"urgent":"act_now",
              "inputs":{"publisher":notices},
              "cases":[{"id":v,"listed":NOW.date().isoformat(),"product":"Oracle WebLogic / E-Business Suite"}
                       for v in (A,B)]}
        self.assertEqual([r["lead"] for r in bt.critical_cohort(cfg,data)],[1,None])
        notices[0]["observed_at"]="wrong"
        with self.assertRaisesRegex(sa.ConfigError,"publisher"):
            bt.critical_cohort(cfg,data)

    def test_plain_text_records_keep_ratings_with_their_own_products(self):
        cfg = self.cfg
        opts = {"type":"text","url":"https://example.org/bulletins.md",
                "record_pattern":r"^## (?P<title>[^|\n]+) \| (?P<ids>[^|\n]+) \| (?P<severity>\w+) \| (?P<date>[^\n]+)$",
                "products":[{"pattern":p,"vendor":"Oracle","product":p} for p in ("PeopleSoft","WebLogic")]}
        sa.check_settings({"sources":{"docs":opts}})
        cfg["cfg"]["sources"]={"docs":opts}
        page=f"## WebLogic | {A} | Critical | 11 Dec 2026\n## PeopleSoft | {B} | Medium | 11 Dec 2026\n"
        records=list(bt.cohort_records(cfg,{"inputs":{"docs":[{"listing":page}]}},days_ago(5)))
        self.assertEqual(self.alerts(records),[(A,["Oracle WebLogic / E-Business Suite"])])
        for broken in ["11 Dec 2026","invalid date"]:
            with self.assertRaises(sa.PartialSourceError) as ctx:
                sa.advisory_facts("docs",opts,page+f"## WebLogic | bad | Critical | {broken}",days_ago(5))
            self.assertEqual(self.alerts(ctx.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])
        with self.assertRaisesRegex(ValueError,"record_pattern"):
            sa.advisory_facts("docs",opts,"replaced index",days_ago(5))

    def test_batched_feed_links_keep_siblings_and_reject_paths(self):
        opts={"type":"rss","url":"https://example.org/news","_name":"example",
              "article_selector":"article","article_id_pattern":r"(?P<id>DOC-(?P<year>\d{4})-[^ ,]+)",
              "link_template":"https://example.org/archive/{year}/{id}.md",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}],
              "match_description":True,"score_pattern":r"Rating (\d+)"}
        body=f"""<rss><channel><item><title>New DOC-2026-one, DOC-2026-../two, DOC-2026-three</title>
          <description>Old reference {B}</description><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>"""
        visited=[]
        def read(url,t):
            visited.append(url)
            if url==opts["url"]:return body
            if "three" in url:return f"<article>WebLogic {B} Rating 3</article>"
            return f"<article>WebLogic {A} Rating 10</article>"
        with patch.object(sa.feed_io,"read_feed",side_effect=read),self.assertRaises(sa.PartialSourceError)as ctx:
            sa.src_advisory(opts,[],days_ago(5),1)
        self.assertEqual(visited,[opts["url"],"https://example.org/archive/2026/DOC-2026-one.md",
                                  "https://example.org/archive/2026/DOC-2026-three.md"])
        self.assertEqual(self.alerts(ctx.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])

        event={"title":"Add DOC-2026-one, DOC-2026-three","pubDate":NOW.isoformat(),
               "articles":{url:read(url,1) for url in visited[1:]}}
        self.assertEqual(self.alerts(bt.bulletin_records("example",opts,[event],days_ago(5))),
                         [(A,["Oracle WebLogic / E-Business Suite"])])

    def test_text_and_detail_settings_are_checked_and_documented(self):
        for name in ["source","stack"]:
            props=sa.read_object(SCHEMAS/(name+".schema.json"))["properties"]
            if name=="stack":props=props["sources"]["additionalProperties"]["properties"]
            self.assertIn("text",props["type"]["enum"])
            for key in ["record_pattern","article_id_pattern"]:
                self.assertIn(key,props)
        for extra in [{"type":"text"},{"type":"text","record_pattern":"("},
                      {"type":"rss","article_id_pattern":".*"},
                      {"type":"rss","article_selector":"main","article_id_pattern":r"(?P<id>\w+)",
                       "link_template":"https://outside.example/{id}"}]:
            with self.assertRaisesRegex(sa.ConfigError,"record_pattern|article_id_pattern"):
                sa.check_settings({"sources":{"sample":{"url":"https://example.org/",**extra}}})

    def test_urgent_publisher_signal_needs_the_right_source_and_identifier(self):
        self.cfg=sa.load_config(FIXTURES/'stack.json',run=["LiteSpeed cPanel plugin"])
        def alerts(name,key,signal):
            row=sa.fact(name,key,[("LiteSpeed","cPanel plugin")],title="Security notice")
            row.update(advisory_source=name,advised_at=NOW,advisory_signals=[signal])
            return self.alerts([row])
        self.assertEqual(alerts("litespeed_bulletins",A,"urgent"),[(A,["LiteSpeed cPanel plugin"])])
        self.assertEqual(alerts("other",A,"urgent"),[])
        self.assertEqual(alerts("litespeed_bulletins",A,"routine"),[])
        self.assertEqual(alerts("litespeed_bulletins","DOC-1234","urgent"),[])

    def test_vendor_impact_claim_requires_the_source_and_an_identifier(self):
        product="PTC Windchill / FlexPLM"
        self.cfg=sa.load_config(FIXTURES/'stack.json',run=[product])
        def alerts(name,key,signals):
            row=sa.fact(name,key,[("PTC","Windchill")],title="Product advisory")
            row.update(advisory_source=name,advised_at=NOW,advisory_signals=signals)
            return self.alerts([row])
        self.assertEqual(alerts("ptc_advisories",A,["rce"]),[(A,[product])])
        self.assertEqual(alerts("ptc_advisories","DOC-1234",["rce"]),[])
        self.assertEqual(alerts("other",A,["rce"]),[])
        self.assertEqual(alerts("ptc_advisories",B,[]),[])

    def test_incident_evidence_is_specific_to_the_report_and_cve(self):
        product="BeyondTrust Remote Support / PRA"
        self.cfg=sa.load_config(FIXTURES/'stack.json',run=[product])
        def alerts(name,key,signal):
            row=sa.fact(name,key,[("BeyondTrust","Remote Support")],title="Incident report")
            row.update(advisory_source=name,advised_at=NOW,advisory_signals=[signal])
            return self.alerts([row])
        self.assertEqual(alerts("gtig_remote_access",A,"observed_exploitation"),[(A,[product])])
        self.assertEqual(alerts("gtig_remote_access",A,"urgent"),[])
        self.assertEqual(alerts("gtig_remote_access","DOC-1234","observed_exploitation"),[])
        self.assertEqual(alerts("other",A,"observed_exploitation"),[])

    def test_sitemap_uses_last_change_to_limit_fetches_and_issue_date_for_warning(self):
        opts={"_name":"sample","type":"html","url":"https://example.org/index.xml",
              "selectors":{"item":"url","title":"loc","link":"loc","date":"lastmod"},
              "article_selector":"main","date_from_article":True,"date_pattern":r"\d{4}-\d\d-\d\d",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}],
              "score_pattern":r"Rating (\d+)"}
        def entry(path,age):
            return (f"<url><loc>https://example.org/WebLogic/{path}</loc>"
                    f"<lastmod>{days_ago(age).isoformat()}</lastmod></url>")
        listing="<urlset>"+entry("old",30)+entry("new",1)+entry("edit",1)+"</urlset>"
        def read(url,timeout):
            if url==opts["url"]:return listing
            if url.endswith("old"):raise ValueError("old entry consumed detail budget")
            age,vid=(2,A) if url.endswith("new") else (20,B)
            return f"<main>Published {days_ago(age).date()} {vid} Rating 10</main>"
        rows=sa.src_advisory(opts,[],days_ago(5),10,read)
        self.assertEqual(self.alerts(rows),[(A,["Oracle WebLogic / E-Business Suite"])])
        self.assertEqual(rows[0]["advised_at"].date(),days_ago(2).date())

    def test_json_labels_are_scoped_to_a_single_issue_and_missing_labels_reported(self):
        opts={"type":"json","url":"https://example.org/","cve_scope":"explicit",
              "json_fields":{"ids":"ids","severity":"rating"},
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        sa.check_settings({"sources":{"sample":opts}})
        item={"title":"WebLogic","date_published":days_ago(1).isoformat(),"rating":"Critical"}
        def facts(rows):
            return sa.advisory_facts("sample",opts,json.dumps({"items":rows}),days_ago(3))
        self.assertEqual(self.alerts(facts([{**item,"ids":[A,B]}])),[])
        with self.assertRaises(sa.PartialSourceError) as err:
            facts([{**item,"ids":A},{**item,"ids":B,"rating":None}])
        self.assertEqual(self.alerts(err.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])
        for name in ("stack","source"):
            props=sa.read_object(SCHEMAS/(name+".schema.json"))["properties"]
            if name=="stack":props=props["sources"]["additionalProperties"]["properties"]
            self.assertIn("severity",props["json_fields"]["properties"])

    def test_embedded_links_identify_only_the_selected_publisher_bulletin(self):
        opts={"type":"rss","url":"https://example.org/rss","cve_scope":"explicit",
              "rss_id_link_pattern":r"https://example\.org/advisories/CVE-[\d-]+",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}],
              "score_pattern":r"Rating (\d+)"}
        sa.check_settings({"sources":{"sample":opts}})
        def parse(body):
            data=f"""<rss><channel><item><title>WebLogic</title><pubDate>{NOW.isoformat()}</pubDate>
              <description><![CDATA[Rating 10 {body}]]></description></item></channel></rss>"""
            return sa.advisory_facts("sample",opts,data,days_ago(3))
        other=f'<a href="https://example.org/advisories/{B}.other">Other</a>'
        selected=f'<a href="https://example.org/advisories/{A}">Notice</a>'
        self.assertEqual(self.alerts(parse(selected+other)),[(A,["Oracle WebLogic / E-Business Suite"])])
        self.assertEqual(parse(other),[])
        with self.assertRaisesRegex(ValueError,"link"):
            parse(selected[:-4])
        for delta in ({"type":"json"},{"cve_scope":"headline"},{"rss_id_link_pattern":"("}):
            with self.assertRaisesRegex(sa.ConfigError,"rss_id_link_pattern"):
                sa.check_settings({"sources":{"sample":{**opts,**delta}}})
        for name in ("stack","source"):
            props=sa.read_object(SCHEMAS/(name+".schema.json"))["properties"]
            if name=="stack":props=props["sources"]["additionalProperties"]["properties"]
            self.assertIn("rss_id_link_pattern",props)

    def test_rss_detail_can_require_a_slash_without_following_redirects(self):
        opts={"type":"rss","url":"https://example.org/feed","article_selector":"main",
              "article_trailing_slash":True,"score_pattern":r"Score (\d+)",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        sa.check_settings({"sources":{"news":opts}})
        for suffix in ("post","post/"):
            row={"title":"WebLogic","pubDate":NOW.isoformat(),
                 "link":"https://example.org/"+suffix+"?ref=1",
                 "articles":{"https://example.org/post/?ref=1":f"<main>{A} Score 10</main>"}}
            facts=list(bt.bulletin_records("news",opts,[row],days_ago(3)))
            self.assertEqual(self.alerts(facts),[(A,["Oracle WebLogic / E-Business Suite"])])
            self.assertEqual(facts[0]["link"],"https://example.org/post/?ref=1")
        for change in [{"type":"json"},{"article_selector":None},{"article_trailing_slash":"yes"}]:
            with self.assertRaisesRegex(sa.ConfigError,"article_trailing_slash"):
                sa.check_settings({"sources":{"news":{**opts,**change}}})

    def test_text_bulletins_read_only_the_configured_date_format(self):
        opts={"type":"text","url":"https://example.org/feed","date_format":"%m/%d/%Y",
              "record_pattern":r"^(?P<title>\w+) (?P<ids>\S+) (?P<date>[\d/]+) (?P<severity>\w+)$",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}]}
        sa.check_settings({"sources":{"news":opts}})
        bulletin=f"WebLogic {A} {days_ago(2):%m/%d/%Y} Critical\nWebLogic {B} 14/02/2026 Critical"
        with self.assertRaises(sa.PartialSourceError) as ctx:
            sa.advisory_facts("news",opts,bulletin,days_ago(4))
        self.assertEqual(self.alerts(ctx.exception.facts),[(A,["Oracle WebLogic / E-Business Suite"])])
        self.assertEqual(ctx.exception.facts[0]["published"].date(),days_ago(2).date())
        with self.assertRaisesRegex(sa.ConfigError,"date_format"):
            sa.check_settings({"sources":{"news":{**opts,"date_format":"%m/%d"}}})
        for name in ("stack","source"):
            schema=sa.read_object(SCHEMAS/(name+".schema.json"))
            if name=="stack":schema=schema["properties"]["sources"]["additionalProperties"]
            self.assertIn("text",schema["dependentSchemas"]["date_format"]["properties"]["type"]["enum"])
            self.assertIn("article_trailing_slash",schema["properties"])

    def test_article_limits_explicit_ids_to_one_product_section(self):
        opts={"type":"rss","url":"https://example.org/news","article_selector":"main",
              "cve_scope":"explicit","article_ids_pattern":r"WebLogic affects (?P<ids>CVE-[\d-]+(?: and CVE-[\d-]+)*)\.",
              "products":[{"pattern":"WebLogic","vendor":"Oracle","product":"WebLogic"}],
              "match_description":True,"score_pattern":r"Rating (\d+)"}
        sa.check_settings({"sources":{"lab":opts}})
        def collect(article,stamp=NOW.isoformat()):
            row={"title":"Update","link":"https://example.org/1","pubDate":stamp,
                 "article":f"<main>{article}</main>"}
            return list(bt.bulletin_records("lab",opts,[row],days_ago(2)))
        facts=collect(f"WebLogic affects {A}. Rating 10. Other affects {B}. Rating 3.")
        self.assertEqual([(r["id"],r["pairs"]) for r in facts],[(A,[("Oracle","WebLogic")])])
        self.assertIsNone(facts[0]["cvss"])
        self.assertCountEqual([r["id"] for r in collect(f"WebLogic affects {A} and {B}.")],[A,B])
        with self.assertRaisesRegex(ValueError,"article_ids_pattern"):
            collect(f"New layout {A}")
        with self.assertRaisesRegex(ValueError,"article_ids_pattern"):
            collect(f"WebLogic affects {A}. WebLogic affects {B}.")
        with self.assertRaisesRegex(ValueError,"readable date"):
            collect(f"WebLogic affects {A}.","unknown")
        for change in [{"type":"json"},{"cve_scope":"headline"},{"article_ids_pattern":"no ids"},
                       {"article_selector":None},{"rss_id_link_pattern":"notice"}]:
            with self.assertRaisesRegex(sa.ConfigError,"article_ids_pattern"):
                sa.check_settings({"sources":{"lab":{**opts,**change}}})
        for name in ("stack","source"):
            props=sa.read_object(SCHEMAS/(name+".schema.json"))["properties"]
            if name=="stack":props=props["sources"]["additionalProperties"]["properties"]
            self.assertIn("article_ids_pattern",props)
