"""End-to-end timing and accuracy tests using local readers and a stand-in delivery channel."""
import contextlib
import io
import json
import tempfile
import threading
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import alert_history
import backtest
import setpoint as sa
from project_layout import SCHEMAS
from .test_identity import A, B, URL, initial
from .test_rules import FIXTURES, NOW, T, days_ago


class EarlyWarnings(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = {**sa.load_config(FIXTURES / "stack.json"), "base": self.root,
                    "state_path": self.root / "state.json", "log_path": self.root / "sent.jsonl",
                    "cfg": {"history_path": "history.db", "sources": {}}}
        self.cfg["state_path"].write_text(json.dumps({"last_run": days_ago(1).isoformat()}))
        self.sent = []
        self.release = threading.Event()
        self.started = threading.Event()
        self.finished = threading.Event()

    def bulletin(self, title, description, **settings):
        opts = {"url": URL, "cve_scope": "primary", "type": "rss", "products": [
            {"pattern": "Windows", "vendor": "Microsoft", "product": "Windows"},
            {"pattern": "PHP", "vendor": "PHP Group", "product": "PHP"}], **settings}
        xml = f"""<rss><channel><item><title>{title}</title><link>{URL}/story</link>
        <description>{description}</description><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>"""
        return sa.advisory_facts("zero_wire", opts, xml, days_ago(1))

    def test_primary_cve_does_not_lend_urgency_to_a_reference(self):
        self.cfg["cfg"]["sources"]["zero_wire"] = {}
        rows = self.bulletin("Critical Windows update " + A, f"Fix for {A}. Background {B}.")
        known = sa.fact("other", B, [("Microsoft", "Windows")])
        hits = sa.judge(self.cfg, initial(), rows + [known], NOW, False)[1]
        self.assertEqual([(a["id"], a["tier"]) for a in hits], [(A, "patch_soon")])

    def test_release_without_headline_ids_keeps_all_explicitly_listed_fixes(self):
        rows = self.bulletin("PHP release", f"Updates for {A} and {B}")
        self.assertEqual(sorted((r["id"],r["pairs"]) for r in rows),
                         [(A,[("PHP Group","PHP")]),(B,[("PHP Group","PHP")])])

    def test_product_and_rating_bind_to_their_own_issue(self):
        rows = self.bulletin("Release notes", f"Windows {A} Score 9.8. PHP {B} Score 4.1.",
                             match_description=True, score_pattern=r"Score (\d+\.\d+)")
        self.assertEqual({r["id"]:(r["pairs"],r["cvss"]) for r in rows},
                         {A:([("Microsoft","Windows")],9.8), B:([("PHP Group","PHP")],4.1)})

    def test_primary_is_a_supported_source_setting(self):
        sa.check_settings({"sources":{"lab":{"url":URL,"type":"rss","cve_scope":"primary"}}})
        schema = SCHEMAS
        pub = json.loads((schema/"source.schema.json").read_text())["properties"]
        sources = json.loads((schema/"stack.schema.json").read_text())["properties"]["sources"]
        for props in (pub, sources["additionalProperties"]["properties"]):
            self.assertIn("primary", props["cve_scope"]["enum"])

    def test_recent_critical_edge_disclosure_survives_startup_once_then_escalates(self):
        row = sa.fact("catalog", "CVE-2025-59718", [("Fortinet","FortiOS")],
                      published=days_ago(4), cvss=9.1, vector="CVSS:3.1/AV:N/PR:N/UI:N")
        listed = sa.fact("list", row["id"], row["pairs"], exploited_sources=["catalog"], exploited_at=NOW)
        hits = backtest.replay_records([row, row, listed], self.cfg, days_ago(2), NOW)
        self.assertEqual([(a["tier"],a["when"]) for _,a in hits],
                         [("patch_soon",days_ago(2)),("act_now",NOW)])
        for change in ({"published":days_ago(15)}, {"privileges_required":"high"},
                       {"user_interaction":"required"}, {"pairs":[("Microsoft","Windows")]}):
            self.assertEqual(backtest.replay_records([{**row,**change}], self.cfg,days_ago(2),NOW), [])

    def test_later_startup_batch_can_supply_missing_vector_only_once(self):
        self.cfg["state_path"].write_text("{}")
        first = sa.fact("summary", A, [("Fortinet","FortiOS")], published=days_ago(2), cvss=9.1)
        detail = sa.fact("full", A, first["pairs"], published=days_ago(2), cvss=9.1,
                         vector="CVSS:3.1/AV:N/PR:N/UI:N")
        batches = [([first], [], ["summary"], False), ([detail], [], ["full"], False),
                   ([detail], [], ["full"], True)]
        with patch.object(sa, "polling_batches", return_value=batches):
            self.assertEqual(self.run_cycle({}), 0)
        self.assertEqual([row[0] for row in self.sent], [[(A,"patch_soon")]])
        self.cfg["cfg"]["sources"] = {name: {"type": "catalog", "url": URL} for name in ("summary", "full")}
        replay = backtest.replay_observed(self.root/"history.db",self.cfg)
        self.assertEqual([row["tier"] for row in replay[A]], ["patch_soon"])

    def test_silent_vendor_id_can_gain_a_qualifying_cve_during_baseline(self):
        state = initial()
        summary = sa.fact("vendor", "VND-123", [("Fortinet","FortiOS")],
                          published=days_ago(2), cvss=9.1)
        detail = sa.fact("full", A, summary["pairs"], published=days_ago(2), cvss=9.1,
                         vector="CVSS:3.1/AV:N/PR:N/UI:N")
        detail["aliases"] = ["VND-123"]
        def batch(row):
            _, alerts = sa.judge(self.cfg, state, [row], NOW, True)
            return sa.first_run_policy(alerts, self.cfg["tiers"], state, NOW.isoformat())
        self.assertEqual(batch(summary), [])
        self.assertEqual([(a["id"],a["tier"]) for a in batch(detail)], [(A,"patch_soon")])

    def test_edge_review_requires_local_evidence_of_impact(self):
        def entry(vid, score, description, vector="AV:N/PR:N/UI:N/C:H/I:H/A:H"):
            return sa.fact("catalog", vid, [("Fortinet","FortiOS")], description=description,
                           published=NOW, cvss=score, vector="CVSS:3.1/"+vector)
        execution = "allows attacker to execute unauthorized code or commands"
        persistence = "bypass the patch for persistence observed in some post-exploit cases"
        rows = [entry("CVE-2025-25249",7.4,execution),
                entry("CVE-2025-68686",5.3,persistence),
                entry("CVE-2025-61624",5.4,"admin can write files","AV:L/PR:H/UI:N"),
                entry(A,7.4,execution,"AV:N/PR:H/UI:N"),entry(A,7.4,"information disclosure"),
                entry("CVE-2026-126256",7.4,execution,"AV:N/PR:N/UI:N/C:N/I:H/A:H"),
                entry(B,5.3,"bypass the patch for a display problem")]
        hits = backtest.replay_records(rows,self.cfg,days_ago(1),NOW)
        self.assertEqual(sorted((v,a["tier"]) for v,a in hits),
                         [("CVE-2025-25249","patch_soon"),("CVE-2025-68686","patch_soon")])

    def test_vendor_incident_is_unassigned_and_ignores_roundups(self):
        opts = {"type":"html", "url":URL, "issue_links":True, "cve_scope":"headline",
                "products":[{"vendor":"Fortinet","product":"FortiOS","pattern":"FortiOS"}],
                "selectors":{"item":"article","title":"h2","link":"a","date":"p"},
                "date_pattern":r"[A-Za-z]+ \d{1,2}, \d{4}$"}
        def card(slug, title):
            return f'<article><a href="/{slug}"><h2>{title}</h2></a><p>By Author January 22, 2026</p></article>'
        self.cfg["cfg"]["sources"]["fortinet_psirt_blog"] = opts
        page = card("abuse","Analysis of Single Sign-On Abuse on FortiOS")+card("other","FortiOS security review")
        start = sa.parse_dt("2026-01-21")
        rows = sa.advisory_facts("fortinet_psirt_blog",opts,page,start)
        hits = backtest.replay_records(rows+rows,self.cfg,start,NOW)
        self.assertEqual([(vid.startswith("URL-"),a["tier"],str(a["when"].date())) for vid,a in hits],
                         [(True,"patch_soon","2026-01-22")])

    def test_incident_claim_is_scoped_to_one_sentence_and_one_cve(self):
        opts = {"type":"rss", "url":URL, "cve_scope":"sentence", "match_description":True,
                "category":"incident", "products":[{"vendor":"Fortinet","product":"FortiOS","pattern":"FortiOS"}]}
        self.cfg["cfg"]["sources"]["lab"] = opts
        xml = f"""<rss><channel><item><title>FortiOS report</title><link>{URL}/{A}</link>
            <pubDate>{NOW.isoformat()}</pubDate><description>Attackers exploited {A} in another device.
            Attackers exploited {A} and {B} via FortiOS. No exploitation of {B} in FortiOS.
            </description></item></channel></rss>"""
        def replay(article):
            rows = sa.advisory_facts("lab",opts,xml,days_ago(1),article=lambda _:article)
            return [(v,a["tier"]) for v,a in backtest.replay_records(rows,self.cfg,days_ago(1),NOW)]
        self.assertEqual(replay("Background only."), [])
        self.assertEqual(replay(f"No evidence that attackers exploited {B} via FortiOS."), [])
        self.assertEqual(replay("The attackers exploited another vulnerability, CVE-2025-61624, via FortiOS."),
                         [("CVE-2025-61624","patch_soon")])
        sa.check_settings({"sources":{"lab":opts}})
        for f in ("source","stack"):
            props=json.loads((SCHEMAS/(f+".schema.json")).read_text())["properties"]
            if f=="stack":
                props=props["sources"]["additionalProperties"]["properties"]
            self.assertIn("sentence",props["cve_scope"]["enum"])

    def test_policy_and_date_options_validate_against_schemas(self):
        schema = SCHEMAS
        def props(name):
            return json.loads((schema/(name+".schema.json")).read_text())
        self.assertTrue(props("rules")["$defs"]["rule"]["properties"]["send_on_first_run"]["description"])
        self.assertIn("date_pattern", props("source")["properties"])
        self.assertIn("date_pattern", props("stack")["properties"]["sources"]["additionalProperties"]["properties"])
        rules = json.loads((FIXTURES/"rules.json").read_text())
        rules["rules"][0]["send_on_first_run"] = "no"
        (self.root/"rules.json").write_text(json.dumps(rules))
        (self.root/"stack.json").write_text(json.dumps({"products_path":str(FIXTURES/"products.json")}))
        with self.assertRaisesRegex(sa.ConfigError,"send_on_first_run"):
            sa.load_config(self.root/"stack.json")

    def urgent(self, vid=A):
        return sa.fact("fast", vid, [("Microsoft", "Windows")], title="Example",
                       exploited_sources=["catalog"], exploited_at=NOW)

    def sender(self, channel, batch, errors, *args, notice=None):
        self.sent.append(([(a["id"],a["tier"]) for a in batch], list(errors), notice is not None,
                          self.finished.is_set()))
        self.release.set()

    def run_cycle(self, readers, sender=None):
        with patch.object(sa, "SOURCES", readers), patch.object(sa, "SENDERS", {"local": sender or self.sender}):
            return sa.alert_run(self.cfg, {"local": {}}, 10, 1)

    def slow(self, *args):
        self.started.set()
        self.release.wait(3)
        self.finished.set()
        return [self.urgent()]

    def test_dispatch_precedes_slow_reader_and_late_duplicate_is_silent(self):
        self.cfg["cfg"]["delivery"] = {"heartbeat":{"enabled":True, "channel":"local","hour":0}}
        status = self.run_cycle({"slow":self.slow, "fast":lambda *a:[self.urgent()]})
        self.assertEqual(status, 0)
        self.assertEqual(self.sent, [([(A,"act_now")],[],False,False), ([],[],True,True)])
        self.assertEqual(sa.load_state(self.cfg["state_path"])["pending"], {})
        db = self.root/"history.db"
        self.assertEqual(alert_history.source_counts(db,days_ago(2),NOW),{"fast":(1,0),"slow":(1,0)})
        self.cfg["cfg"]["sources"]["fast"] = {"type": "catalog", "url": URL}
        self.assertEqual([a["tier"] for a in backtest.replay_observed(db,self.cfg)[A]],["act_now"])

    def test_late_failure_reported_after_early_warning(self):
        def failed(*args):
            self.slow()
            raise OSError("source down")
        self.assertEqual(self.run_cycle({"fast":lambda *a:[self.urgent()], "late":failed}), 1)
        self.assertEqual(self.sent[0], ([(A,"act_now")],[],False,False))
        self.assertIn("late",str(self.sent[-1][1]))
        self.assertTrue(sa.load_state(self.cfg["state_path"])["run_failed"])

    def test_confirmation_in_same_cycle_after_warning(self):
        self.cfg["cfg"]["enrichment"] = {"enabled":True}
        row = sa.fact("list", A, [("Fortinet","Multiple Products")],
                      exploited_sources=["catalog"],exploited_at=NOW)
        def verify(*args, **kwargs):
            self.assertTrue(self.release.is_set())
            return {"cveMetadata":{"cveId":A},"containers":{"cna":{"affected":[
                {"vendor":"Fortinet","product":"FortiOS"}]}}}
        with patch.object(sa,"http_json",side_effect=verify):
            self.assertEqual(self.run_cycle({"list":lambda *args:[row]}),0)
        self.assertEqual([entry[0] for entry in self.sent], [[(A,"verify")],[(A,"act_now")]])

    def test_ignore_after_failure_cancels_only_the_ignored_retry(self):
        def fail(*args):
            raise OSError("offline")
        self.assertEqual(self.run_cycle({"fast":lambda *a:[self.urgent(),self.urgent(B)]}, fail),1)
        self.cfg["ignores"] = [{"name":"mitigated","when":T("id","==",A)}]
        self.assertEqual(self.run_cycle({"fast":lambda *a:[]}),0)
        self.assertEqual([entry[0] for entry in self.sent], [[(B,"act_now")]])
        saved = sa.load_state(self.cfg["state_path"])
        self.assertNotIn("act_now|"+A,saved["seen"])
        self.assertFalse(saved["pending"])

    def test_dated_addition_is_not_backdated_or_mixed_with_context(self):
        opts = {"url": URL, "type": "rss", "cve_scope": "primary", "first_update_date_in_text": True}
        xml = f"""<rss xmlns:content="urn:content"><channel><item><title>Update</title>
        <description>Additional issue {B}</description><pubDate>{NOW.isoformat()}</pubDate>
        <content:encoded>Dec 11, 2026 : Added {B}. Dec 8, 2026 : Released {A}.
        See an unrelated bulletin CVE-2026-99229.</content:encoded></item></channel></rss>"""
        by_id = {r["id"]:r["advised_at"].date() for r in sa.advisory_facts("lab",opts,xml,days_ago(9))}
        self.assertEqual(by_id,{A:days_ago(5).date(), B:days_ago(2).date()})
        self.assertEqual([r["id"] for r in sa.advisory_facts("lab",opts,xml,days_ago(3))],[B])

    def test_failed_channel_waits_until_next_run_and_keeps_late_alert(self):
        attempts = []
        def down(channel, batch, *args):
            attempts.append([a["id"] for a in batch])
            self.release.set()
            raise OSError("down")
        def late(*args):
            self.release.wait(3)
            return [self.urgent(B)]
        self.assertEqual(self.run_cycle({"late":late,"fast":lambda *a:[self.urgent()]},down),1)
        self.assertEqual(attempts,[[A]])
        saved = sa.load_state(self.cfg["state_path"])
        self.assertEqual({a["id"] for a in saved["pending"]["local"]},{A,B})
        self.assertEqual(self.run_cycle({}),0)
        self.assertEqual({vid for vid,_ in self.sent[0][0]}, {A,B})

    def test_dated_historical_warning_cases_and_negative_controls(self):
        self.cfg = sa.load_config(FIXTURES / "stack.json", run=[
            "Windows", "IIS", ".NET / ASP.NET", "Azure", "FortiGate / FortiOS", "WordPress core", "PHP", "nginx",
            "Salesforce", "Formline for WordPress"])
        sources = self.cfg["cfg"].setdefault("sources", {})
        sources["cisa"] = {"type":"cisa", "url":URL}
        products = [{"pattern":key,"vendor":vendor,"product":label} for key,vendor,label in (
            ("WordPress","WordPress","Core"), ("PHP","PHP Group","PHP"),
            (r"(?<!\bingress[- ])\bNGINX\b", "F5", "NGINX"),
            (r"\.NET Framework","Microsoft",".NET Framework"), ("IIS","Microsoft","IIS"))]
        for name in ("zero_wire","wordpress_security"):
            sources[name] = {"type":"rss","url":URL,"products":products,
                             "first_update_date_in_text":True,"cve_scope":"primary"}
        sample = sa.read_object(FIXTURES / "early_warnings.json")
        with patch.object(sa, "http_json",side_effect=AssertionError("not offline")):
            filtered, missed = backtest.warning_benchmark(self.cfg, sample)
            # Keep the original warning dates as a comparison without product filters.
            lines, failed = backtest.warning_benchmark({**self.cfg, "ignores": []}, sample)
        self.assertEqual(missed, 3)
        self.assertEqual({line for line in filtered if line.startswith("- FAIL ")}, {
            "- FAIL CVE-2026-109618 first warning expected 2026-10-21, observed 2026-10-26",
            "- FAIL CVE-2026-109619 first warning expected 2026-10-21, observed 2026-10-26",
            "- FAIL CVE-2026-115560 first warning expected 2026-10-23, observed silent",
        })
        self.assertEqual(failed, 0, lines)
        self.assertIn("First warning dates 16/16", "\n".join(lines))
        self.assertIn("silent passed 6/6", "\n".join(lines))
        self.cfg["products"] = []
        _, failures = backtest.warning_benchmark(self.cfg, sample)
        self.assertGreater(failures, 0)

    def test_shortest_refresh_sources_start_before_slow_bulk_sources(self):
        self.cfg["cfg"]["poll_minutes"] = {"frequent":15, **{f"bulk{i}":120 for i in range(6)}}
        def bulk(*args):
            if not self.started.wait(1):
                raise OSError("fast feed stuck behind bulk sources")
            return []
        def frequent(*args):
            self.started.set()
            return [self.urgent()]
        sources = {f"bulk{i}":bulk for i in range(6)}
        self.assertEqual(self.run_cycle({**sources, "frequent":frequent}),0)
        self.assertEqual([entry[0] for entry in self.sent], [[(A,"act_now")]])

    def test_no_synthetic_history_cycle_when_lookup_queue_is_empty(self):
        self.cfg["cfg"]["enrichment"] = {"enabled":True}
        self.assertEqual(self.run_cycle({"fast":lambda *a:[self.urgent()]}),0)
        history = list(alert_history.cycles(self.root/"history.db"))
        self.assertEqual([[r["id"] for r in rows] for _,rows in history],[[A]])

    def test_same_host_is_serial_and_other_hosts_make_progress(self):
        import source_poll
        started, concurrent = threading.Event(), threading.Event()
        def read(name):
            if name == "first":
                concurrent.set()
                started.wait(2)
                concurrent.clear()
            elif name == "second" and concurrent.is_set():
                return "overlap"
            elif name == "other":
                started.set()
            return name
        names = {"first":{"a.test"}, "second":{"a.test"}, "other":{"b.test"}}
        results = {key:val for group,_ in source_poll.batches(names,read,lambda:None,workers=2)
                   for key,val in group.items()}
        self.assertEqual(results, {"first":"first","second":"second","other":"other"})

    def test_negative_vendor_status_cannot_confirm_ambiguous_listing(self):
        self.cfg["cfg"]["enrichment"] = {"enabled":True}
        row = sa.fact("list", A, [("Fortinet","Multiple Products")],
                      exploited_sources=["catalog"], exploited_at=NOW)
        excluded = {"vendor":"Fortinet", "product":"FortiOS","defaultStatus":"unaffected",
                    "versions":[{"version":"5", "status":"unaffected"}]}
        different = {"vendor":"Fortinet","product":"Other","defaultStatus":"affected"}
        doc = {"cveMetadata":{"cveId":A},"containers":{"cna":{"affected":[excluded,different]}}}
        with patch.object(sa,"http_json",return_value=doc):
            self.assertEqual(self.run_cycle({"list":lambda *args:[row]}),0)
        self.assertEqual([entry[0] for entry in self.sent], [[(A,"verify")]])
        self.assertIn(A,sa.load_state(self.cfg["state_path"])["unresolved"])

    def test_explicit_affected_version_survives_unaffected_default(self):
        self.cfg["cfg"]["enrichment"] = {"enabled":True}
        state = {"unresolved":{A:{}}}
        entry = {"vendor":"Example","product":"Widget","defaultStatus":"unaffected",
                 "versions":[{"version":"2", "status":"affected"}]}
        doc = {"cveMetadata":{"cveId":A},"containers":{"cna":{"affected":[entry]}}}
        with patch.object(sa,"http_json",return_value=doc):
            rows, errors = sa.enrich(self.cfg,state,3)
        self.assertFalse(errors)
        self.assertEqual(rows[0]["pairs"], [("Example","Widget")])
