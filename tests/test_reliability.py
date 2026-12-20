"""Regression tests for collection, cross-run evidence, delivery and replay."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_rules import WIDGET, T, TIERS, alert, conf, days_ago, NOW
from .test_backtest import NEWLY_LISTED, CRITICAL_NEW

PAIR = [("Acme", "Widget")]
ID = "CVE-2026-1234"


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


class Evidence(unittest.TestCase):
    def test_disputed_csaf_pair_is_scoped_to_one_document_revision_even_after_restart(self):
        url = "https://example.org/advisory.json"
        cfg = conf([NEWLY_LISTED])
        row = dict(sa.fact("vendor", ID, PAIR, link=url, updated=days_ago(3)), document_scoped=True)
        other = dict(row, pairs=[("Acme", "Other")])
        proof = sa.fact("list", ID, [], exploited_sources=["list"], exploited_at=NOW)
        state = {"flaws": {}, "seen": {}, "listings": {}}
        sa.judge(cfg, state, [row, other], NOW, False)
        cfg["cfg"] = {"sources": {"vendor": {"type":"csaf", "disputed_products":[
            {"document":url, "updated":days_ago(3).isoformat(), "products":["Widget"]}]}}}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "state"
            sa.write_state_file(path, state)
            state = sa.load_state(path)
        findings, alerts = sa.judge(cfg, state, [proof], NOW, False)
        self.assertEqual(findings[ID]["pairs"], [("Acme", "Other")])
        self.assertEqual(alerts, [])
        for replacement in (dict(row, updated=NOW), dict(row, link=url + ".new")):
            with self.subTest(replacement=replacement["link"]):
                fresh = {"flaws": {}, "seen": {}, "listings": {}}
                _, alerts = sa.judge(cfg, fresh, [row, replacement, proof], NOW, False)
                self.assertEqual([a["stack"] for a in alerts], [["Widget"]])

    def test_invalid_csaf_dispute_cannot_silently_apply_to_all_revisions(self):
        opts = {"type":"csaf", "url":"https://example.org/index.csv",
                "disputed_products":[{"document":"https://example.org/a.json","products":["Widget"]}]}
        with self.assertRaisesRegex(sa.ConfigError, "disputed_products"):
            sa.check_settings({"sources":{"vendor":opts}})
        opts["disputed_products"][0]["updated"] = NOW.isoformat()
        sa.check_settings({"sources":{"vendor":opts}})

    def test_unchanged_observations_keep_their_first_date_and_corrections_replace_old_scores(self):
        state = {"flaws": {}, "seen": {}, "listings": {}}
        cfg = conf([CRITICAL_NEW])
        for day, score in [(4, 9.9), (2, 9.9), (1, 4)]:
            row = sa.fact("vendor", ID, PAIR, published=days_ago(5), cvss=score)
            with sa.clock_set(days_ago(day)):
                findings, alerts = sa.judge(cfg, state, [row], days_ago(day), False)
            if day == 2:
                self.assertEqual(findings[ID]["records"][0]["observed_at"], days_ago(4))
            self.assertNotIn("observed_at", row)
        self.assertEqual(alerts, [])
        self.assertEqual(findings[ID]["cvss"], 4)

    def test_replay_does_not_invent_dates_when_no_dated_evidence_exists(self):
        row = sa.fact("untimed", ID, PAIR, cvss=10)
        rule = {"name": "critical", "tier": "watch", "when": T("cvss", ">=", 9)}
        self.assertIsNone(bt.first_alert(sa.combine([row])[ID], conf([rule]), days_ago(3)))

    def test_advisory_link_does_not_replace_the_source_of_an_urgent_alert(self):
        row = sa.fact("vendor", ID, PAIR, link="https://example.org/list",
                      exploited_sources=["list"], exploited_at=NOW)
        advisory = sa.fact("bulletin", ID, PAIR, link="https://example.org/rss")
        advisory.update(advised_at=NOW, advisory_source="bulletin")
        one, = sa.apply_rules(sa.combine([row, advisory]), conf([NEWLY_LISTED]))
        self.assertEqual(one["link"], row["link"])

    def test_publisher_page_follows_the_rated_document_through_escalation(self):
        cfg = conf([CRITICAL_NEW, NEWLY_LISTED])
        cfg["cfg"] = {"sources": {"ratings": {
            "type": "csaf", "index_format": "rss", "url": "https://example.org/rss",
            "document_pattern": r"/notices/(?P<id>[\w-]+)",
            "document_template": "https://example.org/files/{id}.json"}}}
        rating = sa.fact("ratings", ID, [("Acme", "Widget Server")], "Widget vulnerability",
                         published=NOW, cvss=9.8, link="https://example.org/files/widget-1.json")
        def notice(path, pairs=PAIR):
            row = sa.fact("bulletins", ID, pairs, "Widget advisory", link=path)
            return dict(row, advised_at=NOW, advisory_source="bulletins")

        # The roundup comes first and the detailed page uses a shorter product label.
        roundup = notice("https://example.org/notices/roundup", [])
        roundup["title"] = "Monthly announcements"
        page = notice("https://example.org/security/center/notices/widget-1?lang=en")
        rows = [rating, roundup, notice("https://other.test/notices/widget-1"),
                notice("https://example.org/security/center/notices/widget-1/more")]
        fallback, = sa.apply_rules(sa.combine(rows), cfg)
        self.assertEqual(fallback["link"], rating["link"])
        rows.append(page)
        listing = sa.fact("list", ID, [], exploited_sources=["list"], exploited_at=NOW)
        for tier, facts in (("patch_soon", rows), ("act_now", rows + [listing])):
            with self.subTest(tier=tier):
                item, = sa.apply_rules(sa.combine(facts), cfg)
                self.assertEqual(item["tier"], tier)
                self.assertEqual(item["link"], page["link"])
                self.assertEqual(item["title"], "Widget advisory")
                with mock.patch.object(sa, "post_json") as post:
                    sa.send_incident_io({"url": "https://example.org", "token": "test"},
                                        [item], [], TIERS, 1, 1)
                event = post.call_args.args[1]
                self.assertEqual(event["title"], "CVE-2026-1234 | Widget | Widget advisory")
                self.assertEqual(event["source_url"], page["link"])
                self.assertIn(page["link"], event["description"])
                self.assertEqual(event["deduplication_key"], f"setpoint:{tier}|CVE-2026-1234")
                self.assertEqual(event["metadata"]["tier"], tier)

    def test_late_listing_uses_saved_product_and_escalates_after_restart(self):
        cfg = conf([CRITICAL_NEW, NEWLY_LISTED])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "memory"
            state = sa.load_state(path)
            earlier = sa.fact("vendor", ID, PAIR, published=days_ago(25), cvss=9.5)
            with sa.clock_set(days_ago(25)):
                _, first = sa.judge(cfg, state, [earlier], days_ago(25), False)
            self.assertEqual([a["tier"] for a in first], ["patch_soon"])
            state["seen"]["patch_soon|" + ID] = days_ago(25).isoformat()
            sa.write_state_file(path, state)
            later = sa.fact("catalog", ID, [], exploited_sources=["list"], exploited_at=NOW)
            findings, new = sa.judge(cfg, sa.load_state(path), [later], NOW, False)
            self.assertEqual([(a["stack"], a["tier"]) for a in new], [(["Widget"], "act_now")])
            self.assertEqual(findings[ID]["cvss"], 9.5)

    def test_product_match_cannot_borrow_another_sources_vector(self):
        product = {**WIDGET, "match": {"all": [T("cvss", ">=", 8), T("attack_vector", "==", "network")]}}
        low = sa.fact("one", ID, PAIR, cvss=4, vector="AV:N")
        high = sa.fact("two", ID, PAIR, cvss=8, vector="AV:L")
        self.assertEqual(sa.matched_products(sa.combine([low, high])[ID], [product]), [])

    def test_vector_and_score_must_belong_to_one_assessment(self):
        rule = {"name": "remote", "tier": "watch", "when": {"all": [
            T("cvss", ">=", 7.5), T("attack_vector", "==", "network")]}}
        low = sa.fact("one", ID, PAIR, cvss=4, vector="AV:N")
        high = sa.fact("two", ID, PAIR, cvss=8, vector="AV:L")
        self.assertEqual(sa.apply_rules(sa.combine([low, high]), conf([rule])), [])
        remote = sa.fact("three", ID, PAIR, cvss=7.6, vector="AV:N")
        one, = sa.apply_rules(sa.combine([high, remote]), conf([rule]))
        self.assertEqual(one["score"], 7.6)
        self.assertIn("three", one["assessment_sources"])

    def test_known_version_labels_are_filtered_and_uncertain_ones_still_match(self):
        product = {**WIDGET, "installed_versions": ["2022"],
                   "version_pattern": r"Widget Server (\d{4})"}
        def matches(label):
            row = sa.fact("vendor", ID, [("Acme", label)])
            return bool(sa.matched_products(sa.combine([row])[ID], [product]))
        self.assertFalse(matches("Widget Server 2019"))
        self.assertTrue(matches("Widget Server 2022"))
        self.assertTrue(matches("Widget Server 2019 and later"))
        self.assertTrue(matches("Widget Server"))

    def test_local_deployment_excludes_only_explicitly_ruled_out_versions(self):
        product = {**WIDGET, "exclude_products": ["^Widget Server 2019$"]}
        def hits(*names):
            row = sa.fact("vendor", ID, [("Acme", n) for n in names])
            return bool(sa.matched_products(sa.combine([row])[ID], [product]))
        self.assertFalse(hits("Widget Server 2019"))
        self.assertTrue(hits("Widget Server 2019", "Widget Server 2022"))
        self.assertTrue(hits("Widget"))

    def test_replay_waits_for_later_source_and_respects_baseline(self):
        early = sa.fact("first", ID, PAIR, published=days_ago(20), cvss=4.0)
        late = sa.fact("second", ID, PAIR, published=days_ago(11), cvss=9.5)
        cfg = conf([CRITICAL_NEW])
        merged = sa.combine([early, late])[ID]
        self.assertEqual(bt.first_alert(merged, cfg, days_ago(30))["when"], days_ago(11))
        cfg["tiers"] = {**TIERS, "patch_soon": {**TIERS["patch_soon"], "first_run": "record"}}
        self.assertIsNone(bt.first_alert(merged, cfg, days_ago(10)))

    def test_replay_cannot_borrow_later_product(self):
        listed = sa.fact("catalog", ID, [], exploited_sources=["list"], exploited_at=days_ago(12))
        named = sa.fact("vendor", ID, PAIR, published=days_ago(4))
        result = bt.first_alert(sa.combine([listed, named])[ID], conf([NEWLY_LISTED]), days_ago(20))
        self.assertEqual(result["when"], days_ago(4))


class Delivery(unittest.TestCase):
    def test_only_relevant_scores_survive_a_shared_component_timeline(self):
        rows = [sa.fact("vendor", ID, PAIR, cvss=8.1),
                sa.fact("vendor", ID, [("Acme", "Other")], cvss=9.8),
                sa.fact("unrelated", ID, [("Other", "Device")], cvss=10),
                sa.fact("global", ID, [("Upstream","Library")], cvss=9.2,
                        exploited_sources=["catalog"], exploited_at=NOW)]
        state = {"flaws": {}, "seen": {}, "listings": {}}
        _, alerts = sa.judge(conf([NEWLY_LISTED]), state, rows, NOW, False)
        item, = alerts
        self.assertIn("vendor (CVSS 8.1)", item["timeline"])
        self.assertIn("exploitation reported by catalog", item["timeline"])
        for value in ("9.8", "9.2", "unrelated"):
            self.assertNotIn(value, item["timeline"])

    def test_timeline_skips_incidental_mentions_and_routine_score_refreshes(self):
        rows = [sa.fact("vendor", ID, PAIR, cvss=8.1),
                dict(sa.fact("roundup", ID, []), advised_at=NOW, advisory_source="roundup",
                     advisory_id_basis="body", link="https://example.org/roundup"),
                dict(sa.fact("probability", ID, [], updated=NOW, epss=0.35), daily_score=True),
                sa.fact("list", ID, [], exploited_sources=["catalog"], exploited_at=NOW)]
        state = {"flaws": {}, "seen": {}, "listings": {}}
        _, alerts = sa.judge(conf([NEWLY_LISTED]), state, rows, NOW, False)
        item, = alerts
        self.assertNotIn("roundup", item["timeline"])
        self.assertNotIn("probability", item["timeline"])
        self.assertIn("vendor (CVSS 8.1)", item["timeline"])

    def test_timeline_shows_source_scores_and_decisions_before_long_advisory_links(self):
        cfg = conf([CRITICAL_NEW, NEWLY_LISTED])
        cfg["cfg"] = {"delivery": {"timeline_labels": {
            "vendor_feed": "Vendor bulletin", "list": "Known exploits"}}}
        state = {"flaws": {}, "seen": {}, "listings": {}}
        link = "https://example.org/advisory/" + "x" * 400
        first = sa.fact("vendor_feed", ID, PAIR, published=days_ago(1), cvss=9.5, link=link)
        with sa.clock_set(days_ago(1)):
            sa.judge(cfg, state, [first], days_ago(1), False)
        state["seen"]["patch_soon|" + ID] = days_ago(1).isoformat()
        listing = sa.fact("catalog", ID, PAIR, exploited_sources=["list"], exploited_at=NOW, link=link)
        _, batch = sa.judge(cfg, state, [listing], NOW, False)
        with mock.patch.object(sa, "post_json") as post:
            sa.send_incident_io({"url":"mock", "token":"test"}, batch, [], TIERS, 1, 1)
            sa.send_slack({"url":"mock"}, batch, [], TIERS, 1, 1)
        event, slack = [call.args[1] for call in post.call_args_list]
        for body in (event["description"], slack["blocks"][2]["text"]["text"]):
            self.assertIn("• 2026-12-12 12:00  Vendor bulletin (CVSS 9.5)", body)
            self.assertIn("exploitation reported by Known exploits", body)
            self.assertLess(body.index("Recorded PATCH SOON"), body.index("→ ACT NOW"))
            self.assertLess(body.index("→ ACT NOW"), body.index(link))

    def test_slack_keeps_timeline_and_details_with_long_rule_explanations(self):
        item = dict(alert(1234), why=["Long reason " * 300], timeline="Timeline (UTC)\n• 2026-12-13 12:00  → ACT NOW")
        with mock.patch.object(sa, "post_json") as post:
            sa.send_slack({"url":"mock"}, [item], [], TIERS, 1, 1)
        text = post.call_args.args[1]["blocks"][2]["text"]["text"]
        self.assertIn("*Timeline (UTC)*\n• 2026-12-13 12:00  → ACT NOW", text)
        self.assertIn("<https://example.test/1234|Details>", text)
        self.assertLessEqual(len(text), 2900)

    def test_oversized_slack_timeline_cannot_displace_the_alert_or_its_link(self):
        item = dict(alert(1234), timeline="Timeline (UTC)\n• " + "&" * 700)
        with mock.patch.object(sa, "post_json") as post:
            sa.send_slack({"url":"mock"}, [item], [], TIERS, 1, 1)
        text = post.call_args.args[1]["blocks"][2]["text"]["text"]
        self.assertIn("CVE-2026-1234", text)
        self.assertIn("<https://example.test/1234|Details>", text)
        self.assertLessEqual(len(text), 2900)

    def test_incident_io_delivery_groups_standalone_errors_by_source(self):
        channel = {"incident_io": {"url": "mock", "token": "test"}}
        errors = ["vendor: timeout", "vendor: partial", "catalog: incomplete"]
        with mock.patch.object(sa, "post_json") as post:
            self.assertEqual(sa.deliver(channel, [], errors, {}, TIERS, 15, 1), ({}, []))
        self.assertEqual([c.args[1]["description"] for c in post.call_args_list],
                         ["vendor: timeout\nvendor: partial", "catalog: incomplete"])

    def test_incident_io_keeps_priority_in_metadata_only_across_escalations(self):
        tiers = {"review": {"label": "P2 · Review", "rank": 2, "incident_io_priority": "P2"},
                 "urgent": {"label": "P1 · Act now", "rank": 1, "incident_io_priority": "P1"}}
        item = dict(alert(1234, "urgent"), timeline="Timeline (UTC)\n🟡 Recorded P2 · Review\n🔴 → P1 · Act now")
        with mock.patch.object(sa, "post_json") as post:
            sa.send_incident_io({"url":"mock", "token":"test"}, [item], [], tiers, 1, 1)
            sa.send_slack({"url":"mock"}, [item], [], tiers, 1, 1)
        event, slack = [call.args[1] for call in post.call_args_list]
        self.assertEqual(event["metadata"]["priority_id"], "P1")
        self.assertNotRegex(event["title"] + event["description"], r"\bP[1-4]\b")
        self.assertIn("[Act now]", event["description"])
        self.assertIn("🟡 Recorded Review\n🔴 → Act now", event["description"])
        text = slack["blocks"][2]["text"]["text"]
        self.assertIn("*P1 · Act now*", text)
        self.assertIn("Recorded P2 · Review", text)

    def test_incident_io_reuses_keys_for_retries_and_separates_escalations(self):
        tiers = {"review": {"label": "Review", "rank": 8, "incident_io_priority": "P2"},
                 "urgent": {"label": "Urgent", "rank": 3, "incident_io_priority": "P1"}}
        with mock.patch.object(sa, "post_json") as post:
            for tier in ("review", "review", "urgent"):
                sa.send_incident_io({"url": "mock", "token": "test"}, [alert(1234, tier)], [], tiers, 1, 1)
        early, retry, late = [call.args[1] for call in post.call_args_list]
        self.assertEqual(early["deduplication_key"], "setpoint:review|CVE-2026-1234")
        self.assertEqual(retry["deduplication_key"], early["deduplication_key"])
        self.assertEqual(late["deduplication_key"], "setpoint:urgent|CVE-2026-1234")
        self.assertEqual(early["metadata"]["priority_id"], "P2")
        self.assertEqual(late["metadata"]["priority_id"], "P1")
        self.assertEqual(late["metadata"]["tier"], "urgent")

    def test_escalation_timeline_uses_observations_and_recorded_tiers_across_restarts(self):
        cfg = conf([CRITICAL_NEW, NEWLY_LISTED])
        cfg["tiers"] = {**TIERS, "patch_soon": dict(TIERS["patch_soon"], timeline_dot="yellow"),
                        "act_now": dict(TIERS["act_now"], timeline_dot="red")}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "state.json"
            state = sa.load_state(path)
            vendor = sa.fact("vendor", ID, PAIR, "Widget flaw", published=days_ago(8), cvss=9.5)
            with sa.clock_set(days_ago(2)):
                _, initial = sa.judge(cfg, state, [vendor], days_ago(2), False)
            state["seen"]["patch_soon|" + ID] = days_ago(2).isoformat()
            with sa.clock_set(days_ago(1)):
                sa.judge(cfg, state, [vendor, sa.fact("research", ID, [])], days_ago(1), False)
            sa.write_state_file(path, state)
            listing = sa.fact("catalog", ID, [], exploited_sources=["confirmed"], exploited_at=days_ago(3))
            _, urgent = sa.judge(cfg, sa.load_state(path), [listing], NOW, False)
        self.assertEqual([a["tier"] for a in urgent], ["act_now"])
        with mock.patch.object(sa, "post_json") as post:
            for batch in (initial, urgent):
                sa.send_incident_io({"url":"https://example.org", "token":"test"}, batch, [], TIERS, 1, 1)
            sa.send_slack({"url":"mock"}, urgent, [], TIERS, 1, 1)
            sa.send_teams({"url":"mock"}, urgent, [], TIERS, 1, 1)
        with mock.patch.object(sa.smtplib, "SMTP") as smtp:
            smtp.return_value.send_message.return_value = {}
            sa.send_email({"security":"none", "smtp_host":"example.org", "from":"a@example.org",
                           "to":["b@example.org"]}, urgent, [], TIERS, 1, 1)
            message = smtp.return_value.send_message.call_args.args[0]
        early, late, slack, teams = [call.args[1] for call in post.call_args_list]
        self.assertIn("🟡 2026-12-11 12:00  vendor", early["description"])
        self.assertNotIn("🔴", early["description"])
        self.assertNotIn("research", early["description"])
        self.assertNotIn("catalog", early["description"])
        for body in (late["description"], message.get_body().get_content(),
                     message.get_body(preferencelist=("plain",)).get_content(),
                     slack["blocks"][2]["text"]["text"],
                     "\n".join(b["text"] for b in teams["attachments"][0]["content"]["body"])):
            self.assertIn("Timeline (UTC)", body)
            timeline = body.partition("Timeline (UTC)")[2]
            self.assertIn("🟡 2026-12-11 12:00  vendor", timeline)
            self.assertEqual(timeline.count("vendor"), 1)
            self.assertIn("• 2026-12-12 12:00  research", timeline)
            self.assertIn("🔴 2026-12-13 12:00  catalog", timeline)
            self.assertEqual(timeline.count("🟡"), 1)
            self.assertEqual(timeline.count("🔴"), 1)
            self.assertLess(timeline.index("PATCH SOON"), timeline.index("research"))
            self.assertLess(timeline.index("research"), timeline.index("ACT NOW"))
            self.assertNotIn("2026-12-10", timeline)

    def test_timeline_groups_exploitation_reports_from_the_same_feed_and_minute(self):
        state = {"flaws": {}, "seen": {}, "listings": {}}
        reports = [sa.fact("catalog", ID, PAIR, exploited_sources=[name], exploited_at=NOW)
                   for name in ("registry", "agency", "network", "research")]
        _, alerts = sa.judge(conf([NEWLY_LISTED]), state, reports, NOW, False)
        timeline = sa.plain_text(alerts, [], TIERS).partition("Timeline (UTC)")[2]
        self.assertEqual(timeline.count("catalog"), 1)
        self.assertIn("exploitation reported by agency, network, registry, research", timeline)
        self.assertIn("ACT NOW", timeline)

    def test_invalid_timeline_in_saved_delivery_is_reported(self):
        with self.assertRaisesRegex(ValueError, "timeline"):
            sa.validate_delivery_state({"pending":{"slack":[dict(alert(1234), timeline={})]}})

    def test_same_minute_escalation_marks_both_levels_in_order(self):
        cfg = conf([NEWLY_LISTED])
        cfg["tiers"] = {**TIERS, "watch": dict(TIERS["watch"], timeline_dot="yellow"),
                        "act_now": dict(TIERS["act_now"], timeline_dot="red")}
        state = {"flaws": {}, "seen": {"watch|" + ID: NOW.isoformat()}, "listings": {}}
        listing = sa.fact("catalog", ID, PAIR, exploited_sources=["list"], exploited_at=NOW)
        _, alerts = sa.judge(cfg, state, [listing], NOW.replace(second=30), False)
        timeline = alerts[0]["timeline"]
        self.assertLess(timeline.index("🟡"), timeline.index("Recorded WATCH"))
        self.assertLess(timeline.index("Recorded WATCH"), timeline.index("🔴"))
        self.assertLess(timeline.index("🔴"), timeline.index("→ ACT NOW"))
        self.assertEqual(timeline.count("catalog"), 1)

    def test_long_timeline_keeps_the_beginning_and_level_changes(self):
        state = {"flaws": {}, "seen": {}, "listings": {}}
        cfg = conf([NEWLY_LISTED])
        cfg["tiers"] = {**TIERS, "watch": dict(TIERS["watch"], timeline_dot="yellow")}
        for day in range(10, 0, -1):
            with sa.clock_set(days_ago(day)):
                sa.judge(cfg, state, [sa.fact(f"source-{day}", ID, PAIR)], days_ago(day), False)
        state["seen"]["watch|" + ID] = days_ago(9).isoformat()
        reports = [sa.fact(f"bulletin-{n}", ID, PAIR) for n in range(20)]
        reports.append(sa.fact("catalog", ID, PAIR, exploited_sources=["list"], exploited_at=NOW))
        _, alerts = sa.judge(cfg, state, reports, NOW, False)
        timeline = sa.plain_text(alerts, [], TIERS).partition("Timeline (UTC)")[2]
        self.assertIn("source-10", timeline)
        self.assertIn("🟡 2026-12-04 12:00  source-9 · Recorded WATCH", timeline)
        self.assertIn("4 entries omitted", timeline)
        self.assertIn("ACT NOW", timeline)

    def test_grouped_reviews_keep_links_and_retry_each_unconfirmed_issue(self):
        schema=json.loads((SCHEMAS/"rules.schema.json").read_text())
        self.assertTrue(schema["$defs"]["tier"]["properties"]["chat_group_size"]["description"])
        tiers={**TIERS,"patch_soon":{**TIERS["patch_soon"],"chat_group_size":4}}
        reviews=[{**alert(1000+i,"patch_soon"),"date":NOW.isoformat()} for i in range(9)]
        reviews[0]["timeline"] = "First issue only"
        for item in reviews[4:8]:
            item["timeline"] = "Shared history"
        other={**alert(2001,"patch_soon"),"date":NOW.isoformat(),"stack":["Other"]}
        for name in ("slack","teams"):
            channel={name:{"url":"mock"}}
            sent,accepted=[],[]
            def post(url, payload, timeout):
                if len(sent)==1:
                    raise OSError("offline")
                sent.append(json.dumps(payload))
            def record(_,chunk,start,stamp):
                if stamp:
                    accepted.extend(a["id"] for a in chunk)
            with mock.patch.object(sa,"post_json",post):
                pending,errors=sa.deliver(channel,reviews+[other,alert(3000)],[],{},tiers,2,1,audit=record)
            self.assertEqual(len(errors),1)
            self.assertEqual(accepted,[alert(3000)["id"]]+[a["id"] for a in reviews[:4]])
            self.assertEqual(pending[name],reviews[4:]+[other])
            with mock.patch.object(sa,"post_json",lambda url,p,t:sent.append(json.dumps(p))):
                self.assertEqual(sa.deliver(channel,[],[],pending,tiers,2,1,audit=record),({},[]))
            self.assertEqual(len(sent),3)
            self.assertEqual(len(set(accepted)),11)
            self.assertIn("Widget flaw",sent[0])
            self.assertNotIn("First issue only",sent[0])
            self.assertIn("Shared history",sent[1])
            self.assertIn("Other",sent[-1])
            for a in reviews:
                self.assertEqual(sum(a["link"] in msg and a["id"] in msg for msg in sent),1)

    def test_teams_can_send_one_card_when_duplicating_its_text_would_exceed_the_limit(self):
        item = dict(alert(1234), why=["detail " * 2200], timeline="Timeline (UTC)\n🔴 → ACT NOW")
        with mock.patch.object(sa, "post_json") as post:
            sa.send_teams({"url":"mock"}, [item], [], TIERS, 15, 1)
        payload = post.call_args.args[1]
        self.assertLessEqual(len(json.dumps(payload).encode()), 28 * 1024)
        body = "\n".join(b["text"] for b in payload["attachments"][0]["content"]["body"])
        self.assertIn(item["why"][0], body)
        self.assertIn(item["timeline"].splitlines()[-1], body)
        self.assertIn(item["link"], body)

    def test_teams_splits_large_timelines_and_retries_only_unsent_alerts(self):
        channel = {"teams": {"url": "mock"}}
        timeline = "Timeline (UTC)\n" + "\n".join(
            f"• 2026-12-12 12:0{i}  Vendor advisory (CVSS 9.8) · CVE records (CVSS 9.8)" for i in range(8))
        batch = [dict(alert(n), timeline=timeline) for n in range(1000, 1015)]
        attempts, accepted = [], []

        def post(url, payload, timeout):
            attempts.append(len(json.dumps(payload).encode("utf-8")))
            if len(attempts) == 2:
                raise OSError("offline")
            accepted.append(payload["text"])

        with mock.patch.object(sa, "post_json", post):
            pending, errors = sa.deliver(channel, batch, ["feed: timeout"], {}, TIERS, 15, 1)
            self.assertLessEqual(max(attempts), 28 * 1024)
            self.assertEqual(len(errors), 1)
            self.assertEqual(sa.deliver(channel, [], [], pending, TIERS, 15, 1), ({}, []))
        self.assertLessEqual(max(attempts), 28 * 1024)
        text = "\n".join(accepted)
        self.assertEqual(text.count("feed: timeout"), 1)
        self.assertEqual(text.count("Timeline (UTC)"), 15)
        for item in batch:
            self.assertEqual(text.count(item["id"]), 1)

    def test_all_ids_reach_chat_and_only_unconfirmed_batches_retry(self):
        alerts = [alert(n) for n in range(53)]
        for name in ("teams", "slack"):
            messages = []
            def post(url, payload, timeout):
                if len(messages) == 1:
                    raise OSError("offline")
                messages.append(json.dumps(payload))
            channel = {name: {"url": "mock"}}
            with mock.patch.object(sa, "post_json", post):
                pending, failures = sa.deliver(channel, alerts, [], {}, TIERS, 15, 1)
            self.assertEqual(len(failures), 1)
            self.assertEqual(pending[name], alerts[15:])
            with mock.patch.object(sa, "post_json", lambda url, payload, timeout: messages.append(json.dumps(payload))):
                self.assertEqual(sa.deliver(channel, [], [], pending, TIERS, 15, 1), ({}, []))
            self.assertEqual(len(messages), 4)
            for a in alerts:
                self.assertEqual(sum(a["link"] + '"' in msg or a["link"] + "|" in msg or
                                     a["link"] + ")" in msg for msg in messages), 1)


class Collection(unittest.TestCase):
    def test_rss_is_opt_in_and_drives_a_rule_without_a_score(self):
        xml = """<rss><channel><item><title>Acme Widget CVE-2026-1234</title>
        <pubDate>Mon, 01 Jun 2026 12:00:00 GMT</pubDate></item></channel></rss>"""
        rule = {"name": "warning", "tier": "watch", "when": {"all": [
            T("advisory_source", "==", "bulletin"), T("advised_at", "within_days", 3)]}}
        cfg = conf([rule])
        cfg["cfg"] = {"sources": {"bulletin": {"type": "rss", "url": "https://example.org/rss",
                       "products": [{"pattern": "Acme Widget", "vendor": "Acme", "product": "Widget"}]}}}
        with sa.clock_set(sa.parse_dt("2026-06-02")), mock.patch.dict(sa.SOURCES, {}, clear=True), \
                mock.patch.object(sa.feed_io, "read_feed", return_value=xml.encode()):
            rows, errors = sa.collect(cfg, 1, sa.parse_dt("2026-05-30"), False)
            self.assertFalse(errors)
            self.assertEqual([a["id"] for a in sa.apply_rules(sa.combine(rows), cfg)], [ID])

    def test_incomplete_euvd_poll_recovers_from_previous_success(self):
        cfg = {"cfg":{"sources":{"euvd":{"pause_seconds":0}}}, "products":[]}
        state = {"last_run": days_ago(28).isoformat()}
        with mock.patch.dict(sa.SOURCES, {"euvd": sa.src_euvd}, clear=True):
            with mock.patch.object(sa, "http_json", side_effect=OSError("down")), sa.clock_set(days_ago(27)):
                self.assertTrue(sa.collect(cfg, 1, days_ago(41), False, state)[1])
            with mock.patch.object(sa, "http_json", return_value={"items":[]}) as get, sa.clock_set(NOW):
                self.assertFalse(sa.collect(cfg, 1, days_ago(14), False, state)[1])
            self.assertIn("fromUpdatedDate=" + days_ago(28).date().isoformat(), str(get.call_args_list))

    def test_reviewed_labels_override_keywords_in_both_directions(self):
        labels = {"A": True, "B": False}
        self.assertTrue(bt.in_scope("A", False, labels))
        self.assertFalse(bt.in_scope("B", True, labels))
        self.assertTrue(bt.in_scope("C", True, labels))

    def test_empty_rss_envelope_is_reported(self):
        with self.assertRaisesRegex(ValueError, "item"):
            sa.advisory_facts("bulletin", {}, "<rss><channel/></rss>", NOW)

    def test_bad_php_record_preserves_readable_siblings(self):
        row = {"cve_id": ID, "updated_at": NOW.isoformat()}
        with mock.patch.object(sa, "http_json", return_value=[None, row]):
            with self.assertRaises(sa.PartialSourceError) as caught:
                sa.src_php_advisories({}, [], days_ago(2), 1)
        self.assertEqual([f["id"] for f in caught.exception.facts], [ID])

    def test_malformed_success_is_not_a_quiet_source(self):
        for fn in (sa.src_msrc, sa.src_circl_kev, sa.src_euvd, sa.src_php_advisories):
            with self.subTest(fn=fn.__name__), mock.patch.object(sa, "http_json", return_value={"message": "down"}):
                with self.assertRaises((ValueError, sa.PartialSourceError)):
                    fn({"pause_seconds": 0}, [{"euvd_vendor": "Acme"}], NOW, 1)

    def test_recovery_uses_last_success_and_judges_missed_disclosures(self):
        state = {"seen": {}, "flaws": {}, "listings": {}, "last_run": days_ago(25).isoformat()}
        cfg = {**conf([CRITICAL_NEW]), "cfg": {}}
        windows = {}
        def broken(*args):
            raise OSError("offline")
        def good(opts, products, cutoff, timeout):
            windows["good"] = cutoff
            return []
        def recovered(opts, products, cutoff, timeout):
            windows["retry"] = cutoff
            return [sa.fact("retry", ID, PAIR, published=days_ago(20), cvss=9.5)]
        with mock.patch.dict(sa.SOURCES, {"retry": broken, "good": good}, clear=True), sa.clock_set(days_ago(24)):
            sa.collect(cfg, 1, days_ago(38), False, state)
        state["last_run"] = days_ago(1).isoformat()
        with mock.patch.dict(sa.SOURCES, {"retry": recovered, "good": good}, clear=True), sa.clock_set(NOW):
            facts, errors = sa.collect(cfg, 1, days_ago(14), False, state)
            _, alerts = sa.judge(cfg, state, facts, days_ago(1), False)
        self.assertFalse(errors)
        self.assertLessEqual(windows["retry"], days_ago(25))
        self.assertEqual(windows["good"], days_ago(14))
        self.assertEqual([a["id"] for a in alerts], [ID])

    def test_stale_source_reports_problem_and_keeps_data(self):
        cfg = {**conf([CRITICAL_NEW]), "cfg": {"sources": {"feed": {"max_age_days": 5}}}}
        row = sa.fact("feed", ID, PAIR, published=days_ago(8))
        with mock.patch.dict(sa.SOURCES, {"feed": lambda *a: [row]}, clear=True):
            facts, errors = sa.collect(cfg, 1, days_ago(14), False, {})
        self.assertEqual(facts[0]["id"], ID)
        self.assertIn("stale", " ".join(errors))

    def test_advisory_preserves_identity_without_claiming_exploitation(self):
        data = """<rss><channel><item><title>Acme Widget advisory</title>
        <pubDate>Mon, 01 Jun 2026 12:00:00 GMT</pubDate>
        <description>CVE-2026-1234</description><link>https://example.org/advisory</link></item></channel></rss>"""
        opts = {"url": "https://example.org/rss", "products": [
            {"pattern": "Acme Widget", "vendor": "Acme", "product": "Widget"}]}
        row, = sa.advisory_facts("bulletin", opts, data, sa.parse_dt("2026-05-31"))
        self.assertEqual((row["id"], row["pairs"], row["exploited_sources"]), (ID, PAIR, []))
        self.assertEqual(row["link"], "https://example.org/advisory")
        with self.assertRaises(ValueError):
            sa.advisory_facts("bulletin", opts, "<html/>", NOW)
