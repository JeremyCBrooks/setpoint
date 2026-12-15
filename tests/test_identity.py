"""Issue identity. All inputs are local samples."""
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

import backtest as bt
import setpoint as sa
from .test_rules import NOW, T, conf, days_ago

A, B = "CVE-2026-1111", "CVE-2026-2222"
URL = "https://vendor.example/news/item"
RULES = [{"name":"notice", "tier":"patch_soon", "when":T("advised_at","within_days",14)},
         {"name":"urgent", "tier":"act_now", "when":T("exploited","==",True)}]


SCORE_CHANGE = [{"name": "critical revision", "tier": "patch_soon", "when": {"all": [
    T("cvss", ">=", 9), T("cvss_changed_at", "within_days", 14)]}}]


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


def feed(link=URL, ids="", source="bulletin", guid=""):
    opts = {"url":"https://example.org/feed","issue_links":True,"id_pattern":r"VND-\d+",
            "products":[{"pattern":"Widget","vendor":"Acme","product":"Widget"}]}
    xml = f"""<rss><channel><item><title>Widget report {ids}</title><guid>{guid}</guid>
        <link>{link}</link><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>"""
    return sa.advisory_facts(source,opts,xml,days_ago(2))


def initial():
    return {"seen":{}, "pending":{}, "flaws":{}, "listings":{}}


class Identity(unittest.TestCase):
    def setUp(self):
        self.cfg = {**conf(RULES),"cfg":{}}
        self.state = initial()

    def judge(self, rows):
        _, alerts = sa.judge(self.cfg, self.state, rows, NOW, False)
        for a in alerts:
            self.state["seen"][sa.alert_key(a)] = NOW.isoformat()
        return [(a["id"],a["tier"]) for a in alerts]

    def test_score_increase_survives_linking_a_repository_advisory_to_an_existing_cve(self):
        self.cfg["rules"] = SCORE_CHANGE
        report = {"ghsa_id": "GHSA-p3m5-59mp-jv5r", "cvss": {"score": 4.1}}
        pair = ("Acme", "Widget")
        previous = sa.php_facts([report], days_ago(1), pair, "repo")
        unrelated = sa.fact("catalog", A, [("Example", "Component")], cvss=9.9)
        self.assertEqual(self.judge(previous + [unrelated]), [])
        report.update(cve_id=A, cvss={"score": 9.5})
        with sa.clock_set(NOW + timedelta(days=1)):
            revised = sa.php_facts([report], NOW, pair, "repo")
            self.assertEqual(self.judge(revised), [(A, "patch_soon")])

    def test_linking_ids_does_not_refresh_an_unchanged_score_for_the_same_product(self):
        self.cfg["rules"] = SCORE_CHANGE
        pair = [("Acme", "Widget")]
        original = sa.fact("repo", "GHSA-p3m5-59mp-jv5r", pair, cvss=9.5)
        other = sa.fact("repo", A, pair, cvss=4.1)
        self.assertEqual(self.judge([original, other]), [])
        linked = {**original, "id": A, "aliases": [original["id"]]}
        self.assertEqual(self.judge([linked]), [])

    def test_linked_equal_scores_keep_the_recent_revision_under_either_id(self):
        alias = "GHSA-p3m5-59mp-jv5r"
        pair = [("Acme", "Widget")]
        for changed, steady in ((alias, A), (A, alias)):
            with self.subTest(changed=changed):
                state = initial()
                cfg = {**conf(SCORE_CHANGE, products=[]), "cfg": {"sources": {"repo": {"type": "github_advisories"}}}}
                low = sa.fact("repo", changed, pair, cvss=4.1)
                high = sa.fact("repo", steady, pair, cvss=9.5)
                linked = {**high, "id": A, "aliases": [alias]}
                for day, rows in enumerate(([low, high], [{**low, "cvss": 9.5}], [linked])):
                    when = NOW + timedelta(days=day)
                    with sa.clock_set(when):
                        sa.judge(cfg, state, rows, when, day == 0, track_selection=True)
                    state["last_run"] = when.isoformat()
                cfg["products"] = self.cfg["products"]
                with sa.clock_set(NOW + timedelta(days=3)):
                    _, alerts = sa.judge(cfg, state, [], when, False, track_selection=True)
                self.assertEqual([(a["id"], a["tier"]) for a in alerts], [(A, "patch_soon")])

    def test_cross_feed_repost_then_cve_then_escalation(self):
        first = self.judge(feed("https://VENDOR.example/news/item/?utm_medium=email")+feed(source="other"))
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0][1], "patch_soon")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"state.json"
            sa.save_state(path, self.state)
            self.state = sa.load_state(path)
        self.assertEqual(self.judge(feed(URL+"?fbclid=xyz", A)), [])
        proof = sa.fact("catalog", A, [("Acme","Widget")], exploited_sources=["catalog"], exploited_at=NOW)
        self.assertEqual(self.judge([proof]), [(A,"act_now")])
        self.assertFalse(self.judge(feed()+[proof]))

    def test_distinct_queries_and_multi_issue_bulletins_cannot_silence_a_cve(self):
        self.assertEqual(len(self.judge(feed(URL+"?id=1")+feed(URL+"?id=2"))),2)
        grouped = feed(URL+"?id=1", A+" "+B, guid="VND-101")
        self.assertEqual(set(self.judge(grouped)),{(A,"patch_soon"),(B,"patch_soon")})

    def test_vendor_key_and_link_then_single_cve_in_a_different_feed(self):
        self.assertEqual(self.judge(feed(guid="VND-100")), [("VND-100","patch_soon")])
        self.assertEqual(self.judge(feed(URL, A, "news")), [])
        self.assertFalse(self.judge(feed(guid="VND-100")))
        self.assertEqual(self.judge(feed(URL, B, "other")), [(B,"patch_soon")])

    def test_original_history_never_backdates_a_cve_during_migration(self):
        import alert_history
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"history.db"
            for stamp, batch in [(NOW,feed()), (NOW+timedelta(hours=1),feed(URL,A,"second"))]:
                with sa.clock_set(stamp):
                    found, alerts = sa.judge(self.cfg,self.state,batch,stamp,False)
                    for a in alerts:
                        self.state["seen"][sa.alert_key(a)] = stamp.isoformat()
                    alert_history.record(path,self.state,found, lambda f: [],alerts,[],stamp.isoformat())
            saved = list(alert_history.observations(path))
            self.assertEqual(len(saved),2)
            self.assertNotEqual(saved[0]["id"],A)
            self.assertEqual(saved[1]["id"],A)
            self.cfg["cfg"]["sources"] = {name: {"type": "rss", "url": URL} for name in ("bulletin", "second")}
            replayed = bt.replay_observed(path,self.cfg)
            self.assertEqual(list(replayed),[A])
            self.assertEqual([a["when"] for a in replayed[A]],[NOW])

    def test_unusable_link_is_not_an_issue(self):
        for url in ["https://example.org/feed","https://news.example/","http://example.org/x","https://user:pass@host/news"]:
            self.assertEqual(feed(url), [])

    def test_backtest_does_not_repeat_when_the_issue_acquires_a_cve(self):
        older = feed()
        for r in older:
            r["advised_at"] = r["updated"] = days_ago(2)
        sent = bt.with_advisories({}, {}, older + feed(URL, A), self.cfg, days_ago(10), NOW)
        self.assertEqual(list(sent), [A])
        self.assertEqual([a["when"] for a in sent[A]], [days_ago(2)])


GADGET = {"name": "Gadget", "match": T("product", "matches", "gadget")}


class EarlierBulletins(unittest.TestCase):
    """A later bulletin from the same source must not erase an earlier one it never contradicted."""

    def setUp(self):
        base = conf(RULES)
        self.cfg = {**base, "products": base["products"] + [GADGET], "cfg": {}}
        self.state = initial()

    def bulletin(self, path, title, when, source="bulletin"):
        opts = {"url": "https://example.org/feed",
                "products": [{"pattern": "Widget", "vendor": "Acme", "product": "Widget"},
                             {"pattern": "Gadget", "vendor": "Acme", "product": "Gadget"}]}
        xml = f"""<rss><channel><item><title>{title} {A}</title>
            <link>https://vendor.example/{path}</link><pubDate>{when.isoformat()}</pubDate></item></channel></rss>"""
        with sa.clock_set(when):
            return sa.advisory_facts(source, opts, xml, when - timedelta(days=1))

    def read(self, rows, when):
        with sa.clock_set(when):
            return sa.judge(self.cfg, self.state, rows, when, False)[1]

    def exploited_now(self):
        proof = sa.fact("catalog", A, [], exploited_sources=["catalog"], exploited_at=NOW)
        return [(a["tier"], sorted(a["stack"])) for a in self.read([proof], NOW)]

    def test_second_bulletin_at_another_address_keeps_the_first_products(self):
        self.read(self.bulletin("one", "Widget flaw", days_ago(20)), days_ago(20))
        self.read(self.bulletin("two", "Gadget flaw", days_ago(1)), days_ago(1))
        self.assertEqual(self.exploited_now(), [("act_now", ["Gadget", "Widget"])])

    def test_bulletin_remembered_before_this_rule_existed_follows_it_too(self):
        self.read(self.bulletin("one", "Widget flaw", days_ago(20)), days_ago(20))
        for row in self.state["evidence"][A]:
            self.assertTrue(row.pop("document_scoped"))
        self.read(self.bulletin("two", "Gadget flaw", days_ago(2)), days_ago(2))
        self.assertEqual(sorted(r["link"].rsplit("/", 1)[1] for r in self.state["evidence"][A]), ["one", "two"])
        self.read(self.bulletin("one", "Correction: Gadget flaw", days_ago(1)), days_ago(1))
        self.assertEqual(self.exploited_now(), [("act_now", ["Gadget"])])

    def test_revision_at_the_same_address_replaces_what_it_said_before(self):
        self.read(self.bulletin("one", "Widget flaw", days_ago(20)), days_ago(20))
        self.read(self.bulletin("one", "Correction: Gadget flaw", days_ago(1)), days_ago(1))
        self.assertEqual(self.exploited_now(), [("act_now", ["Gadget"])])

    def test_bulletin_naming_no_product_does_not_borrow_another_bulletins_products(self):
        self.read(self.bulletin("one", "Widget flaw", days_ago(20)), days_ago(20))
        self.read(self.bulletin("two", "Roundup of the week", days_ago(1)), days_ago(1))
        stored = {r["link"].rsplit("/", 1)[1]: [list(p) for p in r["pairs"]] for r in self.state["evidence"][A]}
        self.assertEqual(stored, {"one": [["Acme", "Widget"]], "two": []})
        self.assertEqual(self.exploited_now(), [("act_now", ["Widget"])])

    def test_structured_source_still_keeps_only_its_latest_answer(self):
        def record(product, path):
            return [sa.fact("catalog", A, [("Acme", product)], published=days_ago(20),
                            link="https://vendor.example/" + path)]
        self.read(record("Widget", "one"), days_ago(20))
        self.read(record("Gadget", "two"), days_ago(1))
        self.assertEqual(self.exploited_now(), [("act_now", ["Gadget"])])

    def test_replay_agrees_with_the_live_run(self):
        rows = (self.bulletin("one", "Widget flaw", days_ago(20)) + self.bulletin("two", "Gadget flaw", days_ago(1))
                + [sa.fact("catalog", A, [], exploited_sources=["catalog"], exploited_at=NOW)])
        urgent = [sorted(a["products"]) for _, a in bt.replay_records(rows, self.cfg, days_ago(30), NOW)
                  if a["tier"] == "act_now"]
        self.assertEqual(urgent, [["Gadget", "Widget"]])
