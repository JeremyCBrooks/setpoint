"""Historical decisions and cross-product isolation, with local feed payloads."""
import json
import unittest
from pathlib import Path

import backtest as bt
import setpoint as sa
from project_layout import SCHEMAS
from .test_identity import A, B, URL, initial
from .test_rules import NOW, FIXTURES, days_ago


class IndependentEvidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(sa.clock_set(NOW))
        self.conf = sa.load_config(FIXTURES / 'stack.json')
        self.target = [('Microsoft', 'Windows')]
        self.other = [('Example', 'Component')]

    def test_new_disclosure_retains_its_own_date_title_and_link(self):
        old = sa.fact('first', A, self.other, 'Component', published=days_ago(21), cvss=7.8, link=URL)
        new = sa.fact('second', A, self.target, 'Platform', published=NOW, cvss=9.5, link=URL+'/app')
        hits = sa.judge(self.conf, initial(), [old,new], NOW, False)[1]
        self.assertEqual([(h['title'],h['link'],h['date']) for h in hits],
                         [('Platform',URL+'/app',NOW.isoformat())])

    def test_other_product_cannot_supply_a_rating_or_refresh_it(self):
        low = sa.fact('target', A, self.target, published=NOW, cvss=4)
        critical = sa.fact('other', A, self.other, published=NOW, cvss=9.7)
        self.assertEqual(sa.judge(self.conf,initial(),[low,critical],NOW,False)[1],[])
        state = initial()
        old = sa.fact('target', A, self.target, published=days_ago(90), cvss=9.1)
        sa.judge(self.conf,state,[old],days_ago(30),False)
        self.assertEqual(sa.judge(self.conf,state,[critical],NOW,False)[1],[])

    def test_report_about_another_product_does_not_activate_or_hide_this_one(self):
        notice = dict(sa.fact("research",A,self.other,"Component notice",link=URL),
                      advised_at=NOW,advisory_source="research")
        plain = sa.fact("vendor",A,self.target,"Windows",published=NOW,cvss=5,link=URL+"/app")
        cfg = {**self.conf,"rules":[{"name":"publication","tier":"patch_soon",
                                     "when":{"field":"advisory_source","op":"==","value":"research"}}]}
        for rows in ([notice,plain],[plain,notice]):
            self.assertEqual(sa.judge(cfg,initial(),rows,NOW,False)[1],[])
        own = {**notice,"pairs":self.target,"title":"Windows notice","link":URL+"/windows"}
        hits = sa.judge(cfg,initial(),[notice,plain,own],NOW,False)[1]
        self.assertEqual([(h["link"],h["title"]) for h in hits],[(URL+"/windows","Windows notice")])
        # An unrelated publication must not block a matched product's independent score.
        hits = sa.judge(self.conf,initial(),[notice,{**plain,"cvss":9.7}],NOW,False)[1]
        self.assertEqual([(h["title"],h["link"])for h in hits],[("Windows",URL+"/app")])

    def test_group_score_is_not_a_per_issue_measurement(self):
        opts = {'url':URL,'score_pattern':r'Score (\d+\.\d+)'}
        def scores(text):
            xml = f'<rss><channel><item><title>{A} and {B}</title><description>{text}</description><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>'
            return {r['id']:r['cvss'] for r in sa.advisory_facts('notice',opts,xml,days_ago(1))}
        self.assertEqual(scores('Score 9.8'), {A:None,B:None})
        self.assertEqual(scores(f'{A} and {B} Score 9.8'), {A:None,B:None})
        self.assertEqual(scores(f'{A} Score 9.8. {B} Score 4.3'), {A:9.8,B:4.3})

    def test_later_catalog_alias_suppresses_same_tier_but_preserves_escalation(self):
        alias = 'GHSA-p3m5-59mp-jv5r'
        first = sa.fact('repo',alias,self.target,published=days_ago(8),cvss=9.1)
        later = sa.euvd_fact({'aliases':A+'\n'+alias,'datePublished':days_ago(3).isoformat(),
            'baseScore':9.2,'enisaIdProduct':[{'product':{'name':'Windows','vendor':{'name':'Microsoft'}}}]})
        urgent = sa.fact('catalog',A,self.target,exploited_sources=['catalog'],exploited_at=NOW)
        hits = bt.replay_records([first,later,urgent],self.conf,days_ago(30),NOW)
        self.assertEqual([(i,h['tier'],h['when']) for i,h in hits],
                         [(A,'patch_soon',days_ago(8)),(A,'act_now',NOW)])
        ambiguous = sa.euvd_fact({'aliases':A+' '+B+' '+alias})
        self.assertNotIn(alias,ambiguous.get('aliases',[]))

    def test_split_notice_keeps_each_level_with_its_own_id(self):
        opts = {'type':'rss','url':URL,'issue_pattern':r'(?P<id>CVE-\d+-\d+) \((?P<severity>\w+)\)',
                'products':[{'pattern':'Update','vendor':'Microsoft','product':'Windows'}]}
        def parse(text):
            xml = f'<rss><channel><item><title>Update</title><description>{text}</description><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>'
            return sa.advisory_facts('notice',opts,xml,days_ago(1))
        rows = parse(f'{A} (low) - revised {B} (critical)')
        self.assertEqual([(a["id"],a["tier"]) for a in sa.judge(self.conf,initial(),rows,NOW,False)[1]],
                         [(B,'patch_soon')])
        with self.assertRaisesRegex(ValueError,"issue_pattern"):
            parse(f'Unexpected format for {A}')
        with self.assertRaisesRegex(sa.ConfigError,'issue_pattern'):
            sa.check_settings({'sources':{'news':{**opts,'issue_pattern':'.+'}}})

    def test_product_switch_controls_collection_and_a_shared_dependency_needs_a_release(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            (folder/'feeds').mkdir()
            (folder/'feeds'/'notice.json').write_text(json.dumps({
                'type':'rss','url':URL,'for_products':['Node.js'],'poll_minutes':20}))
            path = folder/'stack.json'
            path.write_text(json.dumps({'sources_dir':'feeds','rules_path':str(FIXTURES/'rules.json'),
                'products_path':str(FIXTURES/'products.json'),'include_default_sources':False}))
            self.assertNotIn('notice',sa.poll_plan(sa.load_config(path,run=['Windows']),days_ago(1),
                                                   True,{'coverage':{}})[1])
            conf = sa.load_config(path,run=['Node.js'])
            self.assertIn('notice',sa.poll_plan(conf,days_ago(1),True,{'coverage':{}})[1])
            shared = sa.fact('notice',A,[('Google','Brotli')],exploited_at=NOW,exploited_sources=['catalog'])
            self.assertFalse(sa.judge(conf,initial(),[shared],NOW,False)[1])
            runtime = sa.fact('notice',A,[('nodejs','Node')],published=NOW,severity='high')
            self.assertEqual(sa.judge(conf,initial(),[shared,runtime],NOW,False)[1][0]['stack'],['Node.js'])

    def test_repository_package_scope_beats_generic_label(self):
        conf = sa.load_config(FIXTURES/'stack.json',run=['Astro'])
        def hits(package):
            row = {'cve_id':A,'published_at':NOW.isoformat(),'severity':'critical',
                   'vulnerabilities':[{'package':{'name':package}}]}
            repo = sa.php_facts([row],days_ago(1),('withastro','astro'),'astro_advisories')
            database = sa.fact('db',A,[('withastro','astro')],published=NOW,cvss=9.2)
            return [a['id'] for a in sa.judge(conf,initial(),repo+[database],NOW,False)[1]]
        self.assertEqual(hits('@astrojs/node'),[])
        self.assertEqual(hits('astro'),[A])

    def test_subscription_and_identity_settings_in_source_schema(self):
        folder = SCHEMAS
        props = json.loads((folder/'source.schema.json').read_text())['properties']
        for field in ('for_products','alias_pattern','issue_pattern','title_pattern'):
            self.assertIn(field,props)

    def test_non_release_posts_do_not_trigger_article_reads(self):
        opts = {'type':'rss','url':URL,'title_pattern':'security release','_name':'notices',
                'article_selector':'main'}
        posts = f'<rss><channel><item><title>Commentary</title><link>{URL}/a</link><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>'
        pages = []
        def fetch(url,timeout):
            pages.append(url)
            return posts.encode()
        self.assertEqual(sa.src_advisory(opts,[],days_ago(1),1,fetch),[])
        self.assertEqual(pages,[URL])
        with self.assertRaisesRegex(sa.ConfigError,'title_pattern'):
            sa.check_settings({'sources':{'news':{k:v for k,v in {**opts,'title_pattern':'('}.items() if k!='_name'}}})

    def test_new_catalog_cannot_refresh_an_unrelated_old_score(self):
        state = initial()
        old = sa.fact("one",A,self.target,published=days_ago(60))
        newer = sa.fact("two",A,self.target,published=days_ago(60),cvss=9.5)
        sa.judge(self.conf,state,[old],days_ago(30),False)
        self.assertEqual(sa.judge(self.conf,state,[newer],NOW,False)[1],[])

    def test_backtest_replays_related_identities_together(self):
        alias = 'GHSA-p3m5-59mp-jv5r'
        first = sa.fact('repo',alias,self.target,published=days_ago(8),cvss=9.1)
        later = dict(sa.fact('db',A,self.target,published=NOW,cvss=9.2),aliases=[alias])
        sent = bt.replay_findings(sa.combine([first,later]),self.conf,days_ago(30),NOW)
        self.assertEqual([(k,a['when']) for k,group in sent.items() for a in group],[(A,days_ago(8))])


class ProjectReleases(unittest.TestCase):
    """Replay compact vendor ratings through the same readers, judge and escalation memory."""

    def test_release_dates_controls_and_escalations(self):
        cfg = sa.load_config(FIXTURES / 'cross_stack_settings.json')
        sample = sa.read_object(FIXTURES / 'cross_stack.json')
        start, end = (sa.parse_dt(sample[k]) for k in ('start','end'))
        sources = cfg['cfg']['sources']
        rows = []
        with sa.clock_set(end):
            for name, data in sample['repositories'].items():
                opts = sa.reader_options(name,sources[name])
                rows.extend(sa.php_facts(data,start,sa.php_labels(opts),name))
            for release in sample['releases']:
                name = release['source']
                title, template = {
                    'node_releases': ('Security Releases','({}) - ({})'),
                    'django_releases': ('Django security releases issued','{}: This issue has severity "{}".')
                }[name]
                text = ' '.join(template.format(*issue) for issue in release['issues'])
                rss = (f'<rss><channel><item><title>{title}</title><description>{text}</description>'
                       f'<pubDate>{release["date"]}</pubDate></item></channel></rss>')
                rows.extend(sa.advisory_facts(name,sources[name],rss,start))
            rows.extend(sa.euvd_fact(record) for record in sample['database'])
            rows.extend(sa.cisa_facts({**sources['cisa'],'_name':'cisa'},sample['catalog'],start))
        sent = bt.replay_findings(sa.combine(rows),cfg,start,end)
        expected = set()
        for vid,product,date,level,selected in sample['cases']:
            if selected and level in ('high','critical'):
                expected.add(vid)
                target = 'React / Next.js' if product=='Next.js' else product
                with self.subTest(vid=vid):
                    first = sent.get(vid,[{}])[0]
                    self.assertEqual(first.get('tier'),'patch_soon')
                    self.assertEqual(first['when'].date().isoformat(),date)
                    self.assertEqual(first['products'],[target])
        self.assertEqual(len(expected),68)
        self.assertEqual(set(sent),expected)
        dates = {entry['cveID']:entry['dateAdded'] for entry in sample['catalog']}
        for vid,hits in sent.items():
            tiers = ['patch_soon','act_now'] if vid in dates else ['patch_soon']
            self.assertEqual([h['tier'] for h in hits],tiers,vid)
            if vid in dates:
                self.assertEqual(hits[-1]['when'].date().isoformat(),dates[vid])
