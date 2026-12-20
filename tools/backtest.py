#!/usr/bin/env python3
"""Evaluate alert rules against live comparison feeds, local history or offline benchmarks.

Usage:  python tools/backtest.py --help
        python tools/backtest.py [comparison.json] [--refresh | --legacy-cache] [--with-advisories]
        python tools/backtest.py [comparison.json] --observed
        python tools/backtest.py benchmark.json [--exclude-source=NAME ...]

  -h, --help             show this text and exit
  (no arguments)         use backtests/backtest.json and write the comparison report.
                         Reports read comparison feeds live and fetch source data
                         if no cache exists.
  --refresh              fetch source data again, replacing the cache on success (many requests)
  --legacy-cache         require an existing compatible cache and allow vendor-scoped data.
                         Comparison feeds are still read live. Cannot combine with --refresh.
  --with-advisories      add a supplementary replay that reads enabled advisory feeds live
  --observed             replay local history offline under current rules. Use alone with
                         an optional comparison definition.
  --exclude-source=NAME  omit one input from an offline cohort. Repeat for multiple inputs.

Offline benchmarks print results without fetching, writing reports or changing state.
  backtests/early-warning.json         warning dates and vendor disclosures
  backtests/critical-kev.json          development cases
  backtests/critical-kev-holdout.json  reserved cases
  backtests/outside-cisa.json          EU cases absent from the sampled CISA catalog

Paths inside a definition resolve relative to its folder. Offline definitions specify
mode, stack_path and sample_path. Optional run overrides product selection.
Use mode "cohort" with a title or "regression" with disclosures_path.
Regression definitions take no flags. Invalid combinations exit with status 2.

The comparison report replays the window from an empty state on its first day. For
every flaw an advisory service warned about it reports:
  - whether the products + rules would have raised an alert, and when,
  - how that compares with the advisory's date,
  - for every miss, why (never collected / no product matched / matched but no rule fired).
All judging is done by setpoint's own engine (assess); nothing about rules is re-implemented here.
Source data is cached (see "cache" in the config); pass --refresh to fetch again. The report goes to
the file named by "report" in the config; its folder is created when missing.
"""
import hashlib
import json
import pickle
import re
import statistics
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import alert_history
from config_keys import check_keys
from evidence_store import record_key
import issue_identity
import project_layout
import setpoint as sa
from advisory_feed import feed_date, advisory_entries, strip_tags


def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (setpoint backtest)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


# ---------- advisory dates ----------

def lag_days(advised, fired):
    """Whole days from the advisory to our alert, both taken as UTC calendar dates. Negative = we were first."""
    return (fired.astimezone(timezone.utc).date() - advised.astimezone(timezone.utc).date()).days


# ---------- advisory readers: each returns [(date, title, text_near_cve, cve)] ----------

def read_cisa_kev(feed, cutoff):
    out = []
    for v in json.loads(fetch(feed["url"]))["vulnerabilities"]:
        d = sa.parse_dt(v["dateAdded"])
        if d and d >= cutoff:
            label = f"{v['vendorProject']} {v['product']}: {v['vulnerabilityName']}"
            out.append((d, label, label, v["cveID"].upper()))
    return out


def read_rss(feed, cutoff):
    return [(date, title, near, cve) for date, title, near, cve, _ in
            advisory_entries(fetch(feed["url"]), feed, cutoff)]


def read_certfr_json(feed, cutoff):
    """French national CERT alerts: a JSON index plus one JSON document per alert, with revision history."""
    base = re.match(r"https?://[^/]+", feed["url"]).group(0)
    out = []
    for entry in json.loads(fetch(feed["url"])):
        if (sa.parse_dt(entry.get("last_revision_date")) or cutoff) < cutoff:
            continue
        doc = json.loads(fetch(base + entry["json_url"]))
        revs = sorted((sa.parse_dt(r.get("revision_date")), r.get("description") or "") for r in doc.get("revisions", [])
                      if sa.parse_dt(r.get("revision_date")))
        if not revs:
            continue
        systems = " ".join(sorted({f"{(s.get('product', {}).get('vendor') or {}).get('name', '')} "
                                   f"{s.get('product', {}).get('name', '')}" for s in doc.get("affected_systems", [])}))
        for c in doc.get("cves", []):
            cve = (c.get("name") or "").upper()
            # a CVE added in a later revision is dated by that revision, not by the alert's first version
            when = next((d for d, desc in revs[1:] if cve.lower() in desc.lower()), revs[0][0])
            if cve and when >= cutoff:
                out.append((when, doc.get("title", ""), f"{doc.get('title', '')} {systems}", cve))
    return out


def read_certeu_html(feed, cutoff):
    """CERT-EU advisories: yearly listing pages, then each advisory page for its CVE IDs."""
    base = re.match(r"https?://[^/]+", feed["url"]).group(0)
    out = []
    for year in range(cutoff.year, datetime.now(timezone.utc).year + 1):
        page = fetch(feed["url"].replace("{year}", str(year)))
        for link, title, date_text in re.findall(
                r'href="(/publications/security-advisories/\d{4}-\d+/?)"[^>]*>\s*<h3[^>]*>(.*?)</h3>\s*<div[^>]*>(.*?)</div>', page, re.S):
            try:
                when = datetime.strptime(re.sub(r"\s+[A-Z]{2,5}$", "", strip_tags(date_text)),
                                         "%A, %B %d, %Y %I:%M:%S %p").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if when < cutoff:
                continue
            body = strip_tags(fetch(base + link))
            title = strip_tags(title)
            for c in sorted({x.upper() for x in sa.CVE_RE.findall(body)}):
                out.append((when, title, title, c))
    return out


READERS = {"rss": read_rss, "cisa_kev": read_cisa_kev, "certfr_json": read_certfr_json, "certeu_html": read_certeu_html}


# ---------- replaying history with the real engine ----------

def observation_events(row, available_from=None, recorded=False, *, revision=False):
    """Reconstruct source-specific events without assigning later evidence to another source's date."""
    published = row.get("published")
    disclosed = published or row.get("advised_at") or row.get("updated")
    since = sa._since(row)
    floors = available_from or {}
    # Preserve the claimed date. A backfilled catalog can only *arrive* on or after its launch.
    sources = row.get("sources", [])
    if row.get("listing_complete") and len(since) == 1:
        sources = list(sources) + list(since)
    def arrives(date, keys):
        if recorded and not row.get("observed_at") and row.get("listing_complete") and row.get("exploited_at"):
            date = max(date, row["exploited_at"])
        return max([date] + [floors[k] for k in keys if k in floors])
    if row.get("ssvc_provider") and row.get("updated"):
        yield arrives(max(row.get("observed_at") or row["updated"],row["updated"]),sources),row
        return
    if row.get("observed_at") or revision:
        yield arrives(row.get("observed_at") or row["updated"], sources), row
        return
    arrivals = {k: arrives(d, [*sources, k]) for k, d in since.items() if d}
    dates = set(arrivals.values())
    if disclosed:
        dates.add(arrives(disclosed, sources))
    # An undated record cannot establish a historical alert time.
    for when in sorted(dates):
        known = {k: d for k, d in since.items() if d and arrivals[k] <= when}
        snapshot = {**row, "exploited_since": known, "exploited_sources": sorted(known),
                    "exploited_at": max(known.values(), default=None),
                    "exploited_first_at": min(known.values(), default=None),
                    "ransomware": bool(known) and row["ransomware"]}
        if published and published > when:
            snapshot.update({k: None for k in sa.ASSESSMENT_FIELDS})
            snapshot.update(published=None, publicly_disclosed=False, epss=None)
        if row.get("updated") and row["updated"] > when:
            snapshot["updated"] = None
        yield when, snapshot


def group_for_replay(facts):
    """Keep withdrawals on the timeline without merging them into issue facts."""
    findings = sa.combine(facts)
    for row in facts:
        if row.get("retract_document") and row["id"] in findings:
            findings[row["id"]]["records"].append(row)
    return findings


def replay_findings(findings, conf, start, end):
    """Keep linked identifiers on one timeline without replaying the entire cache as one issue."""
    related = set()
    for vid, finding in findings.items():
        for row in finding["records"]:
            if row.get("aliases") or row.get("issue_link"):
                related.update([vid, *row.get("aliases", [])])
                if row.get("issue_link"):
                    related.add(row["issue_link"])
    sent, together = {}, []
    for vid, finding in findings.items():
        if vid in related:
            together.extend(finding["records"])
        else:
            hits = alerts_over_time(finding,conf,start,end)
            if hits:
                sent[vid] = hits
    for vid, hit in replay_records(together, conf, start, end):
        sent.setdefault(vid, []).append(hit)
    return sent


def alerts_over_time(finding, conf, start, end=None):
    return [alert for _, alert in replay_records(finding.get("records", [finding]), conf, start, end)]


def replay_records(records, conf, start, end=None):
    """Replay source observations through the live observation, rule and deduplication logic."""
    events = {}
    floors = {k: sa.parse_dt(v) for k, v in conf.get("cfg", {}).get("available_from", {}).items()}
    sources = conf.get("cfg", {}).get("sources", {})
    # A later revision can share the original publication date. Where
    # successive revisions are available, use their own release times unless
    # an actual observation supplies the timeline.
    records = list(records)
    revisions_by_document = {}
    for row in records:
        if row.get("document_scoped") and row.get("updated"):
            key = (row["id"], record_key(row))
            revisions_by_document.setdefault(key, set()).add(row["updated"])
    latest = {}
    for index, row in enumerate(records):
        key = (row["id"], record_key(row)) if row.get("document_scoped") else None
        revision = bool(key and row.get("updated") and len(revisions_by_document[key]) > 1)
        recorded = any(sources.get(k,{}).get("replay_from_recorded") for k in row.get("sources",[]))
        for when, observation in observation_events(row, floors, recorded, revision=revision):
            if end is None or when <= end:
                if key:
                    # Only the latest revision belongs in the starting snapshot.
                    slot = (max(start, when), key)
                    latest[slot] = max(when, latest.get(slot, when))
                events.setdefault(max(start, when), {})[index] = (when, key, observation)
    state = {"seen": {}, "flaws": {}, "listings": {}}
    sent, available = [], {}
    for when in sorted(events):
        touched, revisions = {}, []
        for index, (arrival, key, row) in events[when].items():
            # The evidence store retains individual documents. Re-submitting
            # superseded revisions would revive product claims they withdrew.
            if key:
                if arrival == latest[when, key]:
                    revisions.append(row)
                continue
            group = available.setdefault(row["id"], {})
            group[index] = row
            touched[row["id"]] = group
        with sa.clock_set(when):
            _, alerts = sa.judge(conf, state, [r for group in touched.values() for r in group.values()] + revisions,
                                 when, when == start)
        if when == start:
            alerts = sa.first_run_policy(alerts, conf["tiers"], state, when.isoformat())
        for alert in alerts:
            state["seen"][f"{alert['tier']}|{alert['id']}"] = when.isoformat()
            sent.append((alert["id"], {"when": when, "rule": alert["rules"][0], "tier": alert["tier"],
                                      "product": alert["stack"][0], "products": alert["stack"]}))
    # Resolve names for display only after all decisions. Later evidence cannot move an alert earlier.
    return [(issue_identity.resolve(state.get("aliases", {}), vid), a) for vid, a in sent]


def first_alert(finding, conf, start):
    """The first alert of any tier, or None."""
    return next(iter(alerts_over_time(finding, conf, start)), None)


def alert_to_compare(alerts, tier, tiers):
    """Which of a flaw's alerts an advisory should be measured against. With no tier named, the first alert.
    With a tier named (say, the 'act now' tier for an exploitation catalog), the first alert at least that
    urgent: an earlier, lesser alert does not count as having flagged the exploitation."""
    if tier is None:
        return alerts[0] if alerts else None
    return next((a for a in alerts if tiers[a["tier"]]["rank"] <= tiers[tier]["rank"]), None)


def hold_out(facts, names):
    """Pretend the named catalogs did not exist. A record that is purely an exploitation listing from hidden
    catalogs is dropped whole, so its product names, title and scores cannot leak into the result. A record
    with other content keeps that content and loses only the hidden catalogs' evidence."""
    if not names:
        return facts
    kept = []
    for f in facts:
        left = [x for x in f["exploited_sources"] if x not in names]
        if left == f["exploited_sources"]:
            kept.append(f)
            continue
        if not left and not f.get("published"):
            continue
        since = {k: v for k, v in sa._since(f).items() if k not in names}
        kept.append({**f, "exploited_sources": left, "exploited_since": since,
                     "exploited_at": max(since.values(), default=None),
                     "exploited_first_at": min(since.values(), default=None),
                     "ransomware": f["ransomware"] and bool(left)})
    return kept


# ---------- source data: fetch and cache ----------

class IncompleteFetch(Exception):
    pass


def fetch_sources(conf, overrides, cutoff, quiet=False):
    """Fetch every source with the back test's overrides. Returns (facts, names of sources that failed
    outright, messages from sources that failed in part)."""
    say = (lambda *a: None) if quiet else print
    readers = sa.structured_readers(conf["cfg"])
    facts, failed, partial = [], {}, {}
    settings = {name:sa.reader_options(name,{**conf["cfg"].get("sources", {}).get(name, {}),
                                             **overrides.get(name, {})}) for name in readers}
    for group in sa.collection_stages(settings,readers,facts):
        rows, errors, problems = sa.gather(settings.get,conf["products"],cutoff,
                                          conf["cfg"].get("timeout_seconds",60),say,readers=group)
        facts.extend(rows)
        failed.update(errors)
        partial.update(problems)
    return facts, sorted(failed), [f"{name}: {msg}" for name, msg in sorted(partial.items())]


def check_complete(failed):
    if failed:
        raise IncompleteFetch(f"source(s) returned nothing: {', '.join(failed)}. The fetch was not kept; "
                              f"a report built without them would be wrong. Try --refresh again.")


def cache_covers(have, need, now=None):
    """May cached data described by `have` be used for a run that needs `need`? Returns (ok, reason)."""
    if not isinstance(have, dict) or not {"vendors","overrides","days"} <= have.keys():
        return False, "the cache was made before coverage was recorded; run with --refresh"
    fetched = sa.parse_dt(have.get("fetched_at"))
    now = now or sa.clock()
    if not fetched or fetched > now:
        return False, "the fetch timestamp is missing, invalid or in the future"
    if need.get("max_age_days") is not None:
        age = (now - fetched).total_seconds() / 86400
        if age > need["max_age_days"]:
            return False, (f"it is {age:.0f} days old; advisories are read live, so comparing them with old "
                           f"source data would show misses that are not real")
    absent = sorted(set(need["vendors"]) & set(have.get("missing_vendors", [])))
    if absent:
        return False, f"the EU database returned nothing for: {', '.join(absent)} when it was fetched"
    if need["days"] > have["days"]:
        return False, f"it covers {have['days']} days but this run needs {need['days']} days"
    missing = sorted(set(need["vendors"]) - set(have["vendors"]))
    if missing:
        return False, f"it has no EU-database data for: {', '.join(missing)}"
    if need.get("reader_digest") != have.get("reader_digest"):
        return False, "structured source settings have changed"
    if need["overrides"] != have["overrides"]:
        return False, "it was fetched with different source overrides"
    return True, ""


class CacheReader(pickle.Unpickler):
    """Legacy snapshots contain only data plus these three date types."""
    def find_class(self, module, name):
        if module == "datetime" and name in ("datetime", "timezone", "timedelta"):
            return {"datetime": datetime, "timezone": timezone, "timedelta": timedelta}[name]
        raise pickle.UnpicklingError("unsupported object in source cache")


def load_or_fetch(conf, bt, cache, cutoff, refresh, legacy=False):
    need = {"days": bt.get("days", 90), "vendors": [],
            "overrides": bt.get("source_overrides", {}), "max_age_days": bt.get("max_cache_age_days", 2)}
    if not isinstance(need["overrides"], dict):
        raise sa.ConfigError("source_overrides must be an object")
    readers = sa.structured_readers(conf["cfg"])
    options = conf["cfg"].get("sources", {})
    for name, patch in need["overrides"].items():
        if name not in readers or not isinstance(patch,dict) or "type" in patch:
            raise sa.ConfigError(f"Invalid source_overrides entry for {name}")
        sa.check_settings({"sources": {name: {**options.get(name,{}), **patch}}})
    settings = {k:sa.reader_options(k,options.get(k,{})) for k in readers}
    need["reader_digest"] = hashlib.sha256(json.dumps(settings,sort_keys=True).encode()).hexdigest()
    if legacy and not cache.is_file():
        raise IncompleteFetch("No existing legacy cache. No requests were made.")
    if cache.exists() and not refresh:
        try:
            with cache.open("rb") as fh:
                stored = CacheReader(fh).load()
        except (pickle.UnpicklingError, ValueError, EOFError, TypeError, OverflowError, OSError) as e:
            raise IncompleteFetch(f"Source cache unreadable ({type(e).__name__}). Use --refresh.") from e
        if not isinstance(stored, dict) or not isinstance(stored.get("facts"), list):
            raise IncompleteFetch("Missing source records in cache. Use --refresh.")
        meta = stored.get("meta")
        if isinstance(meta, dict) and not meta.get("global_updates"):
            if not legacy:
                raise IncompleteFetch("Old vendor-scoped source cache. Use --legacy-cache for a limited estimate "
                                      "or --refresh to obtain unfiltered data.")
            need.pop("reader_digest",None)  # historic snapshots predate the settings fingerprint
            need["vendors"] = sa.euvd_vendors(conf["products"])
            # Allow the previous acquisition parameters only for explicitly requested old snapshots.
            overrides = {k: dict(v) for k, v in meta.get("overrides", {}).items()}
            overrides.get("euvd", {}).pop("fetch_min_cvss", None)
            if overrides == need["overrides"]:
                need["overrides"] = meta["overrides"]
        ok, why = cache_covers(meta, need)
        if not ok:
            raise IncompleteFetch(f"The cached source data cannot be used: {why}. Run again with --refresh.")
        print(f"Using source data fetched {meta['fetched_at'][:16]} UTC ({len(stored['facts'])} records).")
        return stored["facts"], meta
    facts, failed, partial = fetch_sources(conf, need["overrides"], cutoff)
    check_complete(failed)
    meta = {**need, "global_updates": True, "fetched_at": sa.clock().isoformat(), "partial": partial}
    if not partial:
        tmp = cache.with_name(cache.name + ".tmp")
        tmp.write_bytes(pickle.dumps({"meta": meta, "facts": facts}))
        tmp.replace(cache)
    return facts, meta


# ---------- report ----------

def caveats(bt):
    """Lines for the top of the report: what this run left out, and anything its settings say a reader must know."""
    hidden = bt.get("hold_out_evidence") or []
    lines = [f"**Evidence hidden from this run:** {', '.join(hidden)}. Figures here are not those of a normal run."] if hidden else []
    lines += [f"- {note}" for note in bt.get("notes") or []]
    return lines + [""] if lines else []


def in_scope(cve, keyword_match, reviewed):
    """An explicit product-scope review takes precedence over a keyword match."""
    return reviewed.get(cve, keyword_match)


def alternative_counts(feed, eligible, facts, conf, start, end):
    """Measure sensitivity to losing the comparison catalog and related exploitation claims."""
    group = feed["exclude_group"]
    hidden = {group} | {name for name, origin in conf.get("evidence_groups", {}).items() if origin == group}
    ids = {r["cve"] for r in eligible}
    rows = group_for_replay(hold_out([row for row in facts if row["id"] in ids], hidden))
    timely = later = 0
    for r in eligible:
        finding = rows.get(r["cve"])
        if not finding:
            continue
        sent = alerts_over_time(finding, conf, start, end)
        hit = alert_to_compare(sent, feed.get("compare_tier"), conf["tiers"])
        if hit and hit["when"].date() <= r["advised"].date():
            timely += 1
        elif hit:
            later += 1
    return timely, later, len(eligible) - timely - later


def with_advisories(findings, sent, extra, conf, start, end):
    """Replay touched IDs only. Do not mix this overlapping-input experiment into the main results."""
    revised = dict(sent)
    records = [r for r in extra if r["advised_at"] <= end]
    ids = {row["id"] for row in records} | {alias for row in records for alias in row.get("aliases", [])}
    for vid in ids:
        records.extend(findings.get(vid, {}).get("records", []))
        revised.pop(vid, None)
    for vid, alert in replay_records(records, conf, start, end):
        revised.setdefault(vid, []).append(alert)
    return revised


def replay_observed(path, conf, *, after=0, memory=None):
    """Replay captured cycles offline. Only resume with matching, validated snapshot memory."""
    cutoff = alert_history.retained_from(path)
    if cutoff:
        print(f"Incomplete replay. History before {cutoff} UTC expired. Earlier evidence and "
              "alert decisions may be missing, so matches and first alert times may differ.")
    if after:
        if not memory or not memory["state"].get("last_run"):
            raise ValueError("Cannot skip recorded cycles without replay memory")
        state, sent = memory["state"], memory["sent"]
        if "_baseline_silent" in state:
            state["_baseline_silent"] = set(state["_baseline_silent"])
    else:
        state = {"seen": {}, "flaws": {}, "listings": {}}
        sent = {}
    subscriptions = sa.subscribed_sources(conf["cfg"])
    legacy = memory["legacy"] if after else False
    for context, rows in alert_history.cycles(path, after=after):
        legacy = legacy or bool(context.get("legacy"))
        stamp = context["at"]
        when = sa.parse_dt(stamp)
        with sa.clock_set(when):
            _, _, nominal, initial = sa.plan(conf, state)
            rule_time = sa.parse_dt(context.get("rule_time")) or nominal
            baseline = context.get("baseline", initial)
            inputs = []
            for saved in rows:
                row = sa.restore_record(saved)
                source = row["sources"][0]
                if source in context.get("partial", []):
                    row["_partial"] = True
                if source in context.get("recovery", {}):
                    row["_rule_time"] = sa.parse_dt(context["recovery"][source])
                inputs.append(row)
            _, alerts = sa.judge(conf, state, inputs, rule_time, baseline, subscriptions=subscriptions)
            if baseline:
                alerts = sa.first_run_policy(alerts, conf["tiers"], state, stamp)
        for a in alerts:
            state["seen"][f"{a['tier']}|{a['id']}"] = stamp
            sent.setdefault(a["id"], []).append({"tier": a["tier"], "when": stamp, "products": a["stack"]})
        state["last_run"] = stamp
    if not state.get("last_run"):
        raise ValueError("No observed revisions available")
    if legacy:
        print("Earlier history contains only revisions. Empty polls and recovery times are unknown.")
    if memory is not None:
        state.pop("_inputs", None)
        state.pop("_decision", None)
        if "_baseline_silent" in state:
            state["_baseline_silent"] = sorted(state["_baseline_silent"])
        memory.update(state=state, sent=sent, legacy=legacy)
    grouped = {}
    for original, batch in sent.items():
        key = issue_identity.resolve(state["aliases"],original)
        grouped.setdefault(key,[]).extend({**a, "when": sa.parse_dt(a["when"]), "reported_id": original}
                                          for a in batch)
    return {key:sorted(batch,key=lambda a:a["when"]) for key,batch in grouped.items()}


def benchmark(cases, sent, tiers, start, end):
    """Fixed product, deadline and minimum priority expectations independent of the matcher."""
    counts, passed, details = Counter(), Counter(), []
    for case in cases:
        vid, tier, group = case["id"], case["expected"], case["set"]
        date = sa.parse_dt(case["date"]).date()
        if not start.date() <= date <= end.date():
            details.append(f"- {vid} outside replay period")
            continue
        counts[group] += 1
        alerts = sent.get(vid, [])
        if tier:
            hit = alert_to_compare([a for a in alerts if not case.get("product") or
                                    case["product"] in a.get("products", [])], tier, tiers)
            ok = bool(hit and hit["when"].date() <= date)
        else:
            ok = not alerts
        passed[group] += int(ok)
        actual = ", ".join(f"{a['tier']} {a['when']:%Y-%m-%d}" for a in alerts) or "silent"
        details.append(f"- {'PASS' if ok else 'FAIL'} {vid} ({case.get('product', group)}) "
                       f"expected {tier or 'silence'} by {date}, observed {actual}")
    lines = [f"- {group} passed {passed[group]}/{total}" for group, total in counts.items()]
    return lines + details, sum(counts.values()) - sum(passed.values())


def disclosure_benchmark(conf, sample):
    """Check vendor disclosures alone. A later catalog listing cannot rescue a miss."""
    start, end = (sa.parse_dt(sample[k]) for k in ("start","end"))
    readers = sa.structured_readers(conf["cfg"])
    records = []
    for name,doc in sample["sources"].items():
        opts = sa.reader_options(name,conf["cfg"].get("sources",{}).get(name,{}))
        if not opts.get("enabled",True) or name not in readers:
            continue
        if readers[name] is sa.src_msrc:
            records.extend(sa.msrc_facts(doc,start,opts=opts))
        elif readers[name] is sa.src_php_advisories:
            records.extend(sa.php_facts(doc,start,sa.php_labels(opts),name))
        else:
            raise sa.ConfigError(f"Unsupported historical disclosure format for {name}")
    sent = {}
    for vid,alert in replay_records(records,conf,start,end):
        sent.setdefault(vid,[]).append(alert)
    lines,failed = benchmark(sample["cases"],sent,conf["tiers"],start,end)
    return ["Critical vendor disclosures by publication day, without catalog evidence."] + [
        line for line in lines if not line.startswith("- PASS ")], failed


def warning_benchmark(conf, sample):
    """Replay a frozen set of positive, negative and pre-listing cases without network or state."""
    start, end = (sa.parse_dt(sample[k]) for k in ("start", "end"))
    sources = conf["cfg"].get("sources", {})
    records = []
    with sa.clock_set(end):
        for name, opts in sources.items():
            if isinstance(opts, dict) and opts.get("type") == "cisa" and opts.get("enabled", True):
                records.extend(sa.cisa_facts({**opts, "_name": name}, sample["catalog"], start))
        for name,reader in sa.structured_readers(conf["cfg"]).items():
            opts = sa.reader_options(name,sources.get(name,{}))
            if not opts.get("enabled",True):
                continue
            for row in sample.get(name,[]):
                if reader is sa.src_euvd:
                    records.append(sa.euvd_fact(row,opts))
                elif reader is sa.src_msrc:
                    records.append(sa.fact(name,row["id"],[tuple(row["pair"])],
                                           published=sa.parse_dt(row["published"]),cvss=row["cvss"]))
        for item in sample["items"]:
            name = item["source"]
            opts = sources.get(name, {})
            if not opts.get("enabled", True) or opts.get("type") != "rss":
                continue
            records.extend(bulletin_records(name,opts,[item],start))

    sent = {}
    for vid, hit in replay_records(records, conf, start, end):
        sent.setdefault(vid, []).append(hit)
    dates = {row["cveID"]: row["dateAdded"] for row in sample["catalog"]}
    cases = []
    for expected, ids in sample["targets"].items():
        tier = None if expected == "silent" else expected
        if tier and tier not in conf["tiers"]:
            raise sa.ConfigError(f"Benchmark requires configured tier {tier!r}")
        cases.extend({"id": vid, "date": dates[vid], "expected": tier, "set": expected} for vid in ids)
    lines, failures = benchmark(cases, sent, conf["tiers"], start, end)
    # An incorrectly backdated issue is a failure too. Never reward hindsight.
    misses = []
    for vid, deadline in sample["early"].items():
        observed = sent[vid][0]["when"].date().isoformat() if sent.get(vid) else "silent"
        if observed != deadline:
            misses.append(f"- FAIL {vid} first warning expected {deadline}, observed {observed}")
    total = len(sample["early"])
    duplicates = sum(len(group) - len({a["tier"] for a in group}) for group in sent.values())
    return (["Offline historical regression sample. Dates are estimates, excluding delivery.",
             f"First warning dates {total-len(misses)}/{total}. Repeated issue/tier pairs {duplicates}."]
            + misses + lines, failures + len(misses) + duplicates)


def score_cohort(cases, sent, urgent):
    """Score only the expected product. The independent alias key never enters the judge."""
    results = []
    for case in cases:
        ids = {case["id"], case.get("alias")} - {None, ""}
        hits = sorted((a for vid in ids for a in sent.get(vid, [])
                       if case["product"] in a["products"]), key=lambda a:a["when"])
        listed = sa.parse_dt(case["listed"]).date()
        first = hits[0]["when"].date() if hits else None
        results.append({**case, "first":str(first) if first else "",
                        "lead":(listed-first).days if first else None,
                        "urgent_first":next((str(a["when"].date()) for a in hits if a["tier"]==urgent),""),
                        "urgent":any(a["tier"]==urgent and a["when"].date()<=listed for a in hits),
                        "duplicates":len(hits)-len({a["tier"] for a in hits})})
    return results


def dated_observations(name, row, observations):
    for record in observations:
        if "observed_at" in row:
            t = sa.parse_dt(row["observed_at"])
            first = record.get("published") or record.get("advised_at")
            if not t or first and t < first:
                raise sa.ConfigError(f"Invalid observation for {name}")
            record["observed_at"] = t
        yield record


def cohort_records(conf, sample, start):
    """Parse reduced public snapshots locally. The CVE rating used for selection is never a trigger."""
    sources = conf["cfg"]["sources"]
    for name, data in sample["inputs"].items():
        options = sources.get(name)
        if not isinstance(options,dict):
            raise sa.ConfigError(f"Missing benchmark reader {name}")
        if not options.get("enabled",True):
            continue
        if not isinstance(data,list) or not data:
            raise sa.ConfigError(f"Missing benchmark observations for {name}")
        opts = sa.reader_options(name, options)
        kind = opts.get("type")
        if kind in ("cve_changes","csaf","cvrf"):
            for row in data:
                if kind=="cve_changes":
                    observations = sa.cna_facts(row,opts)
                elif kind=="cvrf":
                    observations = sa.msrc_facts(row,start,opts=opts)
                else:
                    observations = sa.csaf_reader.observations(row,row["link"],name,sa.fact,sa.PartialSourceError,opts)
                yield from dated_observations(name,row,observations)
        elif kind == "catalog":
            for row in data:
                record = sa.circl_fact(row,opts)
                if not record["id"] or not record["exploited_at"]:
                    raise sa.ConfigError(f"Missing benchmark identity or catalog timestamp for {name}")
                yield from dated_observations(name,row,[record])
        elif kind == "euvd":
            for row in data:
                record = sa.euvd_fact(row,opts)
                if not record.get("published"):
                    raise sa.ConfigError(f"Missing publication date for {name}")
                yield from dated_observations(name,row,[record])
        elif kind == "cisa":
            yield from sa.cisa_facts(opts,data,start)
        elif kind == "github_advisories":
            yield from sa.php_facts(data,start,sa.php_labels(opts),name)
        elif kind in sa.ADVISORY_READERS and kind!="rss":
            for page in data:
                content = json.dumps(page["listing"]) if kind=="json" else page["listing"]
                records = page_observations(name,opts,content,start,page.get("articles",{}))
                yield from dated_observations(name,page,records)
        elif kind == "rss":
            yield from bulletin_records(name,opts,data,start)
        else:
            raise sa.ConfigError(f"Unsupported cohort format for {name}")


def page_observations(name, opts, content, start, articles):
    def detail(url):
        return sa.publication_reader.article_text(articles[url],opts["article_selector"])
    return sa.advisory_facts(name,opts,content,start,detail if "article_selector" in opts else None)


def bulletin_records(name, opts, items, start):
    """A historical post carries its own detail snapshot, even when the URL is reused."""
    for item in items:
        articles = {item["link"]:item["article"]} if "article" in item else item.get("articles",{})
        root = ET.Element("rss")
        entry = ET.SubElement(ET.SubElement(root,"channel"),"item")
        for key, value in item.items():
            if key not in ("source","article","articles","observed_at"):
                ET.SubElement(entry,key).text = value
        records = page_observations(name,opts,ET.tostring(root),start,articles)
        yield from dated_observations(name,item,records)


def critical_cohort(conf, sample):
    start, end = (sa.parse_dt(sample[k]) for k in ("start","end"))
    cases = sample["cases"]
    if not cases or len(cases) != len({c["id"] for c in cases}):
        raise sa.ConfigError("Empty cohort or repeated benchmark identifier")
    if sample["urgent"] not in conf["tiers"]:
        raise sa.ConfigError("Benchmark urgency tier missing")
    sent = {}
    with sa.clock_set(end):
        records = list(cohort_records(conf,sample,start))
        for vid, hit in replay_records(records,conf,start,end):
            sent.setdefault(vid,[]).append(hit)
    return score_cohort(cases,sent,sample["urgent"])


def report_cohort(conf, sample, title, excluded=frozenset()):
    if not isinstance(sample.get("inputs"), dict) or not sample["inputs"]:
        raise sa.ConfigError("Cohort requires a nonempty inputs object")
    sources = conf["cfg"]["sources"]
    for name in excluded:
        if not name or name not in sources or name not in sample["inputs"]:
            raise sa.ConfigError(f"Unknown benchmark input {name!r}")
    if excluded:
        sources = {k:({**v,"enabled":False} if k in excluded else v) for k,v in sources.items()}
        conf = {**conf,"cfg":{**conf["cfg"],"sources":sources}}
    rows = critical_cohort(conf,sample)
    for name in sample["inputs"]:
        if not conf["cfg"]["sources"][name].get("enabled",True):
            print(f"Excluded disabled reader {name}")
    leads = [r["lead"] for r in rows if r["lead"] is not None]
    outside = "excluded_catalog" in sample
    if outside:
        print(f"{title} {sample['excluded_catalog']}. "
              "Listing dates use sampled public commits. Offline estimates exclude delivery.")
        print("Urgent by original EU report date "
              f"{sum(bool(r['urgent_first']) and r['urgent_first']<=r['reported'] for r in rows)}/{len(rows)}. "
              "Report dates do not establish public availability.")
    else:
        print(f"{title}. Offline estimates from dated snapshots, excluding delivery.")
    print(f"{len(rows)} cases. Earlier {sum(d>0 for d in leads)}, same day {leads.count(0)}, "
          f"later {sum(d<0 for d in leads)}, silent {len(rows)-len(leads)}.")
    print(f"Urgent by listing {sum(r['urgent'] for r in rows)}/{len(rows)}. "
          f"Repeated issue/tier pairs {sum(r['duplicates'] for r in rows)}.")
    for r in rows:
        reference = f"reported {r['reported']} | commit {r['listed']}" if outside else f"KEV {r['listed']}"
        print(f"{r['id']} {r['product']} | first {r['first'] or 'silent'} | {reference} | "
              f"urgent by listing {r['urgent']} | urgent first {r['urgent_first'] or 'silent'} | repeats {r['duplicates']}")
    if outside:
        print(f"Urgent by replay end {sum(bool(r['urgent_first']) for r in rows)}/{len(rows)}.")
    return int(any(not r["urgent"] or r["duplicates"] for r in rows))


def save_report(path, text):
    """A fresh checkout has no reports folder, and a replay must not be lost at its last step."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main():
    if sys.argv[1:] in (["--help"], ["-h"]):
        print(__doc__)
        return 0
    paths = [a for a in sys.argv[1:] if not a.startswith("-")]
    flags = {a for a in sys.argv[1:] if a.startswith("-")}
    exclusions = {f for f in flags if f.startswith("--exclude-source=")}
    flags -= exclusions
    if (len(paths) > 1 or flags - {"--refresh", "--with-advisories", "--observed", "--legacy-cache"}
            or ("--observed" in flags and len(flags) > 1) or {"--refresh", "--legacy-cache"} <= flags
            or (exclusions and (flags or not paths))):
        print(__doc__)
        return 2
    try:
        path = Path(paths[0]) if paths else project_layout.BACKTEST
        return run_report(path, flags, {f.partition("=")[2] for f in exclusions})
    except (sa.ConfigError, sa.PartialSourceError, OSError, ValueError, AttributeError,
            KeyError, TypeError, IndexError, OverflowError, re.error) as exc:
        print(f"Cannot complete backtest ({type(exc).__name__}): {exc}")
        return 2


def offline_sample(path):
    sample = sa.read_object(path)
    start, end = (sa.parse_dt(sample.get(k)) for k in ("start", "end"))
    if not start or not end or start > end:
        raise sa.ConfigError(f"{path.name} needs a valid start and end in chronological order")
    return sample


def run_benchmark(path, definition, excluded):
    """A definition selects local inputs. No benchmark can enter the comparison fetch path."""
    schema = sa.read_object(project_layout.SCHEMAS / "benchmark.schema.json")
    check_keys(definition, schema, path.name)
    mode = definition["mode"]
    if mode not in schema["properties"]["mode"]["enum"]:
        raise sa.ConfigError(f"Unknown benchmark mode {mode!r}")
    cohort = mode == "cohort"
    required, unused = ("title", "disclosures_path") if cohort else ("disclosures_path", "title")
    for key in ("stack_path", "sample_path", required):
        if not isinstance(definition.get(key), str) or not definition[key].strip():
            raise sa.ConfigError(f"{path.name} requires a nonempty {key}")
    if unused in definition:
        raise sa.ConfigError(f"{unused} is not supported in {mode} mode")
    if "run" in definition and definition["run"] is None:
        raise sa.ConfigError("run must be '*' or a list of product names")
    if excluded and not cohort:
        raise sa.ConfigError("--exclude-source requires a cohort definition")
    base = path.resolve().parent
    conf = sa.load_config(project_layout.preferred_settings(base / definition["stack_path"]), run=definition.get("run"))
    sample = offline_sample(base / definition["sample_path"])
    if cohort:
        return report_cohort(conf, sample, definition["title"], excluded)
    vendor = offline_sample(base / definition["disclosures_path"])
    if not (sample.get("early") or any(sample.get("targets", {}).values())) or not vendor.get("cases"):
        raise sa.ConfigError("Regression requires warning expectations and vendor disclosure cases")
    lines, failed = warning_benchmark(conf, sample)
    checks, missed = disclosure_benchmark(conf, vendor)
    print("\n".join(lines + checks))
    return int(bool(failed or missed))


def run_report(bt_path, flags, excluded):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    bt = sa.read_object(bt_path)
    if "mode" not in bt and bt.keys() & {"sample_path", "disclosures_path"}:
        raise sa.ConfigError(f"{bt_path.name} needs a benchmark mode")
    if "mode" in bt:
        if flags:
            raise sa.ConfigError(f"Offline benchmark does not accept {', '.join(sorted(flags))}")
        return run_benchmark(bt_path, bt, excluded)
    if excluded:
        raise sa.ConfigError("--exclude-source requires a cohort definition")
    base = bt_path.resolve().parent
    conf = sa.load_config(project_layout.preferred_settings(base / bt.get("stack_path", "stack.json")), run=bt.get("run"))
    if "--observed" in flags:
        try:
            sent = replay_observed(conf["base"] / conf["cfg"]["history_path"], conf)
        except (KeyError, OSError, ValueError, alert_history.sqlite3.Error) as e:
            print(f"Local observation history unavailable: {e}")
            return 1
        print("Local revision replay under current rules. This measures decisions only, excluding delivery.")
        for when, vid, tier in sorted((a["when"], vid, a["tier"]) for vid, batch in sent.items() for a in batch):
            print(when.isoformat(), vid, tier)
        print(f"{len(sent)} distinct issues would have alerted.")
        return 0
    days = bt.get("days", 90)
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 36500:
        raise sa.ConfigError("days must be an integer from 1 to 36500")
    if not isinstance(bt.get("feeds"), list) or not bt["feeds"]:
        raise sa.ConfigError("feeds must be a nonempty list")
    for feed in bt["feeds"]:
        if not isinstance(feed, dict) or not feed.get("name") or not feed.get("url"):
            raise sa.ConfigError("each comparison feed needs a name and URL")
        if feed.get("type", "rss") not in READERS:
            raise sa.ConfigError("unknown feed type")
        for field in ("compare_tier", "surface_tier"):
            if field in feed and feed[field] not in conf["tiers"]:
                raise sa.ConfigError(f"unknown tier in {field}")
    start = sa.clock() - timedelta(days=days)
    keywords = [re.compile(k, re.I) for k in bt.get("relevance_keywords") or []]

    try:
        facts, meta = load_or_fetch(conf, bt, base / bt.get("cache", ".backtest-cache.pkl"), start, "--refresh" in flags, "--legacy-cache" in flags)
    except IncompleteFetch as e:
        print(e)
        return 1
    facts = hold_out(facts, set(bt.get("hold_out_evidence", [])))
    findings = group_for_replay(facts)

    fetched_at = sa.parse_dt(meta["fetched_at"])
    start = fetched_at - timedelta(days=days)
    reviewed = bt.get("reviewed_scope", {})
    if not isinstance(reviewed, dict) or not all(isinstance(v, bool) for v in reviewed.values()):
        print("reviewed_scope must map CVE IDs to true or false")
        return 2
    sent = replay_findings(findings, conf, start, fetched_at)

    rows, feed_errors = [], []
    for feed in bt["feeds"]:
        try:
            items = READERS[feed.get("type", "rss")](feed, start)
        except Exception as e:
            feed_errors.append(f"{feed['name']}: {type(e).__name__}: {e}")
            continue
        first = {}
        for when, title, near, cve in items:
            if when > fetched_at:
                continue          # published after the source data was fetched: it cannot be judged
            if cve not in first or when < first[cve][0]:
                first[cve] = (when, title, near)
        for cve, (when, title, near) in first.items():
            rows.append({"feed": feed["name"], "cve": cve, "advised": when, "title": title,
                         "hit": alert_to_compare(sent.get(cve, []), feed.get("compare_tier"), conf["tiers"]),
                         "relevant": in_scope(cve, not keywords or any(k.search(title + " " + near)
                                                                      for k in keywords), reviewed)})
        print(f"  advisory feed {feed['name']}: {len(first)} CVE(s)")

    supplemental = []
    if "--with-advisories" in flags:
        extra = []
        for name, opts in conf["cfg"].get("sources", {}).items():
            if not isinstance(opts, dict) or opts.get("type") not in sa.ADVISORY_READERS or not opts.get("enabled", True):
                continue
            try:
                extra.extend(sa.checked_read(sa.src_advisory, {**opts, "_name": name}, conf["products"], start,
                                             conf["cfg"].get("timeout_seconds", 60)))
            except Exception as err:
                if isinstance(err, sa.PartialSourceError):
                    extra.extend(err.facts)
                feed_errors.append(f"Supplementary {name}: {err}")
        augmented = with_advisories(findings, sent, extra, conf, start, fetched_at)
        supplemental = ["", "## Supplementary replay with currently available advisory feeds", "",
                        "Some inputs are also comparison feeds. This checks parsing and policy behavior. "
                        "It does not measure independent detection. RSS, JSON and HTML archives are incomplete and may contain edits. "
                        "The main results above exclude these inputs.", "",
                        "| Feed | In scope | On time without supplements | On time including supplements |",
                        "|---|---|---|---|"]
        for feed in bt["feeds"]:
            relevant = [r for r in rows if r["feed"] == feed["name"] and r["relevant"]]
            if not relevant:
                continue
            before = after = 0
            for r in relevant:
                hit = alert_to_compare(augmented.get(r["cve"], []), feed.get("compare_tier"), conf["tiers"])
                before += int(bool(r["hit"] and r["hit"]["when"].date() <= r["advised"].date()))
                after += int(bool(hit and hit["when"].date() <= r["advised"].date()))
            supplemental.append(f"| {feed['name']} | {len(relevant)} | {before} | {after} |")
        supplemental += ["", "New or earlier alerts from the added feeds", ""]
        for vid, alerts in sorted(augmented.items()):
            if vid not in sent or alerts[0]["when"] < sent[vid][0]["when"]:
                a = alerts[0]
                supplemental.append(f"- {vid} on {a['when']:%Y-%m-%d} at {a['tier']} for {a['product']}")

    def reason(cve):
        if cve in sent:
            return "lower tier"
        f = findings.get(cve)
        if not f:
            return "never collected"
        return "matched, no rule fired" if sa.matched_products(f, conf["products"]) else "no product matched"

    def lesser(cve):
        return f" Alerted only at lower urgency: {', '.join(a['tier'] for a in sent[cve])}." if cve in sent else ""

    def detail(cve):
        f = findings[cve]
        names = ", ".join(p["name"] for p, _, _ in sa.matched_products(f, conf["products"]))
        return (f"matched {names}; CVSS {f['cvss']}, severity {f['severity']}, exploited {f['exploited']}, "
                f"reached via {f['attack_vector']}/login {f['privileges_required']}.{lesser(cve)}")

    scope = "every advisory CVE counts as in scope" if not keywords else "in scope = advisory text names the stack"
    lines = [f"# Rule back test: last {days} days ({bt.get('title', bt_path.name)})", "",
             f"Run {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC on source data fetched {meta['fetched_at'][:16]} UTC. "
             f"{len(conf['products'])} products switched on, {len(conf['rules'])} rules. {len(findings)} flaws collected; "
             f"the rules would have sent {sum(map(len, sent.values()))} alerts on {len(sent)} flaws in the window. Scope: {scope}.", ""]
    lines += ["**Timing is estimated.** Each source enters the replay on its own disclosure or listing date. "
              "Configured source availability dates delay imported listings. Historical snapshots can contain later "
              "revisions, including scores. Delivery and polling delays "
              "are unknown. Live RSS, JSON and HTML supplements, direct KEV and on-demand enrichment are excluded. Mirror data can overlap "
              "the comparison feeds.", ""]
    for name, options in conf["cfg"].get("sources", {}).items():
        if isinstance(options,dict) and options.get("replay_from_recorded"):
            lines += [f"- {name} uses the recorded snapshot time as a conservative lower bound on simulated "
                      "arrival. Refreshes can make older listings appear late.", ""]
    for name, available in conf["cfg"].get("available_from", {}).items():
        lines += [f"- Earliest replay availability for {name} is {available}.", ""]
    checks, failed_cases = benchmark(bt.get("benchmark", []), sent, conf["tiers"], start, fetched_at)
    if checks:
        lines += ["## Reviewed regression cases", "", "These selected cases are not a blind accuracy estimate.", ""] + checks + [""]
    for feed in bt["feeds"]:
        if not feed.get("surface_tier") or any(e.startswith(feed["name"] + ":") for e in feed_errors):
            continue
        eligible = [r for r in rows if r["feed"] == feed["name"] and r["relevant"]]
        timely = []
        for r in eligible:
            alert = alert_to_compare(sent.get(r["cve"], []), feed["surface_tier"], conf["tiers"])
            if alert and alert["when"].date() <= r["advised"].date():
                timely.append((r["cve"], alert["tier"]))
        lines += [f"**{feed['name']}** reached at least {feed['surface_tier']} by the advisory date for "
                  f"{len(timely)}/{len(eligible)} in-scope IDs. First qualifying tiers were "
                  + ", ".join(f"{t} ({n})" for t, n in Counter(t for _, t in timely).items()) + ". "
                  f"The table below requires {feed.get('compare_tier')}.", ""]
        if feed.get("exclude_group") and eligible:
            timely, late, missed = alternative_counts(feed, eligible, facts, conf, start, fetched_at)
            lines += [f"**Dependency check** removing exploitation evidence from the {feed['exclude_group']} "
                      f"group left {timely}/{len(eligible)} at {feed.get('compare_tier')} on time, "
                      f"{late} later and {missed} without a qualifying alert. This is a sensitivity test "
                      "using current snapshots. Other sources may also overlap.", ""]
    if not meta.get("global_updates"):
        lines += ["**Legacy cache** — The EU database snapshot covered selected vendors only. "
                  "It does not preserve raw vendor ratings, source settings or revision notes for re-parsing.", ""]
    if meta["overrides"].get("euvd", {}).get("fetch_min_cvss") is not None:
        lines += [f"EUVD collection used a minimum score of {meta['overrides']['euvd']['fetch_min_cvss']}. "
                  "Lower and missing scores can affect coverage.", ""]
    if reviewed:
        present = {r["cve"] for r in rows} & reviewed.keys()
        positive = {vid for vid in present if reviewed[vid]}
        negative = present - positive
        lines += [f"Reviewed product scope overrides keywords for {len(present)} IDs in these feeds. "
                  f"Any-tier alerts covered {len(positive & sent.keys())}/{len(positive)} reviewed positives "
                  f"and {len(negative & sent.keys())}/{len(negative)} reviewed negatives. "
                  "This targeted sample does not measure overall precision.", ""]
    lines += caveats(bt)
    if meta.get("partial"):
        lines += ["**Warning: some source data is incomplete. Misses below may be overstated, and flagged counts and "
                  "alert volume understated.**"] + \
                 [f"- {p}" for p in meta["partial"]] + [""]
    lines += ["| Advisory service | CVEs | In scope | Flagged | Same day or earlier | Later | Lower tier only | Not flagged: no product | Not flagged: no rule fired | Not flagged: never collected |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    misses, late, leads = [], [], []
    for feed in bt["feeds"]:
        if any(error.startswith(feed["name"] + ":") for error in feed_errors):
            lines.append(f"| {feed['name']} | unavailable | — | — | — | — | — | — | — | — |")
            continue
        mine = [r for r in rows if r["feed"] == feed["name"]]
        rel = [r for r in mine if r["relevant"]]
        hit = [r for r in rel if r["hit"]]
        for r in hit:
            r["lag"] = lag_days(r["advised"], r["hit"]["when"])
            leads.append(-r["lag"])
            if r["lag"] > 0:
                late.append(r)
        miss = [r for r in rel if not r["hit"]]
        for r in miss:
            r["reason"] = reason(r["cve"])
        misses += miss
        why = Counter(r["reason"] for r in miss)
        lines.append(f"| {feed['name']} | {len(mine)} | {len(rel)} | {len(hit)} | {sum(r['lag'] <= 0 for r in hit)} | "
                     f"{sum(r['lag'] > 0 for r in hit)} | {why['lower tier']} | {why['no product matched']} | {why['matched, no rule fired']} | {why['never collected']} |")

    for m in misses:
        if m["reason"] == "lower tier":
            lines += ["", f"- {m['cve']} ({m['feed']}){lesser(m['cve'])}"]
    if leads:
        lines += ["", f"**Timing over all flagged advisory CVEs:** {sum(x > 0 for x in leads)} flagged before the advisory, "
                  f"{sum(x == 0 for x in leads)} the same day, {sum(x < 0 for x in leads)} after. "
                  f"Median lead {statistics.median(leads):.0f} day(s)."]

    weeks = max(days / 7, 1)
    lines += ["", "## Alert volume the rules would have produced", "",
              "| Tier | Rule | Alerts | Per week |", "|---|---|---|---|"]
    every = [a for alerts in sent.values() for a in alerts]
    vol = Counter((a["tier"], a["rule"]) for a in every)
    for (tier, rule), n in sorted(vol.items(), key=lambda kv: (conf["tiers"][kv[0][0]]["rank"], -kv[1])):
        lines.append(f"| {conf['tiers'][tier]['label']} | {rule} | {n} | {n / weeks:.1f} |")
    top = Counter(a["product"] for a in every).most_common(12)
    lines += ["", "Busiest products: " + ", ".join(f"{p} ({n})" for p, n in top)]
    busiest = Counter(a["when"].date().isoformat() for a in every).most_common(3)
    lines += ["", "Busiest days: " + ", ".join(f"{d} ({n} alerts)" for d, n in busiest)]

    lines += ["", "## In scope but a product matched and no rule fired (rule gaps)", ""]
    seen = set()
    for r in sorted((m for m in misses if m["reason"] == "matched, no rule fired"), key=lambda r: r["cve"]):
        if r["cve"] not in seen:
            seen.add(r["cve"])
            lines.append(f"- **{r['cve']}** ({r['feed']}, {r['advised']:%Y-%m-%d}) {r['title'][:90]}\n  - {detail(r['cve'])}")
    lines += [] if seen else ["None."]

    nomatch = {r["cve"] for r in misses if r["reason"] == "no product matched"}
    lines += ["", f"## In scope but no product matched ({len(nomatch)} CVEs): catalog gaps by vendor", ""]
    vend = Counter(v for cve in nomatch for v in {v for v, _ in findings[cve]["pairs"] if v})
    lines.append(", ".join(f"{v} ({n})" for v, n in vend.most_common(40)) or "None.")

    never = {r["cve"]: r for r in misses if r["reason"] == "never collected"}
    lines += ["", f"## In scope but never collected ({len(never)} CVEs)", ""]
    for r in sorted(never.values(), key=lambda r: r["advised"], reverse=True)[:25]:
        lines.append(f"- **{r['cve']}** ({r['feed']}, {r['advised']:%Y-%m-%d}) {r['title'][:100]}")
    lines += [] if never else ["None."]

    lines += ["", f"## Flagged later than the advisory ({len(late)})", ""]
    for r in sorted(late, key=lambda r: -r["lag"])[:25]:
        h = r["hit"]
        lines.append(f"- **{r['cve']}** {r['feed']} advised {r['advised']:%Y-%m-%d}; our alert {h['when']:%Y-%m-%d} "
                     f"(+{r['lag']}d) via '{h['rule']}' on {h['product']}. {r['title'][:80]}")
    lines += [] if late else ["None."]
    lines += supplemental
    if feed_errors:
        lines += ["", "## Advisory feeds that could not be read", ""] + [f"- {e}" for e in feed_errors]

    report = "\n".join(lines) + "\n"
    out = base / bt.get("report", "backtest-report.md")
    save_report(out, report)
    print("\n" + report)
    print(f"Report written to {out}")
    return 1 if failed_cases or feed_errors or meta.get("partial") else 0


if __name__ == "__main__":
    sys.exit(main())
