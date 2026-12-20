"""Fetch publication feeds and write a comparison report without sending alerts or changing alert state."""
import argparse
from collections import defaultdict
from datetime import timedelta, timezone
import json
from pathlib import Path
import statistics
import shutil
import sys
import tempfile
from urllib.parse import urlsplit
import zipfile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import alert_history
import backtest as bt
import issue_identity as identity
import project_layout
import source_registry
import setpoint as sa


def stamp(row):
    return row.get("observed_at") or row.get("advised_at") or row.get("exploited_at") or row.get("published")


def publication_stats(rows, dates, references, hosts=()):
    """A citation is independent evidence of a relationship, never an input to historical decisions."""
    cited, matches, links, articles = {}, {}, {}, set()
    for row in rows:
        link = identity.canonical_url(row.get("link",""))
        when = stamp(row)
        if not when:
            continue
        ids = set(references.get(link,()))
        if link:
            for host in hosts:
                ids.update(references.get(urlsplit(link)._replace(netloc=host).geturl(),()))
        for vid in ids:
            if link and vid in dates and bt.lag_days(when, dates[vid]) > 0:
                articles.add(link)
            if vid in dates and (vid not in cited or when<cited[vid]):
                cited[vid],links[vid]=when,link
        for vid in ids | {row["id"]}:
            if vid in dates and (vid not in matches or when<matches[vid]):
                matches[vid]=when
    lag = {vid:bt.lag_days(when,dates[vid]) for vid,when in matches.items()}
    early = {vid:bt.lag_days(when,dates[vid]) for vid,when in cited.items()}
    return {"cited":set(cited), "matched":set(matches), "early":{v:n for v,n in lag.items() if n>0},
            "early_articles":len(articles),
            "cited_early":{v:n for v,n in early.items() if n>0},
            "same":sum(n==0 for n in lag.values()), "links":links, "dates":cited}


def compare(conf, sources, start, end, kev):
    """Remove each source and replay all the rest. Never assign joint credit by input order."""
    samples = {name:[r for r in rows if stamp(r) and start<=stamp(r)<=end] for name,rows in sources.items()}
    def decisions(exclude=None):
        batch = [r for name,rows in samples.items() if name!=exclude for r in rows]
        dates = {}
        for vid,a in bt.replay_records(batch,conf,start,end):
            dates.setdefault(vid,a["when"])
        return dates
    full = decisions()
    aliases=identity.official_aliases({},[r for rows in samples.values() for r in rows])
    groups = {name:{identity.resolve(aliases,row["id"]) for row in rows}
              for name,rows in samples.items()}
    first = {}
    for name,rows in samples.items():
        for row in rows:
            vid=identity.resolve(aliases,row["id"])
            first[vid]=min(first.get(vid,end),stamp(row))
    stats={}
    for name,rows in samples.items():
        eligible = groups[name] & full.keys()
        reduced = decisions(name) if eligible else full
        times={}
        keys=set()
        for row in rows:
            vid=identity.resolve(aliases,row["id"])
            times[vid]=min(times.get(vid,end),stamp(row))
            keys.add((vid,stamp(row),identity.canonical_url(row.get("link",""))))
        stats[name]={"rows":len(rows),"relevant":len(eligible),
            "first":sum(times[v]==first[v] for v in eligible),
            "unique":len(eligible-reduced.keys()),
            "advanced":sum(full[v]<reduced[v] for v in eligible & reduced.keys()),
            "duplicates":len(rows)-len(keys),
            "lead_days":[bt.lag_days(times[v],kev[v]) for v in sorted(eligible & kev.keys())]}
    return stats


def archive_entries(file, nested=False):
    """Read the CVE Program daily ZIP or its inner ZIP without extracting paths."""
    with zipfile.ZipFile(file) as archive:
        for entry in archive.infolist():
            if not nested and entry.filename.endswith(".zip"):
                with tempfile.TemporaryFile() as tmp, archive.open(entry) as src:
                    shutil.copyfileobj(src,tmp)
                    yield from archive_entries(tmp,True)
            elif entry.filename.endswith(".json") and identity.CVE_RE.fullmatch(Path(entry.filename).stem):
                doc=json.loads(archive.read(entry))
                meta=doc["cveMetadata"]
                if meta["state"]=="PUBLISHED":
                    yield meta["cveId"],meta["datePublished"],[
                        r["url"] for r in doc["containers"]["cna"].get("references",[])]


def index_entries(path):
    if path.suffix.lower()==".zip":
        yield from archive_entries(path)
    else:
        with path.open(encoding="utf8") as f:
            for index,line in enumerate(f,1):
                record=json.loads(line)
                if not isinstance(record,list) or len(record)<3:
                    raise ValueError(f"invalid publication index line {index}")
                yield record[:3]


def reference_index(path,start,end):
    """CVE ZIP or local JSON Lines, one [CVE, published, [CNA reference URLs]] per line."""
    dates,links={},defaultdict(set)
    if path:
        for vid,date,refs in index_entries(path):
            when=sa.parse_dt(date)
            if not when or not isinstance(vid,str) or not identity.CVE_RE.fullmatch(vid) or not isinstance(refs,list):
                raise ValueError("invalid CVE record or publication date")
            if start<=when<=end:
                dates[vid]=when
                for url in refs:
                    canonical=identity.canonical_url(url)
                    if canonical:
                        links[canonical].add(vid)
        if not dates:
            raise ValueError("no CVE records in the selected period")
    return dates,links


def collect(conf,start,include_disabled=False,read=None,archives=None):
    data,problems,kev = {},{},{}
    timeout=conf["cfg"].get("timeout_seconds",60)
    for name,opts in conf["cfg"].get("sources",{}).items():
        if not isinstance(opts,dict) or opts.get("type") not in sa.CONFIGURED_TYPES:
            continue
        if not opts.get("enabled",True) and not include_disabled:
            continue
        opts={**opts,"_name":name}
        try:
            if opts["type"]=="cisa":
                rows=sa.checked_read(sa.src_cisa,opts,conf["products"],start,timeout)
            else:
                rows=sa.checked_read(sa.src_advisory,opts,conf["products"],start,timeout,read)
        except sa.PartialSourceError as exc:
            problems[name]=str(exc)
            rows=exc.facts
        except Exception as exc:
            problems[name]=str(exc)
            rows=[]
        if opts["type"]=="cisa":
            rows=[r for r in rows if r["exploited_at"] >= start]
            kev.update({r["id"]:r["exploited_at"] for r in rows})
        data[name]=rows
    if archives:
        cfg={"sources_dir":str(archives)}
        source_registry.expand(cfg,conf["base"],sa.read_object)
        sa.check_settings(cfg)
        for name,opts in cfg["sources"].items():
            if name not in conf["cfg"]["sources"]:
                raise ValueError(f"archive {name} has no matching source")
            if name not in data or not opts.get("enabled",True):
                continue
            historical={**conf["cfg"]["sources"][name],**opts,"_name":name}
            try:
                old=sa.checked_read(sa.src_advisory,historical,conf["products"],start,timeout,read)
            except Exception as exc:
                problems[name]=(problems.get(name,"")+f" archive: {exc}").strip()
                old=getattr(exc,"facts",[])
            current={identity.canonical_url(r["link"]) for r in data[name]}
            data[name].extend(r for r in old if identity.canonical_url(r["link"]) not in current)
    return data,problems,kev


def report(conf,data,problems,kev,start,end,index=None):
    dates,refs=reference_index(index,start,end)
    active={k:v for k,v in data.items() if conf["cfg"]["sources"][k].get("enabled",True)}
    stats=compare(conf,active,start,end,kev)
    pubs={name:publication_stats(rows,dates,refs,conf["cfg"]["sources"][name].get("citation_hosts",[]))
          for name,rows in data.items()}
    def priority(name):
        row=pubs[name]
        return (-row["early_articles"],-len(row["cited_early"]),-len(row["early"]),name)
    lines=["# Publication source comparison","",
           f"UTC dates {start:%Y-%m-%d} through {end:%Y-%m-%d}. {len(active)} enabled inputs. "
           f"{len(problems)} incomplete reads in this snapshot. "+("**Partial results.**" if problems else ""),
           "","## Earlier publications","",
           f"Compared with {len(dates):,} local public CVE records in the window." if index else
           "CVE comparison unavailable. Supply --cve-index with a local publication index.",
           "Facts are source rows. Early articles counts distinct publications. Other numeric columns count distinct CVEs. A match requires the same CVE ID or the specific article URL in a CNA reference. "
           "Cited early requires both the URL citation and a strictly earlier UTC publication day. "
           "Ranked by distinct early articles, then cited early CVEs. One article may cover multiple CVEs. A citation does not prove who discovered the issue. "
           "Entries may be edited, dates may be backfilled and later references never enter the alert replay.","",
           "| Source | Mode | Facts | Matched | Cited | Earlier | Cited early | Early articles | Same day |",
           "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    details=[]
    for name in sorted(data,key=priority):
        cfg=conf["cfg"]["sources"][name]
        p=pubs[name]
        earlier=p["cited_early"]
        mode="enabled" if name in active else "trial"
        if name in problems:
            mode+=" (incomplete)"
        cells=[len(p["matched"]),len(p["cited"]),len(p["early"]),len(earlier),p["early_articles"],p["same"]] if dates else ["n/a"]*6
        lines.append(f"| [{name}]({cfg['url']}) | {mode} | {len(data[name])} | "+" | ".join(map(str,cells))+" |")
        for vid in sorted(earlier,key=lambda v:(-earlier[v],v)):
            details.append(f"| [{name}]({p['links'][vid]}) | [{vid}](https://www.cve.org/CVERecord?id={vid}) | "
                           f"{p['dates'][vid].astimezone(timezone.utc):%Y-%m-%d} | {dates[vid].astimezone(timezone.utc):%Y-%m-%d} | {earlier[vid]} |")
    lines+=["","## Effect on this stack","",
            "Replayed only enabled publication sources and the direct catalog with the live decision engine. "
            "This subset omits the full historical database and on-demand enrichment. Trial sources do not affect decisions. "
            "Relevant counts issues in this feed that alerted in the combined replay. First counts earliest published evidence, including ties. "
            "Unique counts alerts lost without this source. Advanced counts earlier first alerts versus removing this source. "
            "Repeats counts identical issue, timestamp and link keys within one source. KEV lead is the median calendar days from publication to KEV among relevant matches. Positive means earlier.","",
            "| Source | Relevant | First | Unique | Advanced | Repeats | KEV overlap | KEV lead |",
            "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for name,row in sorted(stats.items()):
        lead=row["lead_days"]
        lines.append(f"| {name} | {row['relevant']} | {row['first']} | {row['unique']} | {row['advanced']} | "
                     f"{row['duplicates']} | {len(lead)} | {statistics.median(lead) if lead else 'n/a'} |")
    history=conf["cfg"].get("history_path")
    history_path=conf["base"]/history if history else None
    lines+=["","## Recorded reliability",""]
    if history_path and history_path.is_file():
        cutoff = alert_history.retained_from(history_path)
        if cutoff and start < sa.parse_dt(cutoff):
            lines.append(f"Partial history. Polls before {cutoff} UTC are unavailable.")
        polls=alert_history.source_counts(history_path,start,end)
        lines+=["| Source | Polls | Incomplete |","|---|---:|---:|"]
        lines.extend(f"| {key} | {total} | {failures} |" for key,(total,failures) in sorted(polls.items()))
        if not polls:
            lines.append("No polls recorded in the selected period.")
    else:
        lines.append("No local history database. Historical failure rates are unknown.")
    lines+=["","## Coverage limits","",
            "Current listings cover unequal periods. Timing estimates cannot measure polling or delivery delays, "
            "false merges or a historical failure rate. Check local --health for operational failures.",
            *[f"- {name} incomplete — {msg}" for name,msg in problems.items()]]
    if index:
        lines.extend(["","## Publication dates","",
                      "Source dates come from the listing or original feed. CVE dates and reference links come from the supplied "+
                      "[CVE Program data](https://github.com/CVEProject/cvelistV5/releases). "+
                      "Only matching paths on explicitly configured alternate citation hosts count as aliases. "+
                      "Where an archive is supplied, the live copy wins for overlapping permalinks."])
    if details:
        lines+=["","## Earlier articles cited by CVE records","",
                "| Article | CVE | Article day | CVE day | Days earlier |","|---|---|---|---|---:|",*details]
    return "\n".join(lines)+"\n"


def main():
    parser=argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("settings",type=Path,nargs="?",default=project_layout.SETTINGS,
                        help="settings file (default config/stack.json)")
    parser.add_argument("--out",type=Path,default=project_layout.REPORTS/"backtest-report-sources.md",
                        help="report file (default reports/backtest-report-sources.md; the folder is created)")
    parser.add_argument("--days",type=int,default=365,help="days of history to compare, 1 to 36500 (default 365)")
    parser.add_argument("--cve-index",type=Path,help="CVE Program daily ZIP or local JSON Lines index")
    parser.add_argument("--archives",type=Path,help="historical definitions by source name (path relative to the working directory)")
    parser.add_argument("--include-disabled",action="store_true",help="read disabled inputs for comparison only")
    args=parser.parse_args()
    if not 1<=args.days<=36500:
        parser.error("days must be between 1 and 36500")
    try:
        conf=sa.load_config(args.settings)
        end=sa.clock()
        start=end-timedelta(days=args.days)
        archives = args.archives.absolute() if args.archives else None
        data,problems,kev=collect(conf,start,args.include_disabled,archives=archives)
        result=report(conf,data,problems,kev,start,end,args.cve_index)
        path=args.out
        bt.save_report(path,result)
        print(f"Report written to {path}. {len(problems)} incomplete inputs.")
        return int(bool(problems))
    except (OSError,ValueError,sa.ConfigError,zipfile.BadZipFile,KeyError,TypeError,alert_history.sqlite3.Error) as exc:
        parser.error(str(exc))


if __name__=="__main__":
    raise SystemExit(main())
