"""Parse independently attributed assessments, signed catalog exports and daily scores."""
import csv
import gzip
import hashlib
import io
import json
import os
import re
import zipfile
from urllib.parse import urlsplit

import feed_io
from advisory_feed import CVE_RE
from evidence_store import parse_dt


def validate(opts):
    kind = opts.get("type")
    if kind == "kev_backup":
        for key, pattern in (("token_env",r"[A-Za-z_][A-Za-z0-9_]*"),("download_host",r"[A-Za-z0-9.-]+")):
            if not isinstance(opts.get(key),str) or not re.fullmatch(pattern,opts[key]):
                raise ValueError(f"invalid {key}")
        if not opts.get("exploitation_source"):
            raise ValueError("missing exploitation_source")
    elif opts.keys() & {"token_env","download_host"}:
        raise ValueError("token_env and download_host require kev_backup")
    if "ssvc_provider" in opts or kind=="cve_changes" and "exploitation_source" in opts:
        provider = opts.get("ssvc_provider")
        if kind!="cve_changes" or not isinstance(provider,str) or not provider.strip() or not opts.get("exploitation_source"):
            raise ValueError("ssvc_provider and exploitation_source require each other on cve_changes")


def assessment(obj, opts, primary, fact):
    """Keep a coordinator decision separate from the assigning authority's rating."""
    containers = obj["containers"].get("adp",[])
    if not isinstance(containers,list):
        raise ValueError("invalid ADP list")
    for entry in containers:
        provider = entry.get("providerMetadata",{})
        if provider.get("orgId") != opts["ssvc_provider"]:
            continue
        for metric in entry.get("metrics",[]):
            other = metric.get("other",{})
            if other.get("type") != "ssvc":
                continue
            data = other["content"]
            stamp = parse_dt(data["timestamp"])
            if (data["id"] != primary["id"] or not stamp or stamp > primary["updated"]
                    or not re.fullmatch(r"2\.0\.\d+",data["version"])):
                raise ValueError("invalid assessment metadata")
            signals, status = [], None
            for item in data["options"]:
                for key, value in item.items():
                    if key == "Exploitation":
                        if status is not None or value not in ("active","poc","none"):
                            raise ValueError("invalid exploitation option")
                        status = value
                    if key in ("Exploitation","Automatable","Technical Impact"):
                        signals.append(key.lower().replace(" ","_")+"_"+value)
            if not status:
                raise ValueError("missing exploitation option")
            source = opts["exploitation_source"]
            active = status=="active"
            row = fact(opts["_name"],primary["id"],primary["pairs"],updated=primary["updated"],
                       exploited_sources=[source] if active else (),exploited_at=stamp if active else None,
                       link=primary["link"])
            return dict(row,ssvc_provider=opts["ssvc_provider"],advisory_source=source,
                        advisory_category="ssvc",advisory_signals=signals,
                        advised_at=stamp,advisory_id_basis="explicit")


def download_backup(opts, timeout):
    token = os.environ.get(opts["token_env"],"").strip()
    if not token:
        raise ValueError("missing "+opts["token_env"])
    try:
        manifest = json.loads(feed_io.read_feed(opts["url"],timeout, bearer=token))
        entry = manifest["data"][0]
        link = entry["url"]
        if not feed_io.https(link) or urlsplit(link).hostname != opts["download_host"].lower():
            raise ValueError("unexpected host")
        body = feed_io.read_feed(link,timeout,limit=32*1024*1024,verbatim=True)
        if hashlib.sha256(body).hexdigest() != entry["sha256"].lower():
            raise ValueError("checksum mismatch")
    except Exception as exc:
        # Request errors can contain temporary signed URLs.
        raise ValueError(f"catalog download or verification failed ({type(exc).__name__})") from None
    return body


def backup_facts(body, opts, fact, partial):
    rows, failures = [], 0
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        files = [e for e in archive.infolist() if not e.is_dir()]
        if sum(e.file_size for e in files)>128*1024*1024:
            raise ValueError("catalog exceeds size limit")
        for entry in files:
            try:
                data = json.loads(archive.read(entry))
                if isinstance(data,dict):
                    data = data.get("data",[data])
                if not isinstance(data,list):
                    raise ValueError
            except (ValueError,zipfile.BadZipFile,RuntimeError):
                failures += 1
                continue
            for item in data:
                try:
                    date = parse_dt(item["date_added"])
                    ids = item["cve"]
                    if not date or not isinstance(ids,list) or not ids:
                        raise ValueError
                    labels = (item.get("vendorProject",""), item.get("product",""))
                    if not all(isinstance(v,str) for v in labels):
                        raise ValueError
                    for vid in ids:
                        if not isinstance(vid,str) or not CVE_RE.fullmatch(vid):
                            failures += 1
                            continue
                        rows.append(fact(opts["_name"],vid,[labels],item.get("vulnerabilityName",""),
                            item.get("shortDescription",""),exploited_sources=[opts["exploitation_source"]],
                            exploited_at=date,listing_complete=True,
                            ransomware=item.get("knownRansomwareCampaignUse")=="Known"))
                except (ValueError,KeyError,TypeError,AttributeError):
                    failures += 1
    if failures or not rows:
        raise partial(f"empty or incomplete catalog ({failures} invalid entries)",rows)
    return rows


def score_facts(body, opts, now, fact, partial):
    # Never fan out the entire database into evidence, logs or the delivery queue.
    known = opts["_ids"]
    scores, bad, count = {}, 0, 0
    with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
        raw = stream.read(32*1024*1024+1)
    if len(raw)>32*1024*1024:
        raise ValueError("daily scores exceed size limit")
    lines = io.StringIO(raw.decode("utf-8-sig"))
    meta = dict(field.partition(":")[::2] for field in lines.readline().strip().lstrip("#").split(","))
    date = parse_dt(meta.get("score_date"))
    if not date or date>now or (now-date).total_seconds()>86400*opts.get("max_age_days",float("inf")):
        raise ValueError("missing, stale or future score_date")
    reader = csv.DictReader(lines)
    if not {"cve","epss"} <= set(reader.fieldnames or []):
        raise ValueError("missing score columns")
    for entry in reader:
        vid = entry["cve"]
        try:
            score = float(entry["epss"])
            if not 0<=score<=1 or not CVE_RE.fullmatch(vid):
                raise ValueError
        except (TypeError,ValueError):
            bad += 1
            continue
        count += 1
        if vid in known:
            if vid in scores and scores[vid]!=score:
                bad += 1
                scores[vid] = None
            else:
                scores[vid] = score
    rows = [dict(fact(opts["_name"],vid,[],updated=date,epss=score),daily_score=True)
            for vid,score in scores.items() if score is not None]
    if bad or count < max(1,opts.get("min_records",1)):
        raise partial(f"daily scores incomplete ({count} valid, {bad} invalid)",rows)
    return rows
