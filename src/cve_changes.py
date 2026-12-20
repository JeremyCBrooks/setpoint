"""Read CVE List V5 change batches, optionally using daily ZIPs to cut request volume."""
from datetime import datetime, timedelta, timezone
from io import BytesIO
from itertools import chain, zip_longest
import json
import re
import time
from urllib import request, error
from urllib.parse import urlsplit
import zipfile

import feed_io
from advisory_feed import CVE_RE

LIMIT = 48 * 1024 * 1024
ITEM_LIMIT = 8 * 1024 * 1024


def validate(opts):
    base = opts.get("record_base", "")
    if not feed_io.https(base) or not base.endswith("/") or any(c in base for c in "?#{}"):
        raise ValueError("record_base needs an HTTPS directory ending in /")
    template = opts.get("archive_template")
    if template is not None:
        if (not feed_io.https(template) or "{" in urlsplit(template).netloc or
                not all(k in template for k in ("{date}", "{hour}")) or
                re.search("[{}]", template.replace("{date}", "").replace("{hour}", ""))):
            raise ValueError("archive_template needs an HTTPS path with {date} and {hour}")
    redirect = opts.get("archive_redirect")
    if redirect is not None and (not isinstance(redirect, str) or not re.fullmatch(r"[\w.-]+",redirect)):
        raise ValueError("archive_redirect needs one HTTPS host name")


def stamp(value):
    t = datetime.fromisoformat(value)
    return t.astimezone(timezone.utc) if t.tzinfo else t.replace(tzinfo=timezone.utc)


class HistoryGap(ValueError):
    """The requested cursor cannot be reached in the available history."""


def log_entries(url, since, timeout):
    """Read newest-first batches through the previous cursor, without downloading the entire log."""
    req = request.Request(url,headers={"User-Agent":"setpoint/2.0"})
    decoder = json.JSONDecoder()
    with request.build_opener(feed_io.NoRedirect).open(req,timeout=timeout) as response:
        buf, first, total = "", True, 0
        while total < LIMIT:
            chunk = response.read(min(65536, LIMIT - total))
            total += len(chunk)
            if not chunk:
                raise ValueError("truncated change log")
            buf += chunk.decode("ascii")
            while True:
                buf = buf.lstrip()
                if not buf:
                    break
                if buf.startswith("]") and not first:
                    raise HistoryGap("history ends before requested window")
                if not buf.startswith("[" if first else ","):
                    raise ValueError("unexpected change log format")
                try:
                    entry, end = decoder.raw_decode(buf, len(buf)-len(buf[1:].lstrip()))
                except json.JSONDecodeError:
                    break
                first, buf = False, buf[end:]
                if stamp(entry["fetchTime"]) <= since:
                    return
                yield entry
        raise HistoryGap("change log exceeds read limit")


def read_archive(url, host, timeout):
    """Allow one explicit asset-host redirect. No credentials or redirects from record links."""
    opener = request.build_opener(feed_io.NoRedirect)
    try:
        response = opener.open(url,timeout=timeout)
    except error.HTTPError as exc:
        with exc:
            target = exc.headers.get("Location")
            if (exc.code not in (301,302,303,307,308) or not host or not feed_io.https(target)
                    or urlsplit(target).hostname != host.lower()):
                raise
        response = opener.open(target,timeout=timeout)
    with response:
        body = response.read(LIMIT+1)
    if len(body)>LIMIT:
        raise ValueError("archive exceeds read limit")
    return body


def snapshot(archive, key):
    entry = archive.getinfo("deltaCves/"+key+".json")
    if entry.file_size > ITEM_LIMIT:
        raise ValueError("record exceeds read limit")
    return json.loads(archive.read(entry))


def hourly_archive(opts, day, now, previous, timeout):
    """Try today's newest release as soon as it exists. Midnight resets the delta."""
    today = day == now.date().isoformat()
    latest = now.hour if today else 23
    for hour in (latest, latest - 1):
        if hour < 1 or hour <= previous:
            break
        url = opts["archive_template"].format(date=day, hour=f"{hour:02d}")
        try:
            return hour, read_archive(url, opts.get("archive_redirect"), timeout)
        except error.HTTPError as exc:
            if exc.code != 404 or not today or hour != latest:
                raise
            # The current hour's release may still be building.
    return None


def collect(opts, now, timeout, parse, partial=()):
    """Return observations and a compact durable retry list. Never request by product."""
    state = opts.get("_coverage",{}).get(opts["_name"],{})
    repair_from = now - timedelta(hours=opts["initial_hours"])
    since = stamp(state["cursor"]) if state.get("cursor") else repair_from
    prior = state.get("pending", {})
    pending = dict(prior)
    # While retrying a hole in the log, skip only revisions already collected.
    # A repaired batch can add IDs even at a previously visited timestamp.
    completed = dict(state.get("completed", {}))
    cursor, problems = since, []
    oldest = barrier = None
    expired = []
    try:
        for batch in log_entries(opts["url"],since,timeout):
            seen = stamp(batch["fetchTime"])
            if seen <= since:
                break
            if seen > now + timedelta(minutes=5):
                raise ValueError("future change batch")
            oldest = seen
            changes = []
            incomplete = bool(batch.get("error"))
            for section in ("new", "updated"):
                if isinstance(batch.get(section), list):
                    changes.extend(batch[section])
                else:
                    incomplete = True
            if len(changes) != batch.get("numberOfChanges"):
                incomplete = True
            if incomplete and "incomplete change batch" not in problems:
                problems.append("incomplete change batch")
            for item in changes:
                try:
                    key = item["cveId"]
                    if not CVE_RE.fullmatch(key):
                        raise ValueError("invalid record id")
                    updated = stamp(item["dateUpdated"]).isoformat()
                    if updated > completed.get(key,""):
                        pending[key] = max(pending.get(key,""), updated)
                except (KeyError,TypeError,ValueError):
                    incomplete = True
                    if "invalid change item" not in problems:
                        problems.append("invalid change item")
            # Batches are newest first. Only advance up to the clean predecessor
            # of the oldest incomplete batch, never past an unverified change.
            if incomplete and seen >= repair_from:
                barrier = seen
                cursor = since
            elif barrier is None or seen < barrier:
                if incomplete:
                    expired.append(seen)
                cursor = max(cursor,seen)
    except HistoryGap as exc:
        if oldest is None:
            problems.append(f"change log incomplete ({exc})")
        else:
            # A cursor immediately before the oldest timestamp leaves no
            # representable interval unaccounted for on a subsequent retry.
            if oldest - since > timedelta.resolution:
                problems.append(f"change log gap from {since.isoformat()} to {oldest.isoformat()} "
                                f"not recovered ({exc})")
            if cursor == since:
                # Even the oldest batch needs repair. Keep it in the next scan.
                cursor = oldest - timedelta.resolution
    except Exception as exc:
        problems.append("change log incomplete ("+type(exc).__name__+")")
        cursor = since
    if expired and cursor >= max(expired):
        problems.append(f"change log gap: {len(expired)} incomplete batch(es) from "
                        f"{min(expired).isoformat()} to {max(expired).isoformat()} not recovered")
    retry_log = barrier is not None or (cursor == since and bool(problems))

    facts, failed, reads = [], 0, 0
    deferred = set()
    def accept(key, obj):
        meta = obj["cveMetadata"]
        if meta["cveId"] != key or stamp(meta["dateUpdated"]) < stamp(pending[key]):
            raise ValueError("record differs from index")
        if stamp(meta["dateUpdated"]) > now:
            raise ValueError("future record")
        try:
            facts.extend(parse(obj,opts))
        except partial as exc:
            facts.extend(exc.facts)
            problems.append(str(exc))
            deferred.add(key)
            pending[key] = pending.pop(key)
            return
        if retry_log:
            completed[key] = pending[key]
        del pending[key]

    days = {}
    for key, updated in pending.items():
        if not CVE_RE.fullmatch(key):
            raise ValueError("invalid pending identifier")
        days.setdefault(updated[:10],[]).append(key)
    # The cumulative archive can lag the log. Fall back to individual changed records.
    archives = dict(state.get("archives", {}))
    for day in sorted(days,reverse=True)[:opts["max_pages"]]:
        if not opts.get("archive_template") or len(days[day]) <= opts["bulk_after"]:
            continue
        try:
            release = hourly_archive(opts, day, now, archives.get(day, 0), timeout)
            if release is None:
                continue
            hour, data = release
            with zipfile.ZipFile(BytesIO(data)) as archive:
                for key in days[day]:
                    try:
                        accept(key,snapshot(archive,key))
                    except (ValueError,KeyError,TypeError,AttributeError,zipfile.BadZipFile):
                        continue
            archives[day] = hour
        except Exception as exc:
            problems.append(f"archive {day} failed ({type(exc).__name__})")

    # Alternate so neither queue can hit the failure cutoff before the other
    # gets a turn. A single-read budget must still advance the backlog.
    fresh, retries = [], []
    for key, updated in pending.items():
        if key not in deferred:
            (retries if prior.get(key) == updated else fresh).append(key)
    queued = len(pending)
    for key in chain.from_iterable(zip_longest(retries, fresh)):
        if key is None:
            continue
        if reads >= opts["max_records"] or failed >= 3:
            break
        if reads:
            time.sleep(opts["pause_seconds"])
        reads += 1
        url = opts["record_base"] + key[4:8]+"/"+key[9:-3]+"xxx/"+key+".json"
        try:
            accept(key,json.loads(feed_io.read_feed(url,timeout)))
            failed = 0
        except Exception:
            failed += 1
            pending[key] = pending.pop(key)  # do not let a bad record starve the next batch
    checkpoint = {"cursor":cursor.isoformat(), "pending":pending}
    if pending:
        # Wake the watcher early only when the read cap alone stopped us.
        if not problems and reads == opts["max_records"] and queued - len(pending) == reads:
            checkpoint["backlog"] = True
        problems.append(f"{len(pending)} changed records awaiting retry")
    if archives or "archives" in state:
        remaining = {date[:10] for date in pending.values()}
        checkpoint["archives"] = {day: hour for day, hour in archives.items() if day in remaining}
    if retry_log or "completed" in state:
        checkpoint["completed"] = completed if retry_log else {}
    return facts, problems, checkpoint
