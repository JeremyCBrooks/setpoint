"""Persist evidence revisions and reconcile newly identified issues before policy runs."""
import re
from datetime import datetime, timezone

import issue_identity


def parse_dt(value):
    if not value:
        return None
    s = re.sub(r"\s+", " ", str(value)).strip()
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        try:
            d = datetime.strptime(s, "%b %d, %Y, %I:%M:%S %p")  # EU database: "Dec 9, 2026, 9:57:49 PM"
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _since(f):
    """Per-catalog listing dates of one fact record (tolerates records made before this field existed)."""
    since = f.get("exploited_since")
    if since is None:
        when = f.get("exploited_first_at") or f.get("exploited_at")
        since = {name: when for name in f.get("exploited_sources", [])} if when else {}
    return since


DATE_FIELDS = ("published", "updated", "exploited_at", "exploited_first_at", "observed_at", "advised_at")


def restore_record(row):
    """Restore only typed dates and vendor pairs after a JSON round trip."""
    record = {**row, "pairs": [tuple(pair) for pair in row["pairs"]]}
    for key in DATE_FIELDS:
        if row.get(key):
            record[key] = parse_dt(row[key])
    record["exploited_since"] = {name: parse_dt(value) for name, value in row["exploited_since"].items()}
    return record


def canonical_record(row, identifier):
    if row["id"] == identifier:
        return row
    # The history database needs the identifier actually published at observation time.
    return {**row, "reported_id":row.get("reported_id",row["id"]), "id":identifier}


def reconcile_ids(state, facts):
    """Only a one-to-one vendor-to-CVE association can inherit a previous notification."""
    aliases = issue_identity.official_aliases(state, facts)
    for alias, vid in aliases.items():
        if not vid:
            continue
        history = state.setdefault("evidence", {})
        for old in history.pop(alias, []):
            history.setdefault(vid, []).append(canonical_record(old, vid))
        for field in ("flaws", "unresolved"):
            book = state.get(field, {})
            if alias in book:
                book.setdefault(vid, book.pop(alias))
        for book in state.get("listings", {}).values():
            if alias in book:
                book.setdefault(vid, book.pop(alias))
    for key, date in list(state["seen"].items()):
        tier, _, name = key.partition("|")
        if aliases.get(name):
            target = f"{tier}|{aliases[name]}"
            silent = state.get("_baseline_silent")
            if silent:
                if key not in silent:
                    silent.discard(target)
                elif target not in state["seen"]:
                    silent.add(target)
            state["seen"].setdefault(target, date)
    for batch in state.get("pending", {}).values():
        for a in batch:
            a["id"] = aliases.get(a["id"]) or a["id"]
    return [canonical_record(row, issue_identity.resolve(aliases,row["id"])) for row in facts]


def record_key(row):
    # A combined catalog can supply several independent listings for the same ID.
    document = issue_identity.canonical_url(row["link"]) if row.get("document_scoped") else ""
    return (row["sources"][0], tuple(row["exploited_sources"]) if row.get("listing_complete") else (), document)


def remember_evidence(state, facts, now, source_options, explicit=False):
    """Keep the latest snapshot per source and catalog. Reassess only IDs touched in this run."""
    history = state.setdefault("evidence", {})
    incoming = {}
    for row in facts:
        if row["id"]:
            group = incoming.setdefault(row["id"], {}).setdefault(record_key(row), [])
            if row not in group:
                group.append(dict(row))
    for vid, groups in incoming.items():
        previous = {}
        document_sources = {source for source, _, link in groups if link}
        for saved in history.get(vid, []):
            row = restore_record(saved)
            # Older snapshots predate document scoping. Match their original
            # links so a revision replaces its own rows without losing siblings.
            if row["sources"][0] in document_sources and row.get("link"):
                row["document_scoped"] = True
            previous.setdefault(record_key(row), []).append(row)
        # A withdrawal without a prior claim changes nothing, even if this
        # ID has unrelated evidence. Affirmative rows win within one document.
        for key, rows in list(groups.items()):
            if any(row.get("retract_document") for row in rows):
                claims = [row for row in rows if not row.get("retract_document")]
                if claims:
                    groups[key] = claims
                elif key not in previous:
                    del groups[key]
        if not groups:
            continue
        incoming_counts = {key: len(rows) for key, rows in groups.items()}
        for key, rows in groups.items():
            old = previous.get(key, [])
            incomplete = any(r.get("_partial") for r in rows)
            for row in rows:
                row.pop("_partial", None)
                if old and not row.get("retract_document") and not any(v and p for v, p in row["pairs"]):
                    row["pairs"] = list(dict.fromkeys(pair for prior in old for pair in prior["pairs"]))
                # Identical responses do not reset the first observation of this revision.
                comparable = {k: v for k, v in row.items() if k not in ("observed_at", "_rule_time")}
                previous_date = next((prior.get("observed_at") for prior in old
                                      if {k: v for k, v in prior.items() if k != "observed_at"} == comparable), None)
                row["observed_at"] = row.get("observed_at") or previous_date or now
            if incomplete:
                # A missing page cannot retract other bulletins. An identified
                # revision of the same bulletin still replaces its older copy.
                updated = {issue_identity.canonical_url(r["link"]) for r in rows if r.get("link")} - {""}
                rows.extend(r for r in old if r.get("advisory_source")
                            and issue_identity.canonical_url(r.get("link", "")) not in updated
                            and r not in rows)
            previous[key] = rows
        history[vid] = []
        for group_key, rows in previous.items():
            for index, row in enumerate(rows):
                saved = {k: v for k, v in row.items() if k != "_rule_time"}
                for key in DATE_FIELDS:
                    if saved.get(key):
                        saved[key] = saved[key].isoformat()
                saved["exploited_since"] = {k: d.isoformat() for k, d in _since(row).items() if d}
                if index < incoming_counts.get(group_key, 0):
                    state["_inputs"].append(saved)
                if row.get("retract_document"):
                    continue
                history[vid].append(saved)
                name = row["sources"][0]
                options = (source_options or {}).get(name, {})
                if source_options is not None and (explicit or row.get("advisory_source")) and name not in source_options:
                    continue
                if row.get("registry_source") and not options.get("_registered"):
                    continue
                if row.get("ssvc_provider") and (row["ssvc_provider"] != options.get("ssvc_provider")
                        or row["advisory_source"] != options.get("exploitation_source")):
                    continue
                if row.get("daily_score") and options.get("max_age_days") is not None:
                    if (now-row["updated"]).total_seconds() > 86400*options["max_age_days"]:
                        continue
                if options.get("enabled",True):
                    yield row
        if not history[vid]:
            del history[vid]
