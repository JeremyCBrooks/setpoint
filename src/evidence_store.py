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


TRANSIENT = ("_rule_time", "_first_report")  # facts about this run, never stored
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


def latest_change(left, right):
    if not left or not right:
        return left or right
    return max(left, right, key=parse_dt)


def merge_flaw_history(flaws, alias, vid):
    """Linking identifiers must neither invent a score revision nor lose one."""
    if alias not in flaws:
        return
    old = flaws.pop(alias)
    if vid not in flaws:
        flaws[vid] = old
        return
    current = flaws[vid]
    first = old.get("first_seen_at")
    if first and (not current.get("first_seen_at") or parse_dt(first) < parse_dt(current["first_seen_at"])):
        current["first_seen_at"] = first
    # Keep the latest observed change for equal scores. A baseline has no change date.
    if old.get("cvss") is not None:
        if current.get("cvss") is None or old["cvss"] > current["cvss"]:
            current.update(cvss=old["cvss"], cvss_changed_at=old.get("cvss_changed_at"))
        elif old["cvss"] == current["cvss"]:
            current["cvss_changed_at"] = latest_change(current.get("cvss_changed_at"), old.get("cvss_changed_at"))
    for key in ("lead", "confirmation_learned_at"):
        if key in old:
            current.setdefault(key, old[key])
    ratings = current.setdefault("ratings", {})
    for key, scores in old.get("ratings", {}).items():
        known = ratings.setdefault(key, {})
        for score, changed in scores.items():
            known[score] = latest_change(known.get(score), changed)


def withdraw_renamed(state, facts):
    """When an advisory stops naming a CVE, withdraw the products it had filed under that CVE.
    An advisory read under its own number is never an alias of the CVE."""
    withdrawn = {}
    for row in facts:
        if "names_cve" not in row:
            continue
        state.get("aliases", {}).pop(row["id"], None)
        for old in state.get("evidence", {}).get(row["id"], ()):
            cve = old.get("names_cve")
            if cve and cve != row["names_cve"] and record_key(old)[::2] == record_key(row)[::2]:
                withdrawn[cve, record_key(row)] = {
                    **row, "id": cve, "pairs": [], "names_cve": "", "exploited_sources": [], "exploited_since": {},
                    "exploited_at": None, "exploited_first_at": None, "retract_document": True}
    return [*facts, *withdrawn.values()]


def reconcile_ids(state, facts):
    """Only a one-to-one vendor-to-CVE association can inherit a previous notification."""
    facts = withdraw_renamed(state, facts)
    aliases = issue_identity.official_aliases(state, facts)
    for alias, vid in aliases.items():
        if not vid:
            continue
        history = state.setdefault("evidence", {})
        for old in history.pop(alias, []):
            history.setdefault(vid, []).append(canonical_record(old, vid))
        first = state.get("first_observed", {})
        if alias in first:
            stamp = first.pop(alias)
            if vid not in first or parse_dt(stamp) < parse_dt(first[vid]):
                first[vid] = stamp
        merge_flaw_history(state.get("flaws", {}), alias, vid)
        unresolved = state.get("unresolved", {})
        if alias in unresolved:
            unresolved.setdefault(vid, unresolved.pop(alias))
        held = state.get("held", {})
        for product, entry in held.pop(alias, {}).items():
            known = held.setdefault(vid, {}).get(product)
            # Nothing may displace an alert that is still held back.
            if not known or known.get("ended") and not entry.get("ended"):
                held[vid][product] = entry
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
    # Untouched issues may never be refreshed again. Only retire evidence with an
    # explicit expiry, since an old product match can still support a new listing.
    if state.get("_expiry_check", state.get("last_run") or "")[:10] != now.date().isoformat():
        state["_expiry_check"] = now.isoformat()
        for vid, saved in list(history.items()):
            kept = [row for row in saved if not expired_score(row, now, source_options)]
            if not kept:
                del history[vid]
            elif len(kept) != len(saved):
                history[vid] = kept
    first = state.setdefault("first_observed", {})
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
        # A source's first record of an issue cannot show what that source said before.
        held = {source for source, _, _ in previous}
        for (source, _, _), rows in groups.items():
            for row in rows:
                row.pop("_first_report", None)
                if source not in held:
                    row["_first_report"] = True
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
        # Affected versions alone are kept, but they are no news about the issue.
        silent = all(row.get("versions_only") for key, rows in groups.items()
                     for row in [*rows, *previous.get(key, ())])
        # Revisions replace snapshots even before a product is watched. Keep the issue's
        # own clock, seeding it from any older snapshots still available on disk.
        if vid not in first and not silent:
            dates = [r["observed_at"] for rows in previous.values() for r in rows
                     if r.get("observed_at") and not r.get("versions_only")]
            dates.extend(r.get("observed_at") or now for rows in groups.values() for r in rows)
            first[vid] = min(dates).isoformat()
        incoming_counts = {key: len(rows) for key, rows in groups.items()}
        for key, rows in groups.items():
            old = previous.get(key, [])
            incomplete = any(r.get("_partial") for r in rows)
            for row in rows:
                row.pop("_partial", None)
                if old and not row.get("retract_document") and not row.get("versions_only") and not any(v and p for v, p in row["pairs"]):
                    row["pairs"] = list(dict.fromkeys(pair for prior in old for pair in prior["pairs"]))
                # Identical responses do not reset the first observation of this revision.
                comparable = {k: v for k, v in row.items() if k not in ("observed_at", *TRANSIENT)}
                previous_date = next((prior.get("observed_at") for prior in old if unchanged(prior, comparable)), None)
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
                saved = {k: v for k, v in row.items() if k not in TRANSIENT}
                for key in DATE_FIELDS:
                    if saved.get(key):
                        saved[key] = saved[key].isoformat()
                saved["exploited_since"] = {k: d.isoformat() for k, d in _since(row).items() if d}
                if index < incoming_counts.get(group_key, 0):
                    state["_inputs"].append(saved)
                if row.get("retract_document") or expired_score(row, now, source_options):
                    continue
                history[vid].append(saved)
                if not silent and usable_evidence(row, now, source_options, explicit):
                    yield row
        if not history[vid]:
            del history[vid]


def unchanged(prior, comparable):
    """Whether a source repeats what it said. Evidence saved before affected versions were kept has none,
    and reading them for the first time is not a revision."""
    same = {k: v for k, v in prior.items() if k != "observed_at"}
    if "version_claims" not in same:
        comparable = {k: v for k, v in comparable.items() if k != "version_claims"}
    return same == comparable


def expired_score(row, now, source_options):
    if not row.get("daily_score"):
        return False
    days = (source_options or {}).get(row["sources"][0], {}).get("max_age_days")
    updated = row["updated"]
    if isinstance(updated, str):
        updated = parse_dt(updated)
    return days is not None and (now - updated).total_seconds() > 86400 * days


def usable_evidence(row, now, source_options, explicit):
    """Apply the same subscription and freshness checks to new and stored facts."""
    name = row["sources"][0]
    options = (source_options or {}).get(name, {})
    if source_options is not None and (explicit or row.get("advisory_source")) and name not in source_options:
        return False
    if row.get("registry_source") and not options.get("_registered"):
        return False
    # CSAF emits one product per record. Keep the raw claim for audit and
    # reconsider it if the reviewed exception is removed or the document changes.
    if row.get("document_scoped") and len(row["pairs"]) == 1:
        for dispute in options.get("disputed_products", ()):
            if (row["link"] == dispute["document"] and row["updated"] == parse_dt(dispute["updated"])
                    and row["pairs"][0][1] in dispute["products"]):
                return False
    if row.get("ssvc_provider") and (row["ssvc_provider"] != options.get("ssvc_provider")
            or row["advisory_source"] != options.get("exploitation_source")):
        return False
    return options.get("enabled", True) and not row.get("retract_document") and not expired_score(row, now, source_options)
