"""Remember alerts that were held back because of installed versions, so they can be reviewed and reopened.

The saved form is {issue: {product: entry}}. An entry is open until it has `ended`. This module decides
nothing about versions. It keeps what the rule engine decided."""
from datetime import timedelta

from delivery_queue import validate_alert
from evidence_store import parse_dt

KEEP_DAYS = 90      # ended entries, for review
FIELDS = ("tier", "since", "judged", "entry", "why", "reason")


def candidates(vid, hit, tiers, why):
    """The alerts hold entries stopped for one product, one per level."""
    for held, tier in ((h, t) for h in hit["holds"] for t in sorted(
            {rule["tier"] for rule, _ in h["stopped"]}, key=lambda t: tiers[t]["rank"])):
        rule, evidence = next(pair for pair in held["stopped"] if pair[0]["tier"] == tier)
        yield {"id": vid, "product": hit["product"]["name"], "entry": held["entry"],
               "announce": any(r["tier"] == rule["tier"] and r.get("send_on_first_run") for r, _ in held["stopped"]),
               "tier": rule["tier"], "why": why(rule, evidence), "title": (evidence.get("title") or "")[:220],
               "status": hit["version"]["status"], "reason": hit["version"]["reason"], "ranges": hit["version"]["ranges"]}


def active(held, vid):
    return {name for name, entry in held.get(vid, {}).items() if not entry.get("ended")}


def standing(held, vid):
    """{product: entry} for alerts that are held back now."""
    return {name: held[vid][name] for name in sorted(active(held, vid))}


def remember(held, holds, rank, now, judged, stopped_alert):
    """Keep the first date of an open hold. A more urgent level replaces the recorded one.
    The alert itself is kept too: later evidence can change what the rules see."""
    for hold in holds:
        entries = held.setdefault(hold["id"], {})
        old = entries.get(hold["product"])
        dates = {"since": now.isoformat(), "judged": judged[hold["id"]]}
        if old and not old.get("ended"):
            if rank[hold["tier"]] >= rank.get(old["tier"], float("inf")):
                continue
            dates = {"since": old["since"], "judged": old["judged"]}
        entries[hold["product"]] = {**{k: v for k, v in hold.items() if k not in ("id", "product", "announce")},
                                    **dates, "alert": stopped_alert(hold)}
    oldest = now - timedelta(days=KEEP_DAYS)
    for vid in list(held):
        for name, entry in list(held[vid].items()):
            if entry.get("ended") and parse_dt(entry["ended"]) < oldest:
                del held[vid][name]
        if not held[vid]:
            del held[vid]


def reopen(alert, entry, others, tiers, now, status):
    """Join alerts for the same issue that are still waiting, so none replaces another in the queue.
    `reopened` tells this alert apart from an earlier one for another product."""
    alert = {**alert, "reopened": now.isoformat()}
    day = entry["since"][:10]
    alert["why"] = [f"Held back on {day} because every installed version looked unaffected. That is no longer certain"
                    if entry.get("status") == "not_affected" != status else
                    f"Held back on {day} by the rules entry {entry['entry']!r}, which no longer covers it", *alert["why"]]
    for other in others:
        if other["tier"] in tiers and tiers[other["tier"]]["rank"] < tiers[alert["tier"]]["rank"]:
            alert["tier"] = other["tier"]
        for key in ("stack", "why", "rules", "versions"):
            merged = [*alert.get(key, []), *(x for x in other.get(key, []) if x not in alert.get(key, []))]
            if merged:
                alert[key] = merged
    return alert


def summary(held, since):
    """Lines for the daily message: counts only."""
    entries = [entry for products in held.values() for entry in products.values()]
    recent = sum(not since or parse_dt(e["since"]) > since for e in entries)
    still = sum(not e.get("ended") for e in entries)
    return [f"{recent} new alert(s) held back by the rules, {still} open. Run --held for the proof."] if entries else []


def show(held, tiers):
    rows = sorted(((entry["since"], vid, name, entry) for vid, products in held.items()
                   for name, entry in products.items()), reverse=True, key=lambda row: row[:3])
    if not rows:
        print("No alert has been held back.")
    for since, vid, name, entry in rows:
        label = tiers.get(entry["tier"], {}).get("label", entry["tier"])
        print(f"{since[:16].replace('T', ' ')}  {vid}  {name}  [{label}]  " + ("ENDED" if entry.get("ended") else "HELD"))
        print(f"  {entry.get('title') or 'no title'}")
        print(f"  Rule: {entry['why']}")
        print(f"  Proof: {entry['reason']}" + (f". Affected: {entry['ranges']}" if entry.get("ranges") else ""))
        if entry.get("ended"):
            print(f"  Ended {entry['ended'][:16].replace('T', ' ')}: {entry['ended_reason']}")


def validate(held, installed):
    if not isinstance(held, dict) or not isinstance(installed, dict):
        raise ValueError("invalid version hold mapping")
    for vid, products in held.items():
        for name, entry in products.items():
            if not all(isinstance(entry.get(key), str) for key in FIELDS) \
                    or not all(parse_dt(entry[key]) for key in ("since", "judged")) \
                    or any(entry.get(key) and not parse_dt(entry[key]) for key in ("ended", "ask_after")):
                raise ValueError(f"invalid version hold for {vid} {name}")
            validate_alert(entry.get("alert"), f"held.{vid}.{name}.alert")
    for name, entry in installed.items():
        if not isinstance(entry.get("labels"), list) or not isinstance(entry.get("versions"), list):
            raise ValueError(f"invalid installed versions for {name}")
