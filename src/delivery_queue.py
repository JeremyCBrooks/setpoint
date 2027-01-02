"""Queue policy and validation shared by live delivery and replay."""
import re
from evidence_store import parse_dt
from issue_identity import CVE_RE
from feed_io import https


def is_new(alert, seen, conf):
    """Seen keys are 'tier|id'. With escalate_only, an equal or more urgent earlier alert silences this one."""
    if f"{alert['tier']}|{alert['id']}" in seen:
        return False
    if conf["escalate_only"]:
        rank = conf["tiers"][alert["tier"]]["rank"]
        return not any(f"{t}|{alert['id']}" in seen for t, d in conf["tiers"].items() if d["rank"] <= rank)
    return True


def by_urgency(alerts, tiers):
    """Most urgent tier first, newest first within a tier, each (tier, flaw) once."""
    unique = list({(a["tier"], a["id"]): a for a in alerts}.values())
    unique.sort(key=lambda a: a.get("date") or "", reverse=True)
    unique.sort(key=lambda a: tiers[a["tier"]]["rank"])
    return unique


def alert_key(alert):
    return f"{alert['tier']}|{alert['id']}"


def collapse_escalations(batch, tiers):
    """Aliases may have made formerly unrelated queued alerts the same issue."""
    best = {}
    for alert in batch:
        if alert["tier"] in tiers:
            rank = tiers[alert["tier"]]["rank"]
            best[alert["id"]] = min(best.get(alert["id"], rank), rank)
    batch[:] = [a for a in batch if a["tier"] not in tiers
                or tiers[a["tier"]]["rank"] == best[a["id"]]]


def queue_for(channels, new, pending, tiers):
    """Keep failed and unavailable queues. A higher priority replaces a stale pending copy."""
    queues = {}
    for name in set(pending) | set(channels):
        old = pending.get(name, [])
        unknown = [a for a in old if a["tier"] not in tiers]
        waiting = [a for a in old if a["tier"] in tiers]
        upgrades = [a for a in new if name in channels or any(p["id"] == a["id"] for p in waiting)]
        waiting = [p for p in waiting if not any(a["id"] == p["id"] and
                   tiers[a["tier"]]["rank"] < tiers[p["tier"]]["rank"] for a in upgrades)]
        batch = by_urgency(waiting + upgrades, tiers) + unknown
        if channels.get(name, {}).get("exploited_only"):
            batch = [a for a in batch if a.get("exploited") is True]
        if batch:
            queues[name] = batch
    return queues


def delivery_groups(channel, batch, tiers):
    """Pack related chat entries without changing the IDs in the durable queue."""
    groups, active = [], {}
    for alert in batch:
        size = tiers[alert["tier"]].get("chat_group_size",1)
        link = alert.get("link","")
        rules = alert.get("rules")
        if (channel not in ("slack","teams") or size <= 1 or not alert.get("date")
                or not CVE_RE.fullmatch(alert["id"]) or not https(link)
                or any(c in link for c in "<>|()") or not isinstance(rules,list)
                or not rules or not all(isinstance(r,str) for r in rules)):
            groups.append([alert])
            continue
        key = (alert["tier"], alert["date"][:10], tuple(alert["stack"]), tuple(rules))
        # Bound variable link lengths as well as the number of IDs per card row.
        row, used = active.get(key, ([],0))
        length = len(link.encode()) + len(alert["id"]) + 6
        if not row or len(row) >= size or used + length > 900:
            row,used = [],0
            groups.append(row)
        row.append(alert)
        active[key] = row,used+length
    return groups


def delivery_pages(channel, batch, tiers, size):
    """Keep urgency order, separating retries with different email recipients."""
    page = []
    for group in delivery_groups(channel, batch, tiers):
        if page and (len(page) == size or group[0].get("email_retry") != page[0][0].get("email_retry")):
            yield page
            page = []
        page.append(group)
    if page or not batch:
        yield page


def validate_recipients(record, where):
    if "email_retry" in record:
        recipients = record["email_retry"]
        if not isinstance(recipients, list) or not recipients or not all(
                isinstance(key, str) and re.fullmatch("[0-9a-f]{64}", key) for key in recipients):
            raise ValueError(f"invalid {where}.email_retry")


def validate_alert(alert, where):
    if not isinstance(alert, dict):
        raise ValueError(f"invalid {where}")
    validate_recipients(alert, where)
    for key in ("id", "tier", "title", "link"):
        if not isinstance(alert.get(key), str) or (key in ("id", "tier") and not alert[key]):
            raise ValueError(f"invalid {where}.{key}")
    for key in ("stack", "why"):
        if not isinstance(alert.get(key), list) or not all(isinstance(x, str) for x in alert[key]):
            raise ValueError(f"invalid {where}.{key}")
    if "versions" in alert and (not isinstance(alert["versions"], list)
                                or not all(isinstance(x, str) for x in alert["versions"])):
        raise ValueError(f"invalid {where}.versions")
    if "reopened" in alert and not (isinstance(alert["reopened"], str) and parse_dt(alert["reopened"])):
        raise ValueError(f"invalid {where}.reopened")
    if alert.get("date") is not None and not isinstance(alert["date"], str):
        raise ValueError(f"invalid {where}.date")
    if "timeline" in alert and not isinstance(alert["timeline"], str):
        raise ValueError(f"invalid {where}.timeline")


def validate_delivery_state(state):
    beat = state.get("heartbeat", {})
    if not isinstance(beat, dict):
        raise ValueError("invalid heartbeat")
    validate_recipients(beat, "heartbeat")
    for key in ("alerts", "runs"):
        value = beat.get(key, 0)
        if type(value) is not int or value < 0:
            raise ValueError(f"invalid heartbeat.{key}")
    if beat.get("sent_at") is not None and not parse_dt(beat["sent_at"]):
        raise ValueError("invalid heartbeat.sent_at")
    for channel, batch in state.get("pending", {}).items():
        if not isinstance(batch, list):
            raise ValueError(f"invalid pending.{channel}")
        for index, alert in enumerate(batch):
            validate_alert(alert, f"pending.{channel}[{index}]")
