"""Products of watched vendors that no watched product matches, grouped into questions a person can answer.

Reports only. Nothing here can add a product, set evidence aside or change an alert. The caller decides what
matches. This module names, groups and prints."""
import re

DAYS = 365
COMPANY_FORM = re.compile(r"[,. ]+(?:corporation|corp|inc|ltd|llc|gmbh|foundation)\.?$", re.I)
ANSWER_FIELDS = ("vendor", "product")      # an answer is about a name, never about a rating or a date


def same_name(vendor, label):
    """One key for the releases and spellings of a product: no vendor, no versions, no punctuation."""
    words = re.findall(r"[^\W_]+(?:[.-][^\W_]+)*", label.casefold())
    own = set(re.findall(r"[^\W_]+", vendor.casefold()))
    return " ".join(w for w in words if w not in own and not re.search(r"\d", w)) or label.casefold()


def group(rows):
    """Rows are (kind, group, vendor, label, {flaw: date or None}). One entry per question, narrowed ones first."""
    found = {}
    for kind, heading, vendor, label, flaws in rows:
        names, seen = found.setdefault((kind, COMPANY_FORM.sub("", heading)), ({}, {}))
        for name in label.split(", "):      # some publishers put a whole list into one label
            key = same_name(vendor, name)
            # The shortest spelling reads best, and a name without a version best of all.
            names[key] = min(names.get(key, name), name, key=lambda n: (bool(re.search(r"\d", n)), len(n), n))
        seen.update(flaws)
    result = []
    for (kind, heading), (names, flaws) in found.items():
        latest = max(flaws, key=lambda vid: (flaws[vid].isoformat() if flaws[vid] else "", vid))
        result.append({"kind": kind, "group": heading, "keys": sorted(names), "names": sorted(names.values()),
                       "flaws": len(flaws), "latest": latest,
                       "date": flaws[latest].date().isoformat() if flaws[latest] else None})
    return sorted(result, key=lambda g: (g["kind"] != "narrowed", -g["flaws"], g["group"]))


def validate(settings, validate_condition):
    """Raise ValueError naming a mistake in the answers."""
    days = settings.get("days", DAYS)
    if type(days) is not int or not 1 <= days <= 36500:
        raise ValueError("skipped_names.days must be a whole number from 1 to 36500")
    answers = settings.get("not_used", [])
    if not isinstance(answers, list):
        raise ValueError("skipped_names.not_used must be a list")
    for number, entry in enumerate(answers, 1):
        where = f"skipped_names.not_used entry {number}"
        if not isinstance(entry, dict) or "when" not in entry:
            raise ValueError(f"{where}: needs a 'when' condition")
        for key in ("name", "reason"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                raise ValueError(f"{where}: needs a {key}")
        validate_condition(entry["when"], where)
        if not _fields(entry["when"]) <= set(ANSWER_FIELDS):
            raise ValueError(f"{where}: 'when' can only use vendor and product")


def _fields(condition):
    if "field" in condition:
        return {condition["field"]}
    parts = [condition["not"]] if "not" in condition else condition.get("all", condition.get("any", []))
    return set().union(*map(_fields, parts))


def line(entry, limit=4):
    """One question as short text."""
    names = entry["names"]
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    what = ("your own entry leaves out" if entry["kind"] == "narrowed" else
            f"{entry['flaws']} exploited flaw{'s' if entry['flaws'] != 1 else ''}, latest {entry['latest']}")
    return f"{entry['group']}: {what}: " + ", ".join(names[:limit]) + more


def show(entries, days):
    for kind, title in (("narrowed", "Your own product entry leaves out names the shared catalog includes"),
                        ("exploited", f"Not watched, from vendors you watch, exploited in the last {days} days")):
        chosen = [e for e in entries if e["kind"] == kind]
        if chosen:
            print(title)
        for entry in chosen:
            print(f"  {entry['group']}  ({entry['flaws']} flaw(s), latest {entry['latest']}"
                  + (f" on {entry['date']})" if entry["date"] else ")"))
            for name in entry["names"]:
                print(f"    {name}")
    if entries:
        print("To watch one, add its product to run or widen your own entry in products.\n"
              "If you do not run it, add an entry to skipped_names.not_used. See docs/INVENTORY.md.")
    else:
        print("No product name was skipped.")
