"""Select local catalog products from dated Farpoint exports. No network or delivery."""
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from config_keys import unique_options
from evidence_store import parse_dt

ERROR_SOURCE = "Farpoint inventory"


def label(value):
    return isinstance(value, str) and bool(value.strip()) and value.isprintable()


def settings(block, defaults, catalog):
    inputs = block.get("inputs") if isinstance(block, dict) else None
    if not isinstance(inputs, dict) or len(inputs) != 1:
        raise ValueError("inventory.inputs needs one named Farpoint input")
    name, opts = next(iter(inputs.items()))
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not isinstance(opts, dict):
        raise ValueError("inventory.inputs needs a simple name and an object")
    if opts.get("kind") != "farpoint":
        raise ValueError("inventory input kind must be farpoint")
    path = opts.get("path")
    if not label(path) or Path(path).name.casefold() == "credentials.json":
        raise ValueError("inventory path must identify a local Farpoint assets export")
    for key in ("max_age_days", "review_after_days"):
        value = opts.get(key, opts.get("max_age_days"))
        if type(value) not in (int, float) or value <= 0 or isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"inventory {key} needs a finite positive number")
    changes = opts.get("technologies", {})
    if not isinstance(defaults, dict) or not isinstance(changes, dict):
        raise ValueError("inventory technologies must be a mapping")
    mapping = {**defaults, **changes}
    for tech, target in mapping.items():
        if not label(tech) or not (label(target) or target is None and tech in changes):
            raise ValueError(f"inventory technologies entry {tech!r} needs a product name or user block")
        if tech in changes and target is not None and target not in catalog:
            raise ValueError(f"inventory technologies entry {tech!r} names unknown product {target!r}")
    return name, opts, mapping


def timestamp(value):
    return parse_dt(value) if isinstance(value, str) else None


def validate_memory(data):
    if not isinstance(data, dict):
        raise ValueError("invalid inventory state")
    if not data:
        return
    for key in ("file_date", "review"):
        if key not in data:
            raise ValueError(f"missing inventory {key}")
    sightings = data.get("sightings")
    if (not label(data.get("name")) or not isinstance(sightings, dict)
            or not all(label(k) and timestamp(v) for k, v in sightings.items())
            or any(data.get(key) is not None and not timestamp(data[key]) for key in ("newest", "file_date"))
            or type(data.get("invalid")) is not int or type(data.get("read")) is not bool
            or type(data.get("review")) not in (int, type(None))):
        raise ValueError("invalid inventory memory or read status")


def freshness(stamp, now, limit):
    if not stamp:
        return "unknown freshness", True
    age = (now - stamp).total_seconds() / 86400
    problem = "stale" if age > limit else "future date" if age < 0 else "fresh"
    return f"{problem} (age {age:.3f} days)", problem != "fresh"


def health(data, name, opts, now):
    if data.get("name") != name:
        print("Inventory has no applied read for this input.")
        return True
    age, warning = freshness(timestamp(data["file_date"]), now, opts["max_age_days"])
    status = "read" if data["read"] else "unreadable"
    review = data["review"] if data["review"] is not None else "unavailable"
    print(f"Inventory {name}: {status}, invalid={data['invalid']}, {age}, review={review}")
    return warning or not data["read"] or bool(data["invalid"])


@dataclass
class Projection:
    name: str
    memory: dict
    counts: Counter = field(default_factory=Counter)
    dates: dict = field(default_factory=dict)
    present: set = field(default_factory=set)
    unmapped: set = field(default_factory=set)
    reasons: dict = field(default_factory=lambda: defaultdict(list))
    review: set = field(default_factory=set)
    notes: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def reason(self, product):
        details = []
        for tech in self.reasons.get(product, ()):
            suffix = "" if tech in self.present else " (absent from current read)"
            details.append(f"{tech} last seen {self.dates[tech].isoformat()}{suffix}")
        if not details:
            return ""
        status = "due for review" if product in self.review else "no review due"
        return f"inventory {self.name}, {status}: " + ", ".join(details)

    def report(self):
        fields = ("admitted", "retained", "unmapped", "blocked", "archived", "too old",
                  "invalid", "missing date", "invalid date", "future", "malformed")
        print(f"Inventory {self.name}: " + ", ".join(f"{k}={self.counts[k]}" for k in fields))
        for note in self.notes:
            print(" ", note)
        for error in self.errors:
            print("WARNING:", error)
        if not self.review:
            print("Review monitoring:", "none" if self.memory["newest"] else "unavailable")
        for product in sorted(self.review):
            print(f"Review monitoring: {product}, newest inventory {self.memory['newest']}. "
                  f"Add to run or set these technologies to null: {', '.join(self.reasons[product])}")


def export_object(pairs):
    """Treat a duplicate key like any other malformed object at its own level."""
    try:
        return unique_options(pairs)
    except ValueError:
        return None


def direct_rows(path, now, counts):
    """Reduce the export to the newest direct timestamp per name and file-wide date."""
    with path.open(encoding="utf-8-sig") as stream:
        doc = json.load(stream, object_pairs_hook=export_object)
    rows = doc.get("fingerprints", []) if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise ValueError("invalid fingerprints")
    latest, observed = None, {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("tech"), list):
            counts["malformed"] += 1
            continue
        archive = row.get("archived")
        if isinstance(archive, dict) and isinstance(archive.get("tech"), list):
            counts["archived"] += len(archive["tech"])
        stamp = timestamp(row.get("last_seen"))
        if not stamp:
            counts["invalid date" if "last_seen" in row else "missing date"] += 1
            continue
        if stamp > now:
            counts["future"] += 1
            continue
        names = [item.get("name") if isinstance(item, dict) else None for item in row["tech"]]
        if not all(map(label, names)):
            counts["malformed"] += 1
            names = [name for name in names if label(name)]
            if not names:
                continue
        latest = max(latest or stamp, stamp)
        for tech in names:
            observed[tech] = max(observed.get(tech, stamp), stamp)
    counts["invalid"] = sum(counts[k] for k in ("malformed", "future", "invalid date", "missing date"))
    return latest, observed


def read_export(view, path, opts, now):
    memory = view.memory
    try:
        latest, observed = direct_rows(path, now, view.counts)
    except (OSError, ValueError, RecursionError, OverflowError):
        latest, observed = None, {}
        memory["read"] = False
        view.errors.append(f"{ERROR_SOURCE}: unreadable Farpoint export")
    memory["file_date"] = latest.isoformat() if latest else None
    memory["invalid"] = view.counts["invalid"]
    if memory["invalid"]:
        view.errors.append(f"{ERROR_SOURCE}: incomplete read, invalid={memory['invalid']}")
    age, warning = freshness(latest, now, opts["max_age_days"])
    if warning and memory["read"]:
        view.errors.append(f"{ERROR_SOURCE}: {age}")
    return latest, observed


def admit(view, previous, observed, mapping, catalog, now, limit):
    """Only blocked or retired names can withdraw an admitted sighting."""
    view.dates = {tech: timestamp(date) for tech, date in previous.get("sightings", {}).items()
                  if mapping.get(tech)}
    view.present = set(observed)
    missing = {tech for tech, target in mapping.items() if target and target not in catalog}
    relevant = missing & (view.present | view.dates.keys())
    for tech in sorted(relevant):
        view.notes.append(f"{tech}: catalog lacks {mapping[tech]}")
    if missing - relevant:
        view.notes.append(f"{len(missing - relevant)} other default mappings lack a catalog target")
    admitted = set()
    for tech, stamp in observed.items():
        if tech not in mapping or tech in missing:
            view.unmapped.add(tech)
            view.counts["unmapped"] += 1
            if tech not in missing:
                view.notes.append(f"Unmapped: {tech}")
        elif mapping[tech] is None:
            view.counts["blocked"] += 1
        elif (now - stamp).total_seconds() / 86400 > limit:
            view.counts["too old"] += 1
        else:
            admitted.add(tech)
            view.dates[tech] = max(view.dates.get(tech, stamp), stamp)
    view.counts.update({"admitted": len(admitted), "retained": len(view.dates.keys() - admitted)})
    view.memory["sightings"] = {tech: stamp.isoformat() for tech, stamp in view.dates.items()}


def project(source, base, previous, catalog, manual, now):
    name, opts, mapping = source
    if previous.get("name") != name:
        previous = {}
    memory = {"name": name, "read": True}
    view = Projection(name, memory)
    latest, observed = read_export(view, base / opts["path"], opts, now)
    newest = max(filter(None, (latest, timestamp(previous.get("newest")))), default=None)
    memory["newest"] = newest.isoformat() if newest else None
    admit(view, previous, observed, mapping, catalog, now, opts["max_age_days"])
    for tech, target in opts.get("technologies", {}).items():
        if target is None:
            view.notes.append(f"{tech}: blocked")
        elif tech not in view.dates:
            view.notes.append(f"{tech}: no admitted sighting for {target}")
    for tech in sorted(view.dates):
        target = mapping[tech]
        if target in catalog:
            if catalog[target].get("enabled", True):
                view.reasons[target].append(tech)
            else:
                view.notes.append(f"{tech}: {target} is disabled")
    if newest:
        limit = opts.get("review_after_days", opts["max_age_days"])
        for product, names in view.reasons.items():
            last = max(view.dates[tech] for tech in names)
            if product not in manual and (newest - last).total_seconds() / 86400 > limit:
                view.review.add(product)
    memory["review"] = len(view.review) if newest else None
    return view
