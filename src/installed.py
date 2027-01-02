"""Read the private list of versions we run. No network, no delivery and no decision about alerts.

A mistake in this file must never stop the watcher or hide an alert. Whatever cannot be used is left out,
which makes the version unknown, and is reported as a note. Notes name products and dates, never versions."""
import json
from dataclasses import dataclass, field
from datetime import date, timedelta

import project_layout
from config_keys import check_keys, unique_options
from version_claims import number

DEFAULT_FILE = "installed.local.json"
VALID_DAYS = 30
REMIND_DAYS = 7


@dataclass
class View:
    """`current` decides new issues. `known` also keeps lists that have only expired or become unreadable,
    so that alone cannot reopen a decision that was right when it was made."""
    current: dict = field(default_factory=dict)
    known: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    lines: list = field(default_factory=list)      # for local commands only


def _day(value):
    return date.fromisoformat(value) if isinstance(value, str) and len(value) == 10 else None


def support_end(product, version):
    """The catalog's end of support for the release branch of this version, or None when it has none."""
    parts = number(version) or ()
    dates = product.get("support_ends", {})
    for size in range(len(parts), 0, -1):
        found = dates.get(".".join(map(str, parts[:size])))
        if found:
            return _day(found)
    return None


def supported(entry, day):
    """(version, whether its vendor supported it on that day) for every version of a saved entry."""
    return [(text, bool(end) and day <= end) for text, end in entry["versions"]]


def _entry(saved, product):
    """(usable entry, last valid day). Raises ValueError naming what is wrong, without the versions."""
    if product is None:
        raise ValueError("this product is not in the catalog")
    labels, versions = saved.get("labels"), saved.get("versions")
    if not isinstance(labels, list) or not labels or not all(isinstance(v, str) and v.strip() for v in labels):
        raise ValueError("labels needs the product names publishers use")
    if not isinstance(versions, list) or not versions:
        raise ValueError("versions needs at least one version")
    try:
        checked = _day(saved.get("checked"))
    except ValueError:
        checked = None
    if not checked:
        raise ValueError("checked needs a date such as 2026-12-31")
    days = saved.get("valid_days", VALID_DAYS)
    if type(days) is not int or not 1 <= days <= 366:
        raise ValueError("valid_days needs a whole number from 1 to 366")
    rows = []
    for item in versions:
        item = {"version": item} if isinstance(item, str) else item
        text = item.get("version") if isinstance(item, dict) else None
        if number(text) is None:
            raise ValueError("every version must be exact, such as 8.3.38")
        try:
            end = _day(item["support_ends"]) if "support_ends" in item else support_end(product, text)
        except ValueError:
            end = None
        if "support_ends" in item and not end:
            raise ValueError("support_ends needs a date such as 2027-12-31")
        rows.append([text.strip(), end.isoformat() if end else ""])
    return {"labels": [v.strip().casefold() for v in labels], "versions": rows,
            "checked": checked.isoformat()}, checked + timedelta(days=days)


def read(path, required, products, remembered, now):
    """`required` means the settings name this file, so its absence is worth reporting."""
    view = View()
    today = now.date()
    if not path.is_file():
        if required or remembered:
            view.notes.append(f"Installed versions: {path.name} is missing. Every version is unknown.")
            view.lines.append(f"{path.name} is missing, so every version is unknown")
        # A file that has gone says nothing about whether the versions changed.
        view.known = dict(remembered)
        return view
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_options)
        if not isinstance(document, dict) or not isinstance(document.get("products"), dict):
            raise ValueError("it needs a products object")
        schema = json.loads((project_layout.SCHEMAS / "installed.schema.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        view.notes.append(f"Installed versions: {path.name} cannot be read. Every version is unknown.")
        view.lines.append(f"{path.name} cannot be read, so every version is unknown")
        view.known = dict(remembered)
        return view
    catalog = {p["name"]: p for p in products}
    for name, saved in document["products"].items():
        try:
            check_keys({"products": {name: saved}}, schema, path.name)
            if not isinstance(saved, dict):
                raise ValueError("it needs an object")
            entry, last = _entry(saved, catalog.get(name))
        except (ValueError, TypeError, AttributeError, OverflowError) as exc:
            view.notes.append(f"Installed versions: {name} cannot be used and is unknown. Run --check for the reason.")
            view.lines.append(f"{name}: not used, {exc}")
            if name in remembered:
                view.known[name] = remembered[name]
            continue
        if saved.get("complete") is not True:
            view.lines.append(f"{name}: not used, the list is not confirmed as complete")
            continue
        if _day(entry["checked"]) > today:
            view.lines.append(f"{name}: not used until {entry['checked']}, the date it was checked")
            view.notes.append(f"Installed versions: {name} has a checked date in the future and is unknown until then.")
            if name in remembered:
                view.known[name] = remembered[name]
            continue
        view.known[name] = entry
        if today > last:
            view.lines.append(f"{name}: expired on {last}")
            view.notes.append(f"Installed versions: the {name} list expired on {last}. New issues are treated as unknown.")
            continue
        view.current[name] = entry
        unsupported = sum(not known for _, known in supported(entry, today.isoformat()))
        view.lines.append(f"{name}: {len(entry['versions'])} version(s), checked {entry['checked']}, valid until {last}"
                          + (f", {unsupported} without a known support date" if unsupported else ""))
        if (last - today).days < REMIND_DAYS:
            view.notes.append(f"Installed versions: check the {name} list again by {last}.")
    return view
