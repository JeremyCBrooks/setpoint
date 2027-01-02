#!/usr/bin/env python3
"""Patch-priority alarm: alert only when something in YOUR stack needs attention.

Run  python src/setpoint.py --help  for the options.

This script holds NO alert rules. It only:
  1. collects facts about flaws from the sources,
  2. tests them against the catalog, local product definitions and configured rules,
  3. delivers what the rules select (Teams, Slack, incident.io or email over SMTP).
Standard library only.
"""
import alert_history
import installed
import inventory
import issue_identity
import project_layout
import contextlib
from contextvars import ContextVar
import source_poll
import cve_changes
import public_data
import csaf_reader
import hashlib
import http.client
import json
import math
import os
import re
import smtplib
import ssl
import subprocess
import sys
import time
import traceback
import uuid
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from html import escape
from pathlib import Path

from alert_cli import USAGE, UsageError, parse_args
from config_keys import check_keys, unique_options
from delivery_queue import (delivery_pages, alert_key, by_urgency, collapse_escalations, is_new,
                            queue_for, validate_delivery_state)
from evidence_store import _since, parse_dt, reconcile_ids, remember_evidence, restore_record, usable_evidence
import feed_io
import source_registry
import publication_reader
import skipped_names
import version_claims
import version_holds
from advisory_feed import CVE_RE, READERS as ADVISORY_READERS, EmptyList, advisory_entries, expected_empty

CONFIGURED_TYPES = (*ADVISORY_READERS, "cisa")

USER_AGENT = "setpoint/2.0"
LOG_BYTES = 10 * 1024 * 1024
LOG_FILES = 5
TIMELINE_DOTS = {"yellow": "🟡", "red": "🔴"}


class ConfigError(Exception):
    pass


def record_url(template, identifier):
    return template.replace("{id}", urllib.parse.quote(str(identifier),safe=""))


def query_url(url, params):
    return url + ("&" if "?" in url else "?") + urllib.parse.urlencode(params)


class PartialSourceError(Exception):
    """A source returned some data but part of it failed; .facts holds what was collected."""
    def __init__(self, message, facts):
        super().__init__(message)
        self.facts = facts


# ---------- condition language (the only "logic" the rules can use) ----------

FIELDS = {"reported_packages", "assessment_source", "confidentiality_impact", "integrity_impact", "availability_impact",
          "assessment_description", "advisory_id_basis", "advisory_category", "advisory_signals", "advisory_text", "verified_at", "advisory_source", "advised_at", "id", "has_cve", "title", "description", "text", "vendor", "product", "sources", "published", "updated",
          "cvss", "severity", "epss", "exploited", "exploited_sources", "exploited_source_count", "exploited_at", "exploited_first_at", "exploited_listed_at",
          "exploited_confirmed_at", "exploited_first_sources", "in_cisa_kev", "ransomware", "publicly_disclosed", "attack_vector", "privileges_required",
          "cvss_changed_at", "first_seen_at",
          "user_interaction", "stack.name", "stack.tags", "stack.version_status"}
LIST_FIELDS = {"reported_packages", "advisory_signals", "exploited_sources", "exploited_first_sources", "sources", "stack.tags"}
VERSION_LOOKUPS = ("cve_org_versions", "nvd_versions")            # records that carry affected versions and nothing else
LIST_OPS = {"contains", "matches", "exists"}                      # the operators that make sense on them
_regex_cache = {}


def _rx(pattern):
    if pattern not in _regex_cache:
        _regex_cache[pattern] = re.compile(pattern, re.I)
    return _regex_cache[pattern]


def _fold(v):
    return v.casefold() if isinstance(v, str) else v


def _num(fn):
    def op(actual, value):
        return isinstance(actual, (int, float)) and not isinstance(actual, bool) and fn(actual, value)
    return op


def _matches(actual, value):
    patterns = value if isinstance(value, list) else [value]
    texts = actual if isinstance(actual, list) else [actual]
    return any(_rx(p).search(str(t)) for p in patterns for t in texts if t is not None)


def _contains(actual, value):
    if isinstance(actual, list):
        return _fold(value) in [_fold(a) for a in actual]
    return isinstance(actual, str) and str(value).casefold() in actual.casefold()


_decision_clock = ContextVar("decision_clock", default=None)


def clock():
    """The engine's idea of 'now'. Date tests are relative to it, so the back test can replay history."""
    return _decision_clock.get() or datetime.now(timezone.utc)


@contextlib.contextmanager
def clock_set(when):
    """Run a block with the engine's clock fixed at `when`."""
    token = _decision_clock.set(when)
    try:
        yield
    finally:
        _decision_clock.reset(token)


def _age_days(actual):
    return (clock() - actual).total_seconds() / 86400 if isinstance(actual, datetime) else None


OPS = {
    "==": lambda a, v: _fold(a) == _fold(v),
    "!=": lambda a, v: _fold(a) != _fold(v),
    ">": _num(lambda a, v: a > v), ">=": _num(lambda a, v: a >= v),
    "<": _num(lambda a, v: a < v), "<=": _num(lambda a, v: a <= v),
    "matches": _matches,
    "contains": _contains,
    "in": lambda a, v: _fold(a) in [_fold(x) for x in v],
    "exists": lambda a, v: (a not in (None, "", [])) == bool(v),
    "within_days": lambda a, v: _age_days(a) is not None and _age_days(a) <= v,
    "older_than_days": lambda a, v: _age_days(a) is not None and _age_days(a) > v,
}


def lookup(ctx, field):
    cur = ctx
    for part in field.split("."):
        cur = cur.get(part) if isinstance(cur, dict) else None
    return cur


def evaluate(cond, ctx):
    if "all" in cond:
        return all(evaluate(c, ctx) for c in cond["all"])
    if "any" in cond:
        return any(evaluate(c, ctx) for c in cond["any"])
    if "not" in cond:
        return not evaluate(cond["not"], ctx)
    return bool(OPS[cond["op"]](lookup(ctx, cond["field"]), cond.get("value")))


def validate_condition(cond, where, allow_stack):
    if not isinstance(cond, dict):
        raise ConfigError(f"{where}: a condition must be an object, got {cond!r}")
    groups = [k for k in ("all", "any", "not") if k in cond]
    if groups:
        if len(groups) > 1 or "field" in cond:
            raise ConfigError(f"{where}: use only one of all / any / not / field in a single condition")
        subs = [cond["not"]] if groups[0] == "not" else cond[groups[0]]
        if not isinstance(subs, list) or (groups[0] != "not" and not subs):
            raise ConfigError(f"{where}: '{groups[0]}' needs a non-empty list of conditions")
        for s in subs:
            validate_condition(s, where, allow_stack)
        return
    field, op = cond.get("field"), cond.get("op")
    if not isinstance(field, str) or not isinstance(op, str):
        raise ConfigError(f"{where}: 'field' and 'op' must be text, got field={field!r} op={op!r}")
    if field not in FIELDS:
        raise ConfigError(f"{where}: unknown field {field!r}. Known fields: {', '.join(sorted(FIELDS))}")
    if field.startswith("stack.") and not allow_stack:
        raise ConfigError(f"{where}: {field} can only be used in rules, not in a product's match")
    if op not in OPS:
        raise ConfigError(f"{where}: unknown op {op!r}. Known ops: {', '.join(OPS)}")
    if "value" not in cond:
        raise ConfigError(f"{where}: missing 'value'")
    if field in LIST_FIELDS and op not in LIST_OPS:
        raise ConfigError(f"{where}: {field} holds a list of values, so {op!r} could never be true. "
                          f"Use 'contains' for one exact value, or 'matches' for a pattern.")
    value = cond["value"]
    if op == "matches":
        for p in (value if isinstance(value, list) else [value]):
            try:
                _rx(p)
            except (re.error, TypeError) as e:
                raise ConfigError(f"{where}: bad regular expression {p!r}: {e}")
    if op in (">", ">=", "<", "<=", "within_days", "older_than_days") and not isinstance(value, (int, float)):
        raise ConfigError(f"{where}: op {op!r} needs a number, got {value!r}")
    if op == "in" and not isinstance(value, list):
        raise ConfigError(f"{where}: op 'in' needs a list")


# ---------- configuration ----------

def read_object(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_options)
    except (ValueError, RecursionError) as exc:
        raise ConfigError(f"{path.name}: {exc}") from exc
    if not isinstance(value, dict):
        raise ConfigError(f"{path.name} must contain a JSON object")
    return value


def read_config_file(path, kind):
    document = read_object(path)
    try:
        check_keys(document, read_object(project_layout.SCHEMAS / f"{kind}.schema.json"), path.name)
    except (KeyError, ValueError, RecursionError) as exc:
        raise ConfigError(f"Invalid {kind} configuration: {exc}") from exc
    return document


def load_config(cfg_path, run=None, *, defer_inventory=False):
    try:
        cfg = read_config_file(cfg_path, "stack")
        for key in ("products_path", "rules_path", "log_path", "state_path"):
            if key in cfg and not isinstance(cfg[key], str):
                raise ConfigError(f"{key} must be a file name")
        base = cfg_path.resolve().parent
        source_registry.expand(cfg,base,read_object)
        rules_path = base / cfg.get("rules_path", "rules.json")
        rules = read_config_file(rules_path, "rules")
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read configuration: {e}")

    tiers = rules.get("tiers") or {}
    if not isinstance(tiers, dict) or not tiers:
        raise ConfigError("rules file: no tiers defined")
    for name, t in tiers.items():
        if not isinstance(t, dict) or not isinstance(t.get("rank"), (int, float)) or isinstance(t["rank"], bool) \
                or not isinstance(t.get("label"), str) or not t["label"].strip():
            raise ConfigError(f"tier {name!r}: needs a numeric 'rank' and a 'label'")

        if type(t.get("chat_group_size",1)) is not int or t.get("chat_group_size",1)<1:
            raise ConfigError(f"tier {name!r}: chat_group_size must be a positive integer")
        if t.get("first_run","send") not in ("send","record"):
            raise ConfigError(f"tier {name!r}: first_run must be send or record")
        if "timeline_dot" in t and (not isinstance(t["timeline_dot"], str) or t["timeline_dot"] not in TIMELINE_DOTS):
            raise ConfigError(f"tier {name!r}: timeline_dot must be yellow or red")
        if "incident_io_priority" in t and t["incident_io_priority"] not in ("P1", "P2", "P3", "P4"):
            raise ConfigError(f"tier {name!r}: incident_io_priority must be P1, P2, P3 or P4")
    if not isinstance(rules.get("escalate_only", True), bool):
        raise ConfigError("escalate_only must be true or false")

    # Products = the shipped catalog (products_path) plus/overridden by the stack file's own "products".
    catalog = {}
    if cfg.get("products_path"):
        try:
            shipped = read_config_file(base / cfg["products_path"], "products").get("products", [])
        except (OSError, ValueError) as e:
            raise ConfigError(f"cannot read product catalog: {e}")
    else:
        shipped = []
    for origin, plist in (("catalog", shipped), ("stack file", cfg.get("products", []))):
        if not isinstance(plist, list):
            raise ConfigError(f"{origin}: products must be a list")
        names_here = set()
        for p in plist:
            name = p.get("name") if isinstance(p, dict) else None
            if not isinstance(name, str) or not name.strip() or name in names_here:
                raise ConfigError(f"{origin}: every product needs a unique 'name' (problem at {name!r})")
            names_here.add(name)
            if not isinstance(p.get("enabled",True), bool):
                raise ConfigError(f"product {name!r}: enabled must be true or false")
            if "match" not in p:
                raise ConfigError(f"product {name!r}: missing 'match'")
            validate_condition(p["match"], f"product {name!r}", allow_stack=False)
            if "possible" in p:
                validate_condition(p["possible"], f"product {name!r} possible", allow_stack=False)
            if not isinstance(p.get("tags", []), list):
                raise ConfigError(f"product {name!r}: 'tags' must be a list")
            exclusions = p.get("exclude_products", [])
            if not isinstance(exclusions, list) or not all(isinstance(x, str) and x for x in exclusions):
                raise ConfigError(f"product {name!r}: exclude_products must be a list of non-empty patterns")
            for pattern in exclusions:
                try:
                    _rx(pattern)
                except re.error as e:
                    raise ConfigError(f"product {name!r}: invalid exclude_products pattern: {e}")
            if "installed_versions" in p or "version_pattern" in p:
                versions = p.get("installed_versions")
                if not isinstance(versions, list) or not versions or not all(
                        isinstance(v, str) and v.strip() for v in versions):
                    raise ConfigError(f"product {name!r}: installed_versions needs a non-empty list of labels")
                try:
                    if _rx(p.get("version_pattern")).groups != 1:
                        raise ConfigError(f"product {name!r}: version_pattern needs one capture group")
                except (re.error, TypeError) as e:
                    raise ConfigError(f"product {name!r}: invalid version_pattern: {e}")
            ends = p.get("support_ends", {})
            if not isinstance(ends, dict) or not all(version_claims.number(k) and isinstance(v, str)
                                                     and len(v) == 10 and parse_dt(v) for k, v in ends.items()):
                raise ConfigError(f"product {name!r}: support_ends must map a release branch to a date")
            inc = p.get("includes", [])
            if not isinstance(inc, list) or not all(isinstance(n, str) for n in inc):
                raise ConfigError(f"product {name!r}: 'includes' must be a list of product names")
            catalog[name] = p  # a product in the stack file replaces the catalog product of the same name
    for p in catalog.values():
        unknown = [n for n in p.get("includes", []) if n not in catalog]
        if unknown:
            raise ConfigError(f"product {p['name']!r} includes products that are not defined: "
                              f"{', '.join(map(repr, unknown))}")
    run = cfg.get("run", "*") if run is None else run
    if run != "*":
        if not isinstance(run, list) or not all(isinstance(n, str) for n in run):
            raise ConfigError("'run' must be \"*\" (everything in the catalog) or a list of product names")
        unknown = [n for n in run if n not in catalog]
        if unknown:
            raise ConfigError(f"'run' names products that are not defined: {', '.join(map(repr, unknown))}")
    ignores = rules.get("ignore", [])
    if not isinstance(ignores, list):
        raise ConfigError("ignore must be a list")
    for i, ig in enumerate(ignores):
        if not isinstance(ig, dict) or "when" not in ig:
            raise ConfigError(f"ignore entry {i + 1}: needs a 'when' condition")
        if not isinstance(ig.get("enabled", True), bool):
            raise ConfigError(f"ignore entry {i+1}: enabled must be true or false")
        if "name" in ig and not isinstance(ig["name"], str):
            raise ConfigError(f"ignore entry {i + 1}: name must be text")
        if ig.get("mode", "ignore") not in ("ignore", "hold"):
            raise ConfigError(f"ignore entry {i + 1}: mode must be ignore or hold")
        validate_condition(ig["when"], f"ignore entry {ig.get('name') or i + 1!r}", allow_stack=True)

    active_rules = []
    if not isinstance(rules.get("rules", []), list):
        raise ConfigError("rules file: 'rules' must be a list")
    rule_names = set()
    for i, r in enumerate(rules.get("rules", []), 1):
        if not isinstance(r, dict):
            raise ConfigError(f"rules file: each rule must be an object, got {r!r}")
        name = r.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"rule {i}: needs a 'name' (text). It appears in alerts and in --explain.")
        if name in rule_names:
            raise ConfigError(f"rule {i}: the name {name!r} is used by an earlier rule; names must be unique")
        rule_names.add(name)
        if not isinstance(r.get("send_on_first_run", False), bool):
            raise ConfigError(f"rule {name!r}: send_on_first_run must be boolean")
        if r.get("scope", "confirmed") not in ("confirmed", "uncertain"):
            raise ConfigError(f"rule {name!r}: scope must be confirmed or uncertain")
        if not isinstance(r.get("enabled", True), bool) or not isinstance(r.get("why",""), str):
            raise ConfigError(f"rule {name!r}: enabled must be boolean and why must be text")
        if not isinstance(r.get("tier"), str) or r["tier"] not in tiers:
            raise ConfigError(f"rule {name!r}: tier {r.get('tier')!r} is not defined. Tiers: {', '.join(tiers)}")
        if "when" not in r:
            raise ConfigError(f"rule {name!r}: missing 'when'")
        validate_condition(r["when"], f"rule {name!r}", allow_stack=True)
        if r.get("enabled", True):
            active_rules.append(r)

    if not active_rules:
        raise ConfigError("no rule is enabled, so nothing could ever alert.")
    # Validate before subscription selection can disable a reader and remove its schedule.
    check_settings(cfg)
    known_sources = structured_readers(cfg).keys() | cfg.get("sources", {}).keys()
    for name in cfg.get("poll_minutes", {}):
        if name not in known_sources or name.startswith("_"):
            raise ConfigError(f"poll_minutes.{name} names an unknown source")
    origins = rules.get("evidence_groups", {})
    if not isinstance(origins, dict) or not all(isinstance(v, str) and v for v in origins.values()):
        raise ConfigError("evidence_groups must map catalog names to origin names")
    repeats = rules.get("repeated_listings", {})
    if not isinstance(repeats, dict) or not all(isinstance(v, str) and v and v != k for k, v in repeats.items()):
        raise ConfigError("repeated_listings must map a catalog name to the different catalog it can repeat")
    confirming = rules.get("confirming_sources", [])
    if not isinstance(confirming, list) or not all(isinstance(v, str) and v for v in confirming):
        raise ConfigError("confirming_sources must be a list of catalog names")
    doubt = rules.get("version_doubt", [])
    try:
        if not isinstance(doubt, list) or any(not isinstance(p, str) or _rx(p).search("") for p in doubt):
            raise ConfigError("version_doubt must be a list of patterns that match some text")
    except re.error as e:
        raise ConfigError(f"version_doubt has an invalid pattern: {e}")
    conf = {"cfg": cfg, "base": base, "tiers": tiers, "rules": active_rules, "run": run,
            "state_path": base / str(cfg.get("state_path") or ".setpoint-state.json"),
            "log_path": base / str(cfg.get("log_path") or "alerts.jsonl"),
            "http_cache": base / cfg["http_cache_path"] if cfg.get("http_cache_path") else None,
            "all_products": list(catalog.values()), "shared_catalog": {p["name"]: p for p in shipped}, "all_rules": rules.get("rules", []),
            "ignores": [ig for ig in ignores if ig.get("enabled", True)],
            "evidence_groups": origins, "repeated_listings": repeats, "confirming_sources": confirming,
            "version_doubt": doubt,
            "escalate_only": rules.get("escalate_only", True)}
    if "inventory" in cfg:
        try:
            defaults = read_config_file(project_layout.INVENTORY, "inventory")
            conf["inventory_source"] = inventory.settings(cfg["inventory"], defaults.get("farpoint"), catalog)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"invalid inventory configuration: {exc}") from exc
        if defer_inventory:
            return conf  # Real cycles must read the current state under the run lock.
    select_products(conf)
    return conf


def known_catalogs(conf):
    """Exploitation catalogs the configuration mentions. A combined feed can still supply others."""
    cfg, origins = conf["cfg"], conf["evidence_groups"]
    readers = structured_readers(cfg).keys() | cfg.get("sources", {}).keys()
    # Labels cover sources too, and the name of a source is not the catalog it reads.
    names = {*origins, *origins.values(), *conf["repeated_listings"], *conf["repeated_listings"].values(),
             *(cfg.get("delivery", {}).get("timeline_labels", {}).keys() - readers)}
    for name in readers:
        opts = cfg.get("sources", {}).get(name, {})
        if isinstance(opts, dict):
            names.add("cisa-kev" if opts.get("type") == "cisa" else reader_options(name, opts).get("exploitation_source"))
    return {name.casefold() for name in names if isinstance(name, str)}


def select_products(conf, state=None, *, applied=False):
    """Settle subscriptions once. Fixed replays never consult live sightings."""
    cfg, run, all_products = conf["cfg"], conf["run"], conf["all_products"]
    catalog = {p["name"]: p for p in all_products}
    roots = list(catalog) if run == "*" else list(run)
    if state is not None and applied:
        roots = [name for name in state.get("judged_selection", roots) if name in catalog]
    elif state is not None:
        manual, _ = included(catalog, roots)
        view = inventory.project(conf["inventory_source"], conf["base"], state.get("inventory", {}),
                                 catalog, manual, clock())
        conf["inventory"] = view
        if run == "*":
            view.notes.append('run="*" already selects the whole catalog.')
        roots.extend(view.reasons)
    wanted, via = included(catalog, roots)
    products = [p for p in all_products if p.get("enabled", True) and p["name"] in wanted]
    if "inventory" in conf and state and state.get("last_run"):
        previous = set(state.get("judged_selection", ()))
        current = {p["name"] for p in products}
        for action, names in (("add", current - previous), ("remove", previous - current)):
            if names:
                conf["inventory"].notes.append(f"Would {action}: " + ", ".join(sorted(names)))
    for p in all_products:
        p["_on"], p["_via"] = p in products, via.get(p["name"])
    if not products and not applied:
        raise ConfigError("no product is switched on, so nothing could ever alert. Add product names to 'run' "
                          "(or use \"*\"), or define and enable products in the stack file.")
    try:
        source_registry.select_products(cfg, catalog, products)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    stack_names = {p.get("name") for p in cfg.get("products", [])}
    warnings = [f"Product {name!r} is part of {by!r}, which you run, but it is switched off (enabled is false), "
                f"so flaws filed under {name!r} cannot alert."
                for name, by in via.items() if not catalog[name]["_on"]]
    warnings += [f"Product {p['name']!r} is defined in your stack file but not switched on "
                f"({'enabled is false' if not p.get('enabled', True) else 'it is not in the run list'}), so it cannot alert."
                for p in all_products if p["name"] in stack_names and not p["_on"]]
    known = known_catalogs(conf)
    warnings += [f"confirming_sources names {name!r}, which is not a catalog known to this configuration. "
                 f"If it is misspelt, its listings are treated as unconfirmed."
                 for name in conf["confirming_sources"] if name.casefold() not in known]
    lookback = cfg.get("lookback_days", 14)
    for r in conf["rules"]:
        longest = max(windows(r["when"]), default=0)
        if longest > lookback:
            warnings.append(f"Rule {r['name']!r} tests a window of {longest:g} days, but the sources are only read "
                            f"{lookback:g} days back (lookback_days), so the rule cannot see the older part.")
    conf.update(products=products, warnings=warnings)


def selection_reason(conf, product):
    name = product["name"]
    reasons = []
    if conf["run"] == "*" or name in conf["run"]:
        reasons.append("run list")
    if product["_via"]:
        reasons.append(f"part of {product['_via']}, which you run")
    if "inventory" in conf:
        reasons.append(conf["inventory"].reason(name))
    return " / ".join(filter(None, reasons))


def included(catalog, run):
    """The products that are on: those in `run` plus, step by step, every product they include.
    Returns (names, {name: the product that brought it in}). A product that is switched off brings nothing."""
    wanted, via, todo = set(run), {}, list(run)
    while todo:
        p = catalog[todo.pop(0)]
        if not p.get("enabled", True):
            continue
        for name in p.get("includes", []):
            if name not in wanted:
                wanted.add(name)
                via[name] = p["name"]
                todo.append(name)
    return wanted, via


def windows(cond):
    """Every within_days value used anywhere inside a condition."""
    if "field" in cond:
        return [cond["value"]] if cond.get("op") == "within_days" else []
    parts = [cond["not"]] if "not" in cond else cond.get("all", []) + cond.get("any", [])
    return [w for part in parts for w in windows(part)]


def check_url_template(value, where):
    if (not feed_io.https(value) or value.count("{id}") != 1
            or "{id}" not in urllib.parse.urlsplit(value).path + "?" + urllib.parse.urlsplit(value).query
            or re.search(r"[{}]", value.replace("{id}", ""))):
        raise ConfigError(f"{where} needs an HTTPS URL with one {{id}} in its path or query")


def check_settings(cfg):
    """Settings whose wrong type would otherwise crash a run or quietly misbehave."""
    def number(value, name, minimum, whole=False):
        ok = isinstance(value, int if whole else (int, float)) and not isinstance(value, bool) and value >= minimum and (not isinstance(value, float) or math.isfinite(value))
        if not ok:
            kind = "a whole number" if whole else "a number"
            raise ConfigError(f"{name} must be {kind} of at least {minimum}, got {value!r}")
    for section in ("poll_minutes", "available_from", "enrichment"):
        if not isinstance(cfg.get(section, {}), dict):
            raise ConfigError(f"{section} must be an object")
    for key, value in cfg.get("poll_minutes", {}).items():
        number(value, f"poll_minutes.{key}", 1)
    for key, value in cfg.get("available_from", {}).items():
        if not isinstance(value, str) or not parse_dt(value):
            raise ConfigError(f"available_from.{key} needs a date")
    enrichment = cfg.get("enrichment", {})
    if not isinstance(enrichment.get("enabled", False), bool):
        raise ConfigError("enrichment.enabled must be true or false")
    number(enrichment.get("retry_minutes", 30), "enrichment.retry_minutes", 1)
    number(enrichment.get("refresh_minutes", 1440), "enrichment.refresh_minutes", 1)
    number(enrichment.get("max_per_run", 10), "enrichment.max_per_run", 1, whole=True)
    number(cfg.get("health_minutes", 60), "health_minutes", 1)
    skipped = cfg.get("skipped_names", {})
    if not isinstance(skipped, dict):
        raise ConfigError("skipped_names must be an object")
    try:
        skipped_names.validate(skipped, lambda cond, where: validate_condition(cond, where, allow_stack=False))
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    if "installed_path" in cfg and (not isinstance(cfg["installed_path"], str) or not cfg["installed_path"].strip()):
        raise ConfigError("installed_path needs a file name")
    if "history_retention_days" in cfg:
        number(cfg["history_retention_days"], "history_retention_days", 1, whole=True)
        if cfg["history_retention_days"] > 36500:
            raise ConfigError("history_retention_days must be at most 36500")
    if "history_path" in cfg and (not isinstance(cfg["history_path"], str) or not cfg["history_path"].strip()):
        raise ConfigError("history_path needs a file name")
    if "http_cache_path" in cfg and not feed_io.valid_cache_folder(cfg["http_cache_path"]):
        raise ConfigError("http_cache_path needs a valid folder name")
    for name in ("url", "record_url"):
        if name in enrichment:
            check_url_template(enrichment[name], "enrichment." + name)
    if not isinstance(cfg.get("include_default_sources", True), bool):
        raise ConfigError("include_default_sources must be true or false")
    sources = cfg.get("sources", {})
    if not isinstance(sources, dict):
        raise ConfigError("sources must be an object")
    try:
        schema = read_object(project_layout.SCHEMAS / "stack.schema.json")
        source_schema = schema["properties"]["sources"]
        if not PROFILES:
            raise ValueError("invalid structured reader profiles")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ConfigError(f"Cannot load source vocabulary: {exc}") from exc
    lookup = version_lookup(cfg)
    if not isinstance(lookup.get("enabled"), bool):
        raise ConfigError("version_lookup.enabled must be true or false")
    number(lookup.get("seconds"), "version_lookup.seconds", 1)
    for name in ("url", "nvd_url"):
        check_url_template(lookup.get(name), "version_lookup." + name)
    for name in ("cve_org", *VERSION_LOOKUPS, inventory.ERROR_SOURCE):
        if name in sources:
            raise ConfigError(f"sources.{name} is reserved. Choose another reader name.")
    for key, opts in sources.items():
        if key.startswith("_"):
            continue
        if not isinstance(opts, dict):
            raise ConfigError(f"sources.{key} must be an object")
        kind = opts.get("type")
        try:
            public_data.validate(opts)
        except ValueError as exc:
            raise ConfigError(f"sources.{key}: {exc}") from exc
        if "type" in opts and (not isinstance(kind, str) or kind not in (*STRUCTURED_READERS, *CONFIGURED_TYPES)):
            raise ConfigError(f"sources.{key}: unknown source type")
        profile = source_schema["properties"].get(key)
        if profile and profile.get("x-explicit") and not kind:
            raise ConfigError(f"sources.{key}.type is required")
        if profile and kind and kind != profile["properties"]["type"]["const"]:
            raise ConfigError(f"sources.{key}: cannot change the default reader type")
        if not profile and kind in STRUCTURED_READERS:
            profile = next(p for p in source_schema["properties"].values()
                           if p["properties"]["type"]["const"] == kind)
            if kind == "github_advisories" and not all(opts.get(x) for x in ("vendor","product")):
                raise ConfigError(f"sources.{key} needs vendor and product")
        if ((kind and key not in SOURCES) or "url" in opts) and not feed_io.https(opts.get("url")):
            raise ConfigError(f"sources.{key}.url needs an HTTPS endpoint")
        publication_options = opts.keys() & {"article_id_pattern", "record_pattern", "rss_id_link_pattern",
                                             "article_ids_pattern", "article_cve_fallback"}
        if kind not in ADVISORY_READERS and publication_options:
            raise ConfigError(f"sources.{key}: {sorted(publication_options)[0]} requires a publication reader")
        if "article_trailing_slash" in opts and (kind!="rss" or not opts.get("article_selector")
                or not isinstance(opts["article_trailing_slash"],bool)):
            raise ConfigError(f"sources.{key}.article_trailing_slash needs a boolean, RSS and article_selector")
        if kind=="csaf":
            try:
                csaf_reader.validate(opts)
            except ValueError as exc:
                raise ConfigError(f"sources.{key}: {exc}") from exc
        elif opts.keys() & {"index_format","document_pattern","document_template","lowercase_id","score_by_name","disputed_products"}:
            raise ConfigError(f"sources.{key}: CSAF options require csaf")
        if kind=="cve_changes" or profile and profile["properties"]["type"]["const"]=="cve_changes":
            try:
                cve_changes.validate(opts)
            except ValueError as exc:
                raise ConfigError(f"sources.{key}: {exc}") from exc
            for setting in ("initial_hours","max_records","bulk_after"):
                if setting in opts:
                    number(opts[setting],f"sources.{key}.{setting}",1,whole=True)
        elif opts.keys() & {"record_base","archive_template","archive_redirect","initial_hours","max_records","bulk_after"}:
            raise ConfigError(f"sources.{key}: change log options require cve_changes")
        for field in ("record_url", "local_record_url"):
            if field in opts:
                check_url_template(opts[field], f"sources.{key}.{field}")
        for option in ("revision_pattern", "alias_pattern", "reference_pattern"):
            if option not in opts:
                continue
            pattern = opts[option]
            try:
                if not isinstance(pattern,str) or not pattern.strip() or _rx(pattern).search(""):
                    raise ValueError
            except (re.error, ValueError, OverflowError) as exc:
                raise ConfigError(f"sources.{key}.{option} needs a nonempty expression") from exc
        fields = (profile or source_schema["additionalProperties"])["properties"]
        unknown = opts.keys() - fields.keys() - {"_registered", "fetch_min_cvss", "for_products"}
        if unknown:
            raise ConfigError(f"sources.{key}: unknown option {sorted(unknown)[0]}")
        for label in ("vendor", "product", "exploitation_source"):
            if label in opts and (not isinstance(opts[label], str) or not opts[label].strip()):
                raise ConfigError(f"sources.{key}.{label} must be nonempty text")
        if "fetch_min_cvss" in opts:
            raise ConfigError(f"sources.{key}.fetch_min_cvss is obsolete. Put severity conditions in rules.json.")
        if "max_pages" in opts:
            number(opts["max_pages"], f"sources.{key}.max_pages", 1, whole=True)
        if "pause_seconds" in opts:
            number(opts["pause_seconds"], f"sources.{key}.pause_seconds", 0)
        if "min_records" in opts:
            number(opts["min_records"], f"sources.{key}.min_records", 0, whole=True)
        if "max_age_days" in opts:
            number(opts["max_age_days"], f"sources.{key}.max_age_days", 0.01)
        for flag in ("enabled", "all_history", "replay_from_recorded", "first_update_date_in_text", "match_description", "issue_links", "https_links"):
            if flag in opts and not isinstance(opts[flag], bool):
                raise ConfigError(f"sources.{key}.{flag} must be true or false")
        if kind in CONFIGURED_TYPES:
            misplaced = opts.keys() & {"vendor","product","exploitation_source","revision_pattern","alias_pattern","reference_pattern",
                                       "local_record_url","replay_from_recorded","all_history","pause_seconds"}
            if kind != "cisa" and "record_url" in opts:
                misplaced.add("record_url")
            if misplaced:
                raise ConfigError(f"sources.{key}: unsupported option {sorted(misplaced)[0]} for {kind}")
        if opts.get("type") in tuple(ADVISORY_READERS):
            try:
                source_registry.validate(opts)
            except ValueError as exc:
                raise ConfigError(f"sources.{key}: {exc}") from exc
        if kind != "html" and (opts.keys() & {"selectors","date_zones"}
                               or "date_pattern" in opts and kind!="json"
                               or "date_format" in opts and kind not in ("csaf","text")):
            raise ConfigError(f"sources.{key}: HTML settings require type html")
        if opts.get("type") in CONFIGURED_TYPES:
            for field in ("id_pattern", "score_pattern"):
                if field in opts:
                    try:
                        pattern = _rx(opts[field])
                    except (TypeError, re.error) as e:
                        raise ConfigError(f"sources.{key}.{field}: {e}")
                    if pattern.search("") or (field == "score_pattern" and pattern.groups != 1):
                        raise ConfigError(f"sources.{key}.{field} must match nonempty text, scores need one group")
            if key in SOURCES or not feed_io.https(opts.get("url")):
                raise ConfigError(f"sources.{key}: feed needs a distinct name and an HTTPS url")
            mappings = opts.get("products", [])
            if not isinstance(mappings, list):
                raise ConfigError(f"sources.{key}.products must be a list")
            for entry in mappings:
                if isinstance(entry, dict):
                    unknown = entry.keys() - fields["products"]["items"]["properties"].keys()
                    if unknown:
                        raise ConfigError(f"sources.{key}.products: unknown option {sorted(unknown)[0]}")
                if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) and entry[k].strip()
                                                          for k in ("pattern", "vendor", "product")):
                    raise ConfigError(f"sources.{key}.products needs pattern, vendor and product")
                try:
                    _rx(entry["pattern"])
                except re.error as e:
                    raise ConfigError(f"sources.{key} invalid product pattern: {e}")
        elif key not in SOURCES and kind not in STRUCTURED_READERS:
            raise ConfigError(f"unknown source {key!r}")
    delivery = cfg.get("delivery", {})
    if not isinstance(delivery, dict):
        raise ConfigError("delivery must be an object")
    labels = delivery.get("timeline_labels", {})
    if not isinstance(labels, dict) or not all(isinstance(v, str) and v.strip() and "\n" not in v
                                               and "\r" not in v for v in labels.values()):
        raise ConfigError("delivery.timeline_labels must map IDs to non-empty single-line names")
    for name, default, minimum in (("lookback_days", 14, 0.01), ("timeout_seconds", 60, 1),
                                   ("max_catch_up_days", 60, 1), ("lock_stale_minutes", 60, 1)):
        number(cfg.get(name, default), name, minimum)
    number(delivery.get("max_alerts_per_message", 15), "delivery.max_alerts_per_message", 1, whole=True)
    number(delivery.get("error_reminder_hours", 24), "delivery.error_reminder_hours", 0.01)
    number(delivery.get("error_grace_minutes", 0), "delivery.error_grace_minutes", 0)
    beat = delivery.get("heartbeat", {})
    if not isinstance(beat, dict):
        raise ConfigError("delivery.heartbeat must be an object")
    if not isinstance(beat.get("enabled", False), bool):
        raise ConfigError(f"delivery.heartbeat.enabled must be true or false, got {beat['enabled']!r}")
    number(beat.get("hour", 8), "delivery.heartbeat.hour", 0, whole=True)
    if beat.get("hour", 8) > 23:
        raise ConfigError(f"delivery.heartbeat.hour must be between 0 and 23, got {beat['hour']!r}")
    if "channel" in beat and not (isinstance(beat["channel"], str) and beat["channel"] in SENDERS):
        raise ConfigError(f"delivery.heartbeat.channel must be one of {', '.join(SENDERS)}, got {beat['channel']!r}")
    for name in SENDERS:
        channel = delivery.get(name, {})
        if not isinstance(channel, dict) or not isinstance(channel.get("enabled", True), bool):
            raise ConfigError(f"delivery.{name} must be an object with a boolean enabled setting")
        for key in ("webhook_url","webhook_env","token_env","password_env","smtp_host","username","from"):
            if key in channel and not isinstance(channel[key], str):
                raise ConfigError(f"delivery.{name}.{key} must be text")
    if not isinstance(delivery.get("incident_io", {}).get("exploited_only", False), bool):
        raise ConfigError("delivery.incident_io.exploited_only must be a boolean")
    email = delivery.get("email", {})
    if "smtp_port" in email:
        number(email["smtp_port"], "delivery.email.smtp_port", 1, whole=True)
    if email.get("security","starttls") not in ("starttls","ssl","none"):
        raise ConfigError("delivery.email.security needs starttls, ssl or none")
    to = email.get("to", [])
    if not isinstance(to, list) or not all(isinstance(x, str) for x in to):
        raise ConfigError(f"delivery.email.to must be a list of addresses, got {to!r}")


# ---------- helpers ----------

JSON_LIMIT = 64 * 1024 * 1024
RETRY_STATUS = {403, 429}     # refused or rate-limited: usually temporary for a free public service


def http_json(url, timeout, headers=None, tries=4, *, response_headers=None):
    """GET a JSON document. Temporary failures (timeouts, 5xx, refusals, rate limits) are retried after a
    pause that grows each time, or for as long as the server asks (Retry-After, capped at a minute)."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
    for attempt in range(tries):
        wait = 3 * (attempt + 1)
        try:
            body = feed_io.read_feed(url, timeout, limit=JSON_LIMIT, same_host_redirect=True,
                                     headers=headers, response_headers=response_headers)
            return json.loads(body.decode("utf-8-sig"))
        except urllib.error.HTTPError as e:
            if not (e.code in RETRY_STATUS or e.code >= 500) or attempt == tries - 1:
                raise
            asked = to_float((e.headers or {}).get("Retry-After"))
            if asked:
                wait = min(max(asked, wait), 60)
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError):
            if attempt == tries - 1:
                raise
        time.sleep(wait)


def canonical_id(*candidates):
    """Prefer a CVE ID so the same flaw from different sources collapses into one record."""
    flat = [c for c in candidates if c]
    for c in flat:
        m = CVE_RE.search(c)
        if m:
            return m.group(0).upper()
    return flat[0] if flat else ""   # no ID at all: combine() drops the record instead of merging strangers


def to_float(v):
    try:
        if isinstance(v, bool):
            return None
        number = float(v)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError, OverflowError):
        return None


IMPACT_WORDS = {"N": "none", "L": "low", "H": "high"}
VECTOR_WORDS = {"C": IMPACT_WORDS, "I": IMPACT_WORDS, "A": IMPACT_WORDS,
                "AV": {"N": "network", "A": "adjacent", "L": "local", "P": "physical"},
                "PR": {"N": "none", "L": "low", "H": "high"},
                "UI": {"N": "none", "R": "required", "P": "passive", "A": "active"}}


def vector_facts(vector):
    """Read how a flaw is reached from its CVSS vector string, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/..."""
    parts = dict(p.split(":", 1) for p in (vector or "").split("/") if ":" in p)
    result = {name: VECTOR_WORDS[key].get(parts.get(key)) for key, name in
              (("AV", "attack_vector"), ("PR", "privileges_required"), ("UI", "user_interaction"))}
    if parts.get("CVSS") in ("3.0", "3.1"):
        for key, name in (("C", "confidentiality_impact"), ("I", "integrity_impact"), ("A", "availability_impact")):
            result[name] = VECTOR_WORDS[key].get(parts.get(key))
    return result


def fact(source, vid, pairs, title="", description="", published=None, updated=None, cvss=None, severity=None,
         epss=None, exploited_sources=(), exploited_at=None, exploited_first_at=None, ransomware=False, publicly_disclosed=False, link="", vector="",
         exploited_since=None, listing_complete=False):
    """One source's facts about one flaw. Sources state what they saw; they never decide what alerts.
    Values of the wrong type are dropped here, so one misbehaving source cannot break merging or rules."""
    def as_date(v):
        if not isinstance(v, datetime):
            return None
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    published, updated, exploited_at, exploited_first_at = map(as_date, (published, updated, exploited_at, exploited_first_at))
    pairs = [p for p in pairs if isinstance(p, (tuple, list)) and len(p) == 2]
    names = sorted({str(x) for x in exploited_sources or ()})
    # exploited_since: for each catalog that lists the flaw as exploited, the date it began listing it
    since = {str(k): as_date(v) for k, v in (exploited_since or {}).items() if as_date(v)} if isinstance(exploited_since, dict) else {}
    if not isinstance(exploited_since, dict):     # only one date for the whole record: it applies to each name
        for name in names:
            since.setdefault(name, exploited_first_at or exploited_at)
    score = to_float(cvss)
    if score is not None and not 0 <= score <= 10:
        score = None
    return {"id": str(vid), "sources": [source], "pairs": [(str(v or "").strip(), str(p or "").strip()) for v, p in pairs],
            "title": str(title or "").strip(), "description": str(description or "").strip(),
            "published": published, "updated": updated, "cvss": score,
            "severity": str(severity or "").lower() or None, "epss": to_float(epss),
            "exploited_sources": names, "exploited_at": exploited_at,
            "exploited_first_at": exploited_first_at or exploited_at,
            "exploited_since": {k: v for k, v in since.items() if v},
            # True when this source shows the catalog's whole list, so "absent before, present now" means new
            "listing_complete": bool(listing_complete),
            "ransomware": bool(ransomware), "publicly_disclosed": bool(publicly_disclosed), "link": link,
            **vector_facts(vector if isinstance(vector, str) else "")}


def add_claims(row, claims):
    """Attach the affected versions a source published. A row without any keeps its earlier form."""
    if claims:
        row["version_claims"] = claims


# ---------- sources (fact collectors only) ----------

def collection(document, key):
    if not isinstance(document, dict) or not isinstance(document.get(key), list):
        raise ValueError(f"expected a list in {key!r}")
    return document[key]


def read_pages(get_page, first, max_pages, page_size, to_facts, label, *, total=lambda: None, verify_full=False):
    """Probe a nonempty first page when the server may have capped the requested size.
    A reported total takes precedence over the observed page capacity.
    Set verify_full if a reported count might itself be capped at the page size."""
    facts, unreadable, received = [], 0, 0
    seen = set()
    probe = False
    for n in range(first, first + max_pages):
        try:
            rows = get_page(n)
            fingerprint = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).digest()
        except Exception as e:
            # Some servers reject page numbers past the end. Only an
            # unconfirmed second page can be treated as optional.
            if probe and isinstance(e, urllib.error.HTTPError) and e.code in (400, 404, 410, 416, 422):
                break
            raise PartialSourceError(f"{label}: page {n} could not be read ({type(e).__name__}: {e}); "
                                     f"{len(facts)} earlier record(s) kept", facts)
        expected = total()
        if fingerprint in seen:
            if probe and expected is None:
                break  # server clamps an out-of-range request to the last page
            raise PartialSourceError(f"{label}: repeated page {n}, pagination stopped", facts)
        seen.add(fingerprint)
        received += len(rows)
        for row in rows:
            try:
                parsed = to_facts(row)
                if any(not f["id"] for f in parsed):
                    unreadable += 1
                facts.extend(f for f in parsed if f["id"])
            except Exception:
                unreadable += 1       # one malformed record must not cost the rest of the source
        probe = n == first and expected is None and 0 < len(rows) < page_size and max_pages > 1
        if probe:
            page_size = len(rows)
            continue
        if expected is not None:
            if received >= expected and not (verify_full and len(rows) >= page_size):
                break
            if not rows:
                raise PartialSourceError(f"{label}: returned {received} of {expected} records", facts)
        elif len(rows) < page_size:
            break
    else:
        raise PartialSourceError(f"{label}: stopped at the max_pages limit ({max_pages}) before confirming completion; "
                                 f"raise max_pages for this source", facts)
    if unreadable:
        raise PartialSourceError(f"{label}: {unreadable} record(s) could not be read and were skipped", facts)
    return facts


def circl_fact(row, opts=None):
    """One row of CIRCL's exploited-flaw data as a fact. Any part of the row may be missing."""
    opts = opts or format_options("catalog")
    ts = row.get("timestamps") or {}
    stamps = [d for d in (parse_dt(ts.get(k)) for k in ("recorded_at", "first_seen_at", "asserted_at")) if d]
    latest = max(stamps, default=None)   # newest evidence; some catalogs re-record old flaws daily
    # What the catalog itself says about when it listed the flaw. This is only a claim: catalogs backdate,
    # omit or reformat it. Whether a listing is NEW is decided from the tool's own memory (see observe()).
    claimed = parse_dt(ts.get("asserted_at")) or parse_dt(ts.get("first_seen_at"))
    since, pairs, title, who, cvss, epss, ransomware = {}, [], "", [], None, None, False
    for ev in row.get("evidence") or []:
        d = ev.get("details") or {}
        pairs.append((d.get("vendor") or d.get("vendorProject"), d.get("product")))
        title = title or d.get("vulnerabilityName") or d.get("title") or ""
        who.append(ev.get("source") or "unknown")
        since[who[-1]] = claimed
        cvss = cvss if cvss is not None else d.get("cvss_score")
        epss = epss if epss is not None else d.get("epss_score")
        ransomware = ransomware or str(d.get("knownRansomwareCampaignUse", "")).lower() == "known"
    if not title:
        lead = ((row.get("scope") or {}).get("notes") or "").split("|")[0].strip()
        title = "" if lead.startswith("Affected:") else lead
    vuln = row.get("vulnerability") or {}
    vid = canonical_id(vuln.get("vulnId"), *(vuln.get("altId") or []))
    exploited = (row.get("status") or {}).get("exploited", False)
    if not isinstance(exploited, bool):
        raise ValueError("exploited must be a boolean")
    return fact(opts["_name"], vid, pairs, title, cvss=cvss, epss=epss,
                exploited_sources=who if exploited else (), exploited_at=latest if exploited else None,
                exploited_since=since if exploited else None, listing_complete=True,
                ransomware=ransomware, link=record_url(opts["record_url"],vid))


def src_circl_kev(opts, products, cutoff, timeout):
    """CIRCL's merged exploited-vulnerability catalogs (CISA, ENISA, Shadowserver and others).
    With all_history it returns every listing, which is how the tool takes its baseline."""
    opts = format_options("catalog",opts)
    page_size, expected = 100, None
    def get_page(n):
        nonlocal expected
        q = {"per_page": page_size, "page": n}
        if not opts.get("all_history"):
            q["date_from"] = cutoff.date().isoformat()
        data = http_json(query_url(opts["url"],q), timeout)
        rows = collection(data, "data")
        meta = data.get("metadata")
        if (isinstance(meta, dict) and all(type(meta.get(k)) is int for k in ("count", "page", "per_page"))
                and meta["page"] == n and meta["per_page"] == page_size and meta["count"] >= len(rows)):
            expected = max(expected or 0, meta["count"])
        return rows
    return read_pages(get_page, 1, opts.get("max_pages", 200), page_size, lambda row: [circl_fact(row,opts)],
                      "exploited-flaw catalogs", total=lambda: expected, verify_full=True)


def trusted_reference(links, opts):
    pattern = opts.get("reference_pattern")
    if pattern:
        keys = {issue_identity.link_id(link) for link in links
                if isinstance(link,str) and _rx(pattern).fullmatch(link)}
        if len(keys)==1 and "" not in keys:
            return keys.pop()


def euvd_fact(it, opts=None):
    opts = opts or format_options("euvd")
    products = [(p or {}).get("product") or {} for p in it.get("enisaIdProduct") or []]
    pairs = [((p.get("vendor") or {}).get("name"), p.get("name")) for p in products]
    desc = it.get("description") or ""
    identifiers = (it.get("aliases") or "").split()
    vid = canonical_id(*identifiers, it.get("id"))
    since = parse_dt(it.get("exploitedSince"))
    epss = to_float(it.get("epss"))
    row = fact(opts["_name"], vid, pairs, desc, desc, parse_dt(it.get("datePublished")), parse_dt(it.get("dateUpdated")),
                it.get("baseScore"), epss=epss / 100 if epss is not None else None,
                exploited_sources=[opts["exploitation_source"]] if since else (), exploited_at=since,
                vector=it.get("baseScoreVector") or "",
                link=record_url(opts["record_url"], vid) if vid.startswith("CVE-")
                else record_url(opts["local_record_url"],it.get("id")))
    # Claim only identifier types the operator trusts, with exactly one CVE.
    single = len({v.upper() for v in identifiers if CVE_RE.fullmatch(v)}) == 1
    refs = it.get("references")
    if single and isinstance(refs,str):
        link = trusted_reference(refs.split(),opts)
        if link:
            row["issue_link"] = link
    if single and opts.get("alias_pattern"):
        row["aliases"] = [v for v in identifiers if _rx(opts["alias_pattern"]).fullmatch(v)
                          and not CVE_RE.fullmatch(v)]
    return row


def euvd_vendors(products):
    """Local coverage check for legacy caches only. Never send inventory to the service."""
    return sorted({v for p in products for v in
                   (p["euvd_vendor"] if isinstance(p.get("euvd_vendor"), list) else [p.get("euvd_vendor")]) if v})


def src_euvd(opts, products, cutoff, timeout):
    """Request UTC update days only. Keep prior evidence locally between full reconciliations."""
    opts = format_options("euvd",opts)
    progress = opts.get("_coverage", {}).get(opts["_name"], {})
    previous = parse_dt(progress.get("started"))
    if previous and not opts.get("all_history") and not progress.get("retry_from"):
        cutoff = max(cutoff, min(previous, clock()))
    day = clock().date()
    facts, problems = [], []
    requested = False
    consecutive_failures = 0

    def get_page(n):
        nonlocal requested, expected
        if requested:
            time.sleep(opts.get("pause_seconds", 0.5))
        requested = True
        q = {"fromUpdatedDate": stamp, "toUpdatedDate": stamp, "size": 100, "page": n}
        data = http_json(query_url(opts["url"],q), timeout)
        rows = collection(data, "items")
        if type(data.get("total")) is int and data["total"] >= 0:
            expected = max(expected or 0, data["total"])
        return rows

    while day >= cutoff.astimezone(timezone.utc).date():
        stamp, expected = day.isoformat(), None
        try:
            rows = read_pages(get_page, 0, opts.get("max_pages", 100), 100, lambda it: [euvd_fact(it,opts)],
                              f"EU database {stamp}", total=lambda: expected)
            consecutive_failures = 0
            facts.extend(rows)
        except PartialSourceError as exc:
            facts.extend(exc.facts)
            problems.append(str(exc))
            consecutive_failures = 0 if exc.facts else consecutive_failures + 1
            if consecutive_failures >= 3:
                problems.append("Stopped after consecutive failures. Collection remains incomplete.")
                break
        day -= timedelta(days=1)
    if problems:
        raise PartialSourceError("; ".join(problems), facts)
    return facts


def src_msrc(opts, products, cutoff, timeout):
    """Microsoft's security update data, including its own 'Exploited' and 'Publicly Disclosed' flags."""
    facts, failed = [], []
    opts = format_options("cvrf",opts)
    updates = collection(http_json(opts["url"], timeout), "value")
    if not updates:
        raise ValueError("empty Microsoft updates index")
    for u in updates:
        if not isinstance(u, dict) or not parse_dt(u.get("CurrentReleaseDate")):
            failed.append("invalid update or release date")
            continue
        changed = parse_dt(u.get("CurrentReleaseDate"))
        if not changed or changed < cutoff:
            continue
        try:
            if not feed_io.https(u.get("CvrfUrl")):
                raise ValueError("invalid document URL")
            facts += msrc_facts(http_json(u["CvrfUrl"], timeout), cutoff, opts=opts)
        except PartialSourceError as exc:
            facts.extend(exc.facts)
            failed.append(f"{u.get('ID', 'document')} ({exc})")
        except Exception as e:            # one monthly document failing must not lose the others
            failed.append(f"{u.get('ID') or u.get('CvrfUrl')} ({type(e).__name__})")
    if failed:
        raise PartialSourceError(f"Microsoft documents not read: {', '.join(failed)}", facts)
    return facts


def _msrc_marked_at(vuln, published, pattern):
    """When Microsoft began calling a flaw exploited. The 'Exploited' mark itself carries no date, so use the
    earliest revision whose note reports exploitation or attacks. With no such note, assume it was already
    exploited at release: Microsoft also revises old flaws for unrelated reasons, and those must not look new."""
    noted = [parse_dt(r.get("Date")) for r in vuln.get("RevisionHistory", [])
             if _rx(pattern).search((r.get("Description") or {}).get("Value") or "")]
    return min((d for d in noted if d), default=published)


def msrc_facts(doc, cutoff, vendor=None, opts=None):
    """Turn one Microsoft security-update document into facts. No network access, so it can be tested."""
    facts = []
    opts = opts or format_options("cvrf")
    vendor = vendor or opts["vendor"]
    names, skipped = {}, 0
    for p in (doc.get("ProductTree") or {}).get("FullProductName", []):
        if isinstance(p, dict) and isinstance(p.get("ProductID"), str):
            names[p["ProductID"]] = p.get("Value", "")
        else:
            skipped += 1
    for v in collection(doc, "Vulnerability"):
        try:
            facts.extend(msrc_records(v, names, cutoff, vendor, opts))
        except (ValueError, TypeError, AttributeError, KeyError):
            skipped += 1
    if skipped:
        raise PartialSourceError(f"{skipped} malformed document entries skipped", facts)
    return facts


def msrc_records(v, names, cutoff, vendor, opts):
    revs = sorted(filter(None, (parse_dt(r.get("Date")) for r in v.get("RevisionHistory", []))))
    if not revs:
        raise ValueError("missing revision date")
    if revs[-1] < cutoff:
        return []
    published, updated = revs[0], revs[-1]
    # CVRF product status 3 means known affected. Preserve unlabelled documents
    # for later reconciliation, without treating excluded products as affected.
    statuses = v.get("ProductStatuses", [])
    pids = {pid for st in statuses if st.get("Type",3)==3 for pid in st.get("ProductID", [])}
    if statuses and not pids:
        return []
    vid = canonical_id(v.get("CVE"))
    if not vid:
        raise ValueError("missing identifier")
    title = (v.get("Title") or {}).get("Value","")
    link = record_url(opts["record_url"],vid)
    numbered = not CVE_RE.fullmatch(vid)
    cited = {c.upper() for c in CVE_RE.findall(title)} if numbered and isinstance(title,str) else set()
    names_cve = cited.pop() if len(cited) == 1 else ""
    # Ratings and vectors can differ across products in the same advisory.
    ratings, scores, flags = {}, {}, []
    for threat in v.get("Threats", []):
        value = (threat.get("Description") or {}).get("Value")
        if not isinstance(value,str) or not value.strip():
            continue
        if threat.get("Type")==1:
            flags.append(value)
        elif threat.get("Type")==3:
            for pid in threat.get("ProductID") or [None]:
                ratings[pid] = value.strip()
    for item in v.get("CVSSScoreSets", []):
        score = to_float(item.get("BaseScore"))
        if score is not None and 0 <= score <= 10:
            for pid in item.get("ProductID") or [None]:
                scores.setdefault(pid,[]).append((score, item.get("Vector") or ""))
    grouped = {}
    for pid in sorted(pids) or [None]:
        rating = ratings.get(pid,ratings.get(None))
        for score, vector in scores.get(pid, scores.get(None,[(None,"")])):
            grouped.setdefault((rating,score,vector),set()).add((vendor, names.get(pid,"")))
    exploited = any("Exploited:Yes" in text for text in flags)
    marked = _msrc_marked_at(v, published, opts["revision_pattern"]) if exploited else None
    rows = []
    for (rating,score,vector), products in grouped.items():
        row = fact(opts["_name"], vid, sorted(products), title,
                   published=published, updated=updated, cvss=score, severity=rating, vector=vector,
                   exploited_sources=[opts["exploitation_source"]] if exploited else (),
                   exploited_at=marked, publicly_disclosed=any("Publicly Disclosed:Yes" in t for t in flags),
                   link=link)
        # Two entries can share a CVE. A revision of one must not replace the other.
        row["document_scoped"] = True
        if numbered:
            row["names_cve"] = names_cve
        if pids:
            row["assessment_scoped"] = True
        rows.append(row)
    if names_cve:
        # The advisory is judged under its own number. Its products alone also go to the CVE it names,
        # so that reports about the CVE reach products only the advisory lists.
        pairs = sorted(set().union(*grouped.values()))
        rows.append({**fact(opts["_name"], names_cve, pairs, title, published=published, updated=updated, link=link),
                     "document_scoped": True})
    return rows


def _github_cvss(advisory):
    """GitHub advisories carry the score and vector under cvss_severities (v4, then v3); older ones under cvss."""
    blocks = advisory.get("cvss_severities") or {}
    for block in (blocks.get("cvss_v4"), blocks.get("cvss_v3"), advisory.get("cvss")):
        if block and (block.get("vector_string") or block.get("score") is not None):
            return block
    return {}


def php_facts(data, cutoff, pair=None, source=None):
    """Turn PHP's GitHub advisories into facts. No network access, so it can be tested."""
    facts = []
    pair = pair or php_labels({})
    source = source or format_options("github_advisories")["_name"]
    for a in data:
        if (parse_dt(a.get("updated_at")) or cutoff) < cutoff:
            continue
        cvss = _github_cvss(a)
        facts.append(fact(source, canonical_id(a.get("cve_id"), a.get("ghsa_id")), [pair],
                          a.get("summary", ""), a.get("description", ""), parse_dt(a.get("published_at")),
                          parse_dt(a.get("updated_at")), cvss.get("score"), a.get("severity"),
                          vector=cvss.get("vector_string") or "", link=a.get("html_url", "")))
        packages = a.get("vulnerabilities") or []
        if isinstance(packages, list):
            add_claims(facts[-1], version_claims.from_packages(*pair, [
                (item.get("package"), item.get("vulnerable_version_range")) for item in packages if isinstance(item, dict)]))
            facts[-1]["reported_packages"] = sorted({
                source + ":" + name for item in packages if isinstance(item, dict)
                and isinstance(item.get("package"), dict)
                and isinstance(name := item["package"].get("name"), str) and name.strip()})
        if a.get("ghsa_id"):
            facts[-1]["aliases"] = [a["ghsa_id"]]
            ref = issue_identity.link_id(facts[-1]["link"])
            if ref:
                facts[-1]["issue_link"] = ref
    return facts


PHP_PAGE = 100   # the most this endpoint returns in one request


def php_labels(opts):
    opts = format_options("github_advisories",opts)
    return opts["vendor"], opts["product"]


def repository_cursor(url, links):
    """Only take the opaque cursor from a same-origin Link, never its request URL."""
    match = re.search(r'<([^>]+)>;\s*rel="?next\b',links,re.I)
    if not match:
        return None
    target = match.group(1)
    if not feed_io.https(target) or urllib.parse.urlsplit(target).hostname != urllib.parse.urlsplit(url).hostname:
        raise ValueError("unexpected pagination origin")
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(target).query,max_num_fields=30)
    if len(params.get("after",[])) != 1:
        raise ValueError("missing or ambiguous pagination cursor")
    return params["after"][0]


def src_php_advisories(opts, products, cutoff, timeout):
    """Read repository advisories. Preserve good rows if pagination fails."""
    opts = format_options("github_advisories",opts)
    limit = opts.get("max_pages",1)
    query = {"per_page":PHP_PAGE}
    if limit > 1:
        query.update(sort="updated",direction="desc")
    facts, seen, cursors, problems = [], set(), set(), []
    pair = php_labels(opts)
    skipped = 0
    for page in range(limit):
        response = {}
        try:
            data = http_json(query_url(opts["url"],query), timeout,
                             {"Accept":"application/vnd.github+json"},
                             **({"response_headers":response} if limit > 1 else {}))
            if not isinstance(data,list):
                raise ValueError("expected a list of repository advisories")
            older = False
            for item in data:
                try:
                    rows = php_facts([item],cutoff,pair,opts["_name"])
                    if not rows:
                        older = True
                        continue
                    key = item.get("ghsa_id") or rows[0]["id"]
                    if not isinstance(key,str) or not key:
                        raise ValueError("missing identifier")
                    if key not in seen:
                        seen.add(key)
                        facts.extend(rows)
                except (ValueError,AttributeError,TypeError):
                    skipped += 1
            if older:
                break
            cursor = repository_cursor(opts["url"],response.get("Link",""))
            if cursor is None and len(data)<PHP_PAGE:
                break
            if not cursor or cursor in cursors or page+1>=limit:
                problems.append("incomplete pagination, older records may be missing")
                break
            cursors.add(cursor)
            query["after"] = cursor
        except Exception as exc:
            if not facts:
                raise
            problems.append(f"page {page+1} failed ({type(exc).__name__})")
            break
    if skipped:
        problems.append(f"{skipped} unreadable record(s)")
    if problems:
        raise PartialSourceError("Repository advisories: " + ", ".join(problems),facts)
    return facts


# A stamp without a zone, or with only a date, is read as UTC, so an honest publisher east of UTC can be
# most of a day ahead of this clock. Up to this far ahead a date is kept exactly as the source gave it;
# further ahead it is not a date this tool can use, and the record is dropped and reported.
FUTURE_TOLERANCE = timedelta(hours=24)


def too_far_ahead(when, observed):
    return isinstance(when, datetime) and when > observed + FUTURE_TOLERANCE


def advisory_facts(name, opts, data, cutoff, article=None):
    """Bulletins are dated evidence. Only explicit product mappings assign vendor/product pairs."""
    rows, future = [], 0
    observed = clock()
    try:
        entries = advisory_entries(data, opts, cutoff, strict=True, details=True, article=article)
        for when, title, near, vid, link, alias, description, score_text, level in entries:
            if too_far_ahead(when, observed):
                future += 1
                continue
            sentence = opts.get("cve_scope") == "sentence"
            evidence = description if sentence else (title + " " + description).strip()
            text = evidence if sentence or opts.get("match_description") else title
            pairs = []
            for mapping in opts.get("products",[]):
                if _rx(mapping["pattern"]).search(text):
                    label = mapping["product"]
                    if mapping.get("version_pattern"):
                        version = _rx(mapping["version_pattern"]).search(text)
                        if version and version.group(1):
                            label += " " + version.group(1)
                    pairs.append((mapping["vendor"],label))
            if sentence:
                basis="sentence"
            elif vid in {v.upper() for v in CVE_RE.findall(title+" "+link)}:
                basis="headline"
            elif opts.get("cve_scope")=="explicit" and CVE_RE.fullmatch(vid):
                basis="explicit"
            elif vid.startswith("URL-"):
                basis="permalink"
            elif alias:
                basis="publisher_id"
            else:
                basis="body"
            signals = [key for key, pattern in opts.get("signals",{}).items()
                       if _rx(pattern).search(evidence)]
            score = None
            if opts.get("score_pattern"):
                match = _rx(opts["score_pattern"]).search(score_text)
                score = to_float(match.group(1)) if match else None
                if score is not None and not 0 <= score <= 10:
                    score = None
            row = fact(name, vid, pairs, title, near, updated=when, cvss=score,
                       published=when if score is not None or level else None, severity=level,
                       link=link if link.startswith("https://") else opts["url"])
            if opts.get("issue_links"):
                row["issue_link"] = issue_identity.link_id(link, opts["url"])
            # Each bulletin is remembered under its own address, so a later one from the same
            # publisher replaces it only by reusing that address.
            row["document_scoped"] = True
            rows.append({**row, "advisory_source": name, "advised_at": when,
                         "advisory_id_basis":basis, "registry_source":opts.get("_registered",False),
                         "advisory_category":opts.get("category",""), "advisory_signals":signals,
                         "advisory_text": evidence, "aliases": [alias] if alias else []})
    except ValueError as e:
        if rows:
            raise PartialSourceError(str(e), rows) from e
        if isinstance(e, EmptyList) and expected_empty(data, opts, observed):
            return []
        raise
    if future:
        message = f"{future} future-dated advisory record(s)"
        if not rows:
            raise ValueError(message)
        raise PartialSourceError(message, rows)
    return rows


def src_cisa(opts, products, cutoff, timeout):
    """Collect the primary catalog directly. Mirror and direct evidence share one origin."""
    data = collection(http_json(opts["url"], timeout), "vulnerabilities")
    return cisa_facts(opts, data, cutoff)


def cisa_facts(opts, data, cutoff):
    """Parse the same catalog rows in production and frozen historical checks."""
    facts, invalid = [], 0
    template = opts.get("record_url", ENRICHMENT["record_url"])
    for item in data:
        if not isinstance(item, dict):
            invalid += 1
            continue
        date = parse_dt(item.get("dateAdded"))
        vid = str(item.get("cveID") or "").strip().upper()
        if not date or not CVE_RE.fullmatch(vid):
            invalid += 1
            continue
        # The response already contains the entire catalog. Only known old
        # listings can be skipped between reconciliations.
        if date >= cutoff or opts.get("all_history") or vid not in opts.get("_known_listings", {}):
            facts.append(fact(opts.get("_name", "cisa"), vid,
                              [(item.get("vendorProject"), item.get("product"))],
                              item.get("vulnerabilityName"), item.get("shortDescription"),
                              exploited_sources=["cisa-kev"], exploited_at=date, listing_complete=True,
                              ransomware=item.get("knownRansomwareCampaignUse") == "Known",
                              link=record_url(template,vid)))
    if invalid or not data:
        raise PartialSourceError(f"Invalid or empty KEV catalog ({invalid} unreadable)", facts)
    return facts


def affected_product(entry):
    """Use explicit affected ranges or defaults when the CNA supplies statuses."""
    statuses = [entry["defaultStatus"]] if "defaultStatus" in entry else []
    for version in entry.get("versions", []):
        statuses.append(version.get("status"))
        statuses.extend(change.get("status") for change in version.get("changes", []))
    return not statuses or "affected" in statuses


def affected_pairs(cna, allow_packages=False):
    pairs, labelled = {}, False
    for entry in collection(cna,"affected"):
        vendor = entry.get("vendor","")
        product = entry.get("product") or (entry.get("packageName") if allow_packages else None)
        if not isinstance(product,str) or not product.strip() or not isinstance(vendor,str):
            continue
        if not vendor.strip() and not allow_packages:
            continue
        labelled = True
        if affected_product(entry):
            pairs[vendor,product] = None
    if not labelled:
        raise ValueError("missing affected products")
    return list(pairs)


def cna_facts(data,opts):
    """CNA assertions only. Keep each rating and vector together, even with multiple versions."""
    meta = data["cveMetadata"]
    vid = meta["cveId"]
    if not CVE_RE.fullmatch(vid):
        raise ValueError("invalid CVE identifier")
    if meta.get("state") == "REJECTED":
        return []
    published = parse_dt(meta.get("datePublished"))
    updated = parse_dt(meta.get("dateUpdated"))
    if meta.get("state") != "PUBLISHED" or not published or not updated:
        raise ValueError("missing CVE publication metadata")
    cna = data["containers"]["cna"]
    pairs = affected_pairs(cna,allow_packages=True)
    if not pairs:
        return []
    ratings = [item[key] for item in cna.get("metrics",[])
               for key in ("cvssV3_0","cvssV3_1","cvssV4_0") if key in item]
    description = next((d.get("value","") for d in cna.get("descriptions",[])
                        if d.get("lang","").lower().startswith("en")),"")
    rows = []
    link = trusted_reference((r.get("url") for r in cna.get("references",[])),opts)
    for score in ratings or [{}]:
        if ratings and (type(score.get("baseScore")) not in (int,float) or not 0<=score["baseScore"]<=10):
            raise ValueError("invalid CNA score")
        rows.append(fact(opts["_name"],vid,pairs,cna.get("title",""),description,published,updated,
                         score.get("baseScore"),score.get("baseSeverity"),
                         link=record_url(opts["record_url"],vid),vector=score.get("vectorString","")))
        if link:
            rows[-1]["issue_link"] = link
    add_claims(rows[0], version_claims.from_cve(cna.get("affected")))
    if opts.get("ssvc_provider"):
        try:
            assessment = public_data.assessment(data,opts,rows[0],fact)
        except (ValueError,AttributeError,TypeError,KeyError) as exc:
            raise PartialSourceError(f"{vid}: invalid SSVC assessment",rows) from exc
        if assessment:
            rows.append(assessment)
    return rows


def src_cve_changes(opts,products,cutoff,timeout):
    opts = format_options("cve_changes",opts)
    rows, problems, checkpoint = cve_changes.collect(opts,clock(),timeout,cna_facts,PartialSourceError)
    if "_coverage" in opts:
        opts["_coverage"].setdefault(opts["_name"],{}).update(checkpoint)
    elif clock()-cutoff > timedelta(hours=opts["initial_hours"]):
        problems.append("requested history predates the configured initial_hours window")
    if problems:
        raise PartialSourceError("; ".join(problems),rows)
    return rows


def enrich(conf, state, timeout):
    """Look up previously reported ambiguous IDs. The first warning never waits on these requests."""
    opts = {**ENRICHMENT, **conf["cfg"].get("enrichment", {})}
    facts, errors = [], []
    if not opts.get("enabled"):
        return facts, errors
    now = clock()
    queue = state.get("unresolved", {})
    due = sorted(queue, key=lambda k: queue[k].get("next", ""))
    for vid in due[:opts.get("max_per_run", 10)]:
        entry = queue[vid]
        if (parse_dt(entry.get("next")) or now) > now or not CVE_RE.fullmatch(vid):
            continue
        entry["next"] = (now + timedelta(minutes=opts.get("retry_minutes", 30))).isoformat()
        try:
            data = http_json(record_url(opts["url"],vid), min(timeout, 10), tries=1)
            if data["cveMetadata"]["cveId"].upper() != vid:
                raise ValueError("unexpected CVE identifier")
            pairs = affected_pairs(data["containers"]["cna"])
            entry.pop("failed", None)
            entry["next"] = (now + timedelta(minutes=opts.get("refresh_minutes", 1440))).isoformat()
            if not pairs:
                continue
            facts.append(fact("cve_org", vid, pairs, updated=parse_dt(data["cveMetadata"].get("dateUpdated")),
                              link=record_url(opts["record_url"],vid)))
        except (OSError, http.client.HTTPException, AttributeError, TypeError, KeyError, ValueError) as exc:
            entry["failed"] = True
            errors.append(f"cve_org: {vid} could not be resolved ({type(exc).__name__})")
    return facts, errors


def version_lookup(cfg):
    """Settings for finding affected versions that no reader supplied."""
    given = cfg.get("version_lookup", {})
    if not isinstance(given, dict):
        raise ConfigError("version_lookup must be an object")
    return {**LOOKUP_DEFAULTS, **given}


def look_up_versions(conf, findings, wanted, undecided, timeout, seconds, errors, answered=None):
    """Ask CVE.org, then NVD, for the affected versions of alerts that are about to go out.

    Only the CVE ID is sent. All requests of one cycle share one short budget. A failure or an empty answer
    changes nothing, so the alert goes out as it would have. After a failure nobody else is asked, because an
    answer from one publisher alone could clear a version that the silent one lists as affected. `undecided`
    tells whether an issue still needs more after the rows found so far. `answered` collects the issues whose
    earlier answers are being checked again, whether or not every request succeeded."""
    opts = version_lookup(conf["cfg"])
    deadline = time.monotonic() + seconds
    records = {name for name, entry in conf["cfg"].get("sources", {}).items()
               if isinstance(entry, dict) and entry.get("type") == "cve_changes"} | {"cve_publications"}
    steps = (("cve_org_versions", opts["url"], records,
              lambda data: version_claims.from_cve(data["containers"]["cna"].get("affected"))),
             ("nvd_versions", opts["nvd_url"], set(),
              lambda data: version_claims.from_nvd(data["vulnerabilities"][0]["cve"])))
    found = []
    for vid in wanted:
        rows = []
        # A record stored before affected versions were read says nothing about them.
        known = {row["sources"][0] for row in findings[vid]["records"] if row.get("version_claims")}
        for name, url, same, read in steps:
            left = deadline - time.monotonic()
            if left <= 0:
                print("  affected versions: no time left in this cycle, so the remaining alerts go out unchecked")
                return found + rows
            # A reader keeps its own records current. An earlier answer is asked for again only on purpose.
            if same & known or name in known and answered is None:
                continue
            try:
                claims = read(http_json(record_url(url, vid), min(left, timeout), tries=1))
            except (OSError, http.client.HTTPException, AttributeError, TypeError, KeyError, IndexError, ValueError) as exc:
                errors.append(f"{name}: the affected versions of {vid} could not be read ({type(exc).__name__})")
                print("  " + errors[-1])
                if answered is not None:
                    answered[vid] = False
                break
            if claims:
                rows.append({**fact(name, vid, []), "versions_only": True, "version_claims": claims})
                if not undecided(vid, rows):
                    break
            elif name in known:
                # The publisher took its ranges back, so they no longer prove anything.
                rows.append({**fact(name, vid, []), "versions_only": True, "retract_document": True})
        found += rows
        if answered is not None:
            answered.setdefault(vid, True)
    return found


def src_advisory(opts, products, cutoff, timeout, read=None):
    return publication_reader.collect(opts,cutoff,timeout,advisory_facts,PartialSourceError,read)


# Only wire formats are code. The default names, endpoints and metadata live in data.
def src_csaf(opts,products,cutoff,timeout):
    opts = format_options("csaf",opts)
    previous = opts.get("_coverage",{}).get(opts["_name"],{})
    if previous.get("started") and not previous.get("retry_from") and not opts.get("all_history"):
        cutoff = max(cutoff,parse_dt(previous["started"])-timedelta(days=1))
    return csaf_reader.collect(opts,cutoff,timeout,fact,PartialSourceError)


def src_backup(opts,products,cutoff,timeout):
    body = public_data.download_backup(opts,timeout)
    return public_data.backup_facts(body,opts,fact,PartialSourceError)


def src_scores(opts,products,cutoff,timeout):
    if "_ids" not in opts:
        raise ValueError("daily scores require a local issue index and cannot reconstruct earlier scores")
    body = feed_io.read_feed(opts["url"],timeout,same_host_redirect=True,verbatim=True)
    return public_data.score_facts(body,opts,clock(),fact,PartialSourceError)


STRUCTURED_READERS = {"kev_backup":src_backup,"epss_csv":src_scores,
                      "csaf":src_csaf,"cve_changes":src_cve_changes,"catalog":src_circl_kev, "euvd":src_euvd,
                      "cvrf":src_msrc, "github_advisories":src_php_advisories}


try:
    _settings = read_object(project_layout.SCHEMAS / "stack.schema.json")["properties"]
    PROFILES = _settings["sources"]["properties"]
    ENRICHMENT = {k:v["default"] for k,v in _settings["enrichment"]["properties"].items() if "default" in v}
    SOURCES = {name:STRUCTURED_READERS[spec["properties"]["type"]["const"]]
               for name,spec in PROFILES.items() if not spec.get("x-explicit")}
    LOOKUP_DEFAULTS = {k:v["default"] for k,v in _settings["version_lookup"]["properties"].items()}
except (OSError, ValueError, TypeError, KeyError, ConfigError):
    PROFILES, SOURCES, ENRICHMENT, LOOKUP_DEFAULTS = {}, {}, {}, {}  # check_settings reports schema errors before collection


def structured_readers(cfg):
    readers = dict(SOURCES) if cfg.get("include_default_sources",True) else {}
    for name,opts in cfg.get("sources",{}).items():
        if isinstance(opts,dict):
            reader = STRUCTURED_READERS.get(opts.get("type")) or SOURCES.get(name)
            if reader:
                readers[name] = reader
    return readers


def enabled_readers(cfg):
    """Resolve live subscriptions before applying per-run polling deadlines."""
    readers = structured_readers(cfg)
    sources = cfg.get("sources", {})
    for name, opts in sources.items():
        if isinstance(opts, dict) and opts.get("type") in CONFIGURED_TYPES:
            readers[name] = src_cisa if opts["type"] == "cisa" else src_advisory
    return {name: fn for name, fn in readers.items() if sources.get(name, {}).get("enabled", True)}


def format_options(kind, opts=None):
    """Resolve a protocol's default profile when the parser is called on its own."""
    opts = opts or {}
    default = next(name for name,spec in PROFILES.items() if spec["properties"]["type"]["const"]==kind)
    return reader_options(opts.get("_name",default), {"type":kind,**opts})


def reader_options(name, opts):
    kind = opts.get("type")
    profile = PROFILES.get(name) or next((s for s in PROFILES.values()
        if s["properties"]["type"]["const"] == kind), None)
    defaults = {k:v["default"] for k,v in profile["properties"].items() if "default" in v} if profile else {}
    return {**defaults, **opts, "_name":name}


# ---------- facts -> alerts (driven entirely by stack.json and rules.json) ----------

ASSESSMENT_FIELDS = ("cvss", "severity", "attack_vector", "privileges_required", "user_interaction",
                     "confidentiality_impact", "integrity_impact", "availability_impact")


def combine(facts):
    """Merge what different sources say about the same flaw into one record.
    A record with no ID cannot be told apart from any other, so it is left out."""
    merged = {}
    # A row with affected versions and nothing else adds to a flaw that another row reports.
    for f in sorted(facts, key=lambda row: bool(row.get("versions_only"))):
        if not f["id"] or f.get("retract_document"):
            continue
        m = merged.get(f["id"])
        if f.get("versions_only"):
            if m:
                m["records"].append(f)
            continue
        if not m:
            merged[f["id"]] = {**f, "records": [f], "pairs": list(f["pairs"]), "exploited_since": dict(_since(f)),
                               "complete_catalogs": set(f["exploited_sources"]) if f.get("listing_complete") else set()}
            continue
        m["records"].append(f)
        if f.get("listing_complete"):
            m["complete_catalogs"] |= set(f["exploited_sources"])
        m["sources"] = sorted(set(m["sources"]) | set(f["sources"]))
        m["pairs"] += [p for p in f["pairs"] if p not in m["pairs"]]
        m["exploited_sources"] = sorted(set(m["exploited_sources"]) | set(f["exploited_sources"]))
        for name, when in _since(f).items():
            m["exploited_since"][name] = min(when, m["exploited_since"].get(name, when))
        for key in ("title", "description", "severity", "link", "attack_vector", "privileges_required", "user_interaction"):
            m[key] = m[key] or f[key]
        for key, pick in (("published", min), ("updated", max), ("exploited_at", max), ("exploited_first_at", min),
                          ("cvss", max), ("epss", max)):
            vals = [x for x in (m[key], f[key]) if x is not None]
            m[key] = pick(vals) if vals else None
        m["ransomware"] = m["ransomware"] or f["ransomware"]
        m["publicly_disclosed"] = m["publicly_disclosed"] or f["publicly_disclosed"]
    for m in merged.values():
        # Keep each assessment intact for policy decisions.
        m["reported_packages"] = sorted({name for row in m["records"] for name in row.get("reported_packages", [])})
        direct = [row for row in m["records"] if row.get("daily_score")]
        if direct:
            m["epss"] = max(direct,key=lambda row:row["updated"])["epss"]
        m["assessments"] = []
        for row in m["records"]:
            if row.get("assessment_scoped") or any(row.get(key) is not None for key in ASSESSMENT_FIELDS):
                m["assessments"].append({**{k: row.get(k) for k in ASSESSMENT_FIELDS},
                                         "_rated_pairs": row["pairs"],
                                         "_catalogs": row["exploited_sources"] if row["listing_complete"] else None,
                                         "published": row["published"],
                                         "_rating_link": row["link"], "_rating_title": row["title"],
                                         "assessment_source": row["sources"][0],
                                         "assessment_description": row["description"]})
        m["assessments"].sort(key=lambda a: a["cvss"] if a["cvss"] is not None else -1, reverse=True)
        derive(m)
    return merged


def derive(m):
    """Fill in the facts that follow from the merged ones. Kept separate so the back test can rebuild a
    finding 'as known on an earlier date' and derive the same facts the same way."""
    m.setdefault("cvss_changed_at", None)
    m.setdefault("first_seen_at", None)
    m["has_cve"] = m["id"].startswith("CVE-")
    m["exploited"] = bool(m["exploited_sources"])
    if m["exploited_since"]:
        m["exploited_first_at"] = min(m["exploited_since"].values())    # earliest catalog to list it
        m["exploited_listed_at"] = max(m["exploited_since"].values())   # most recent catalog to start listing it
    else:
        m["exploited_listed_at"] = m["exploited_first_at"]
    m["exploited_first_sources"] = sorted(name for name, when in m["exploited_since"].items()
                                          if when == m["exploited_first_at"])
    m["exploited_source_count"] = len(m["exploited_sources"])
    m["in_cisa_kev"] = "cisa-kev" in m["exploited_sources"]
    m["text"] = " | ".join([m["title"], m["description"]] + sorted({f"{v} {p}".strip() for v, p in m["pairs"]}))
    return m


def observe(findings, memory, now, baseline, products=(), *, conf=None, rule_time=None):
    """Replace the sources' claims about WHEN with what the tool itself has seen, and update its memory.

    memory = {"listings": {catalog: {flaw id: date first seen, or None for 'old, date unknown'}},
              "flaws": {flaw id: {"cvss", "cvss_changed_at", "first_seen_at"}}}
    A listing is dated, in order:
      1. as remembered, if the tool has seen this catalog list this flaw before;
      2. by the catalog's own claim, when taking a baseline (first run, or a whole catalog new to the tool):
         existing history is not news, and an undated baseline entry counts as old;
      3. as NOW, when the tool should have seen it before and did not: either the catalog's complete list
         was already known, or a source whose record of this flaw was read before now adds the listing;
      4. otherwise by the claim, or NOW if there is none (better an alert than a silent miss). This
         includes a partial catalog's listing in a record read for the first time: nothing shows
         the listing was absent before, whatever other sources have said about the flaw.
    Track score revisions even before subscription. Only an earlier product match counts as
    prior knowledge when dating a new listing from a partial catalog."""
    if conf is None:
        conf = {"products": products}
    listings, flaws = memory["listings"], memory["flaws"]
    new_catalogs = {c for f in findings.values() for c in f["exploited_sources"]} - set(listings)
    for f in findings.values():
        known_flaw = "first_seen_at" in flaws.get(f["id"], {})
        for catalog in f["exploited_sources"]:
            book = listings.setdefault(catalog, {})
            claimed = f["exploited_since"].get(catalog)
            if f["id"] in book:
                when = parse_dt(book[f["id"]])
            elif baseline:
                when = claimed
            elif catalog in f["complete_catalogs"]:
                when = claimed if catalog in new_catalogs else now
            else:
                first_report = all(r.get("_first_report") for r in f["records"] if catalog in r["exploited_sources"])
                when = now if known_flaw and not first_report else (claimed or now)
            if when and when > now:
                when = now      # a listing cannot have begun after the tool saw it
            book[f["id"]] = when.isoformat() if when else None
        track_ratings(f, flaws, now)
        prepare_finding(f, memory, conf, now, rule_time or now, observed=True)
    return findings


def track_confirmation(f, memory, conf, now):
    """Remember when a lead the user was already sent became confirmed.

    The confirming record can be read late and carry an older date, which would hide the change.
    Only evidence from another catalog counts. Trusting a different catalog in the rules is not news."""
    rec = memory["flaws"].setdefault(f["id"], {})
    if f["exploited"] and not f["exploited_confirmed_at"]:
        rec["lead"] = f["exploited_sources"]
        return
    lead = rec.pop("lead", None)
    if lead is None or not f["exploited"] or set(f["exploited_sources"]) <= set(lead):
        return
    queued = any(a["id"] == f["id"] for batch in memory.get("pending", {}).values() for a in batch)
    if queued or any(f"{tier}|{f['id']}" in memory.get("seen", {}) for tier in conf.get("tiers", {})):
        rec.setdefault("confirmation_learned_at", now.isoformat())


def prepare_finding(f, memory, conf, now, rule_time, added=None, *, observed=False):
    """Restore local dates and grouped origins before any product conditions run."""
    vid = f["id"]
    for catalog in f["exploited_sources"]:
        book = memory["listings"].get(catalog, {})
        if vid in book:
            when = parse_dt(book[vid])
            if when:
                f["exploited_since"][catalog] = when
            else:
                f["exploited_since"].pop(catalog, None)
    if not f["exploited_since"]:
        f["exploited_first_at"] = None
    derive(f)
    group_origins(f, conf)
    if observed:
        track_confirmation(f, memory, conf, now)
    f["_confirmation_learned"] = parse_dt(memory["flaws"].get(vid, {}).get("confirmation_learned_at"))
    group_origins(f, conf)
    f["rule_time"] = min([rule_time] + [r["_rule_time"] for r in f["records"] if "_rule_time" in r])
    rec = memory["flaws"].get(vid, {})
    first = parse_dt(memory.get("first_observed", {}).get(vid))
    previous = parse_dt(rec.get("first_seen_at"))
    if not first:
        first = min((r["observed_at"] for r in f["records"] if r.get("observed_at")), default=now)
    f["first_seen_at"] = min(first, previous) if previous else first
    restore_ratings(f, rec)
    with clock_set(f["rule_time"]):
        if added is not None and not any(product_evidence(f, added)):
            return None
        if matched_products(f, conf["products"]):
            memory["flaws"].setdefault(vid, {})["first_seen_at"] = f["first_seen_at"].isoformat()
            if vid in memory.get("unresolved", {}):
                f["verified_at"] = now
    return f


def rating_key(source, pair, catalogs):
    return json.dumps([source, pair, catalogs])


def track_ratings(finding, flaws, now):
    """A score revision for one product cannot refresh an older score for another."""
    score = finding["cvss"]
    rec = flaws.setdefault(finding["id"], {})
    previous_score = rec.setdefault("cvss", score)
    if score is not None and score != previous_score:
        rec.update(cvss=score, cvss_changed_at=now.isoformat())
    history = rec.setdefault("ratings", {})
    scores = {}
    for row in finding["records"]:
        for pair in row["pairs"] or [("", "")]:
            key = rating_key(row["sources"][0],pair,row.get("exploited_sources") if row["listing_complete"] else None)
            scores.setdefault(key, set())
            if row["cvss"] is not None:
                scores[key].add(row["cvss"])
    for key, values in scores.items():
        previous = history.get(key)
        history[key] = {str(v): (previous.get(str(v), now.isoformat()) if previous is not None else None)
                        for v in values}


def restore_ratings(finding, rec):
    """Rechecking stored evidence cannot create a score change."""
    finding["cvss_changed_at"] = parse_dt(rec.get("cvss_changed_at"))
    history = rec.get("ratings", {})
    for assessment in finding["assessments"]:
        changes = {}
        for pair in assessment["_rated_pairs"] or [("", "")]:
            key = rating_key(assessment["assessment_source"],pair,assessment["_catalogs"])
            changes[json.dumps(pair)] = parse_dt(history.get(key, {}).get(str(assessment["cvss"])))
        assessment["_changes"] = changes


def labelled_contexts(finding, vendor, label):
    """Keep both ratings and publisher notices attached to the products they identify."""
    pair = (vendor,label)
    records = finding.get("records",[])
    scoped = [row for row in records if not row["pairs"] or pair in row["pairs"]]
    base = dict(finding,vendor=vendor,product=label)
    if len(scoped) != len(records):
        # The first merged record can be a notice for a different product.
        for field in ("advised_at","advisory_source","advisory_signals","advisory_link",
                      "advisory_text","advisory_category","advisory_id_basis"):
            base.pop(field,None)
        for field in ("title","description","link"):
            base[field] = next((r[field] for r in scoped if r[field]),"")
    notices = [{"advised_at":row["advised_at"], "advisory_source":row["advisory_source"],
                "advisory_link":row["link"], "title":row["title"] or base["title"],
                "advisory_id_basis":row.get("advisory_id_basis",""),
                "advisory_category":row.get("advisory_category",""),
                "advisory_signals":row.get("advisory_signals",[]),
                "advisory_text":row.get("advisory_text",row["description"])}
               for row in scoped if row.get("advised_at")]
    assessments = [a for a in finding.get("assessments",[]) if not a["_rated_pairs"] or pair in a["_rated_pairs"]]
    if not assessments and finding.get("assessments"):
        # Product evidence without an applicable rating can still match a catalog.
        base.update(dict.fromkeys(ASSESSMENT_FIELDS))
        base.update(assessment_source=None, assessment_description=None, cvss_changed_at=None)
    for assessment in assessments or [{}]:
        ctx = {**base,**assessment}
        changes = assessment.get("_changes")
        if changes is not None:
            ctx["cvss_changed_at"] = changes.get(json.dumps(pair),changes.get(json.dumps(("", ""))))
        for notice in notices or [{}]:
            yield {**ctx,**notice}


def excluded_label(product, label):
    if product.get("exclude_products") and label and _matches(label, product["exclude_products"]):
        return True
    if product.get("version_pattern"):
        match = _rx(product["version_pattern"]).fullmatch(label)
        if match and match.group(1):
            return not _contains(product["installed_versions"], match.group(1))
    return False


_LABEL_OPS = ("==", "!=", "matches", "contains", "in", "exists")
_label_verdicts = {}  # id(condition) -> (condition, {(vendor, label): True, False or None})


def _from_label(cond, ctx):
    """What the vendor and product label alone settle: True, False, or None when other evidence decides."""
    for group, settles in (("all", False), ("any", True)):
        if group in cond:
            undecided = False
            for part in cond[group]:
                verdict = _from_label(part, ctx)
                if verdict is settles:
                    return settles
                undecided = undecided or verdict is None
            return None if undecided else not settles
    if "not" in cond:
        verdict = _from_label(cond["not"], ctx)
        return None if verdict is None else not verdict
    if cond["field"] in ("vendor", "product") and cond["op"] in _LABEL_OPS:
        return bool(OPS[cond["op"]](ctx[cond["field"]], cond.get("value")))
    return None


def label_applies(cond, vendor, label, contexts):
    """Whether a product condition holds for one vendor and product label of a flaw.

    Whatever the label settles by itself is the same for every flaw and every run, so it is worked out
    once. Only when the label leaves it open is the condition judged against the flaw's own evidence.
    The condition object is kept so its identity stays unique. Replace a condition to change it."""
    entry = _label_verdicts.get(id(cond))
    if entry is None or entry[0] is not cond:
        if len(_label_verdicts) > 4096:
            _label_verdicts.clear()
        entry = _label_verdicts[id(cond)] = (cond, {})
    known, key = entry[1], (vendor, label)
    if key not in known:
        if len(known) > 200_000:
            known.clear()
        try:
            known[key] = _from_label(cond, {"vendor": vendor, "product": label})
        except (KeyError, TypeError, ValueError, re.error):
            known[key] = None  # judge it in full, exactly as written
    verdict = known[key]
    return any(evaluate(cond, ctx) for ctx in contexts()) if verdict is None else verdict


def product_evidence(finding, products):
    """An exact label takes priority over ambiguous evidence, regardless of source order."""
    contexts = {}
    for product in products:
        confirmed, possible = [], []
        for vendor, label in sorted(set(finding["pairs"]) or {("", "")}):
            vendor, label = vendor.strip(), label.strip()
            if excluded_label(product, label):
                continue

            def labelled(pair=(vendor, label)):
                if pair not in contexts:
                    contexts[pair] = list(labelled_contexts(finding, *pair))
                return contexts[pair]
            if label_applies(product["match"], vendor, label, labelled):
                confirmed.append((product, vendor, label, "confirmed"))
            elif "possible" in product and label_applies(product["possible"], vendor, label, labelled):
                possible.append((product, vendor, label, "uncertain"))
        yield from confirmed or possible


def matched_products(finding, products):
    return [(p, v, label) for p, v, label, status in product_evidence(finding, products)
            if status == "confirmed"]


def render(template, ctx, labels=None):
    """Fill {field} placeholders in a rule's 'why' text. Dotted names such as {stack.name} work too."""
    def show(m):
        v = lookup(ctx, m.group(1))
        if isinstance(v, list):
            if labels and m.group(1) in ("exploited_sources", "exploited_first_sources"):
                v = [labels.get(name, name) for name in v]
            return ", ".join(map(str, v)) or "n/a"
        if isinstance(v, datetime):
            return v.date().isoformat()
        return "n/a" if v is None else str(v)
    return re.sub(r"\{([\w.]+)\}", show, template)


def repeats_listing(finding, catalog, original):
    """Whether a catalog only repeats another's listing: it gives no time, and the same day.
    Compares the dates the catalogs publish. When the tool first saw them says nothing about copying."""
    def claims(name):
        return [when for row in finding.get("records", ()) if name in row["exploited_sources"]
                for when in [_since(row).get(name)]]
    days = {when.astimezone(timezone.utc).date() for when in claims(original) if when}
    copies = [when and when.astimezone(timezone.utc) for when in claims(catalog)]
    return bool(copies) and all(when and when.time() == datetime.min.time() and when.date() in days for when in copies)


def group_origins(finding, conf):
    origins = dict(conf.get("evidence_groups", {}))
    for catalog, original in conf.get("repeated_listings", {}).items():
        if repeats_listing(finding, catalog, original):
            origins[catalog] = origins.get(original, original)
    finding["origins"] = sorted({origins.get(s, s) for s in finding["exploited_sources"]})
    finding["exploited_source_count"] = len(finding["origins"])
    # Confirmed once a trusted catalog lists it or a second origin agrees, whichever came first.
    # A listing without a date is as old as the first one that has a date.
    confirming = {name.casefold() for name in conf.get("confirming_sources", ())}
    first, dates, trusted = finding["exploited_first_at"], {}, []
    for source in finding["exploited_sources"]:
        when = finding["exploited_since"].get(source) or first
        if when:
            origin = origins.get(source, source)
            dates[origin] = min(when, dates.get(origin, when))
            if source.casefold() in confirming:
                trusted.append(when)
    confirmed = min(trusted + sorted(dates.values())[1:2], default=None)
    learned = finding.get("_confirmation_learned")
    finding["exploited_confirmed_at"] = max(confirmed, learned) if confirmed and learned else confirmed


def version_verdict(finding, product, status, conf, held=None):
    """Whether the versions we run of one product are affected: {"status", "reason", "ranges", "gap"}.

    Only claims about the listed labels can clear a version. A claim about a related label that could cover
    it leaves doubt. `gap` means that asking another source could settle it. An alert already `held` is judged
    by the last known list and by vendor support on the day it was held, so time alone does not reopen it.
    Support is a question about the day of the run, not about the day the rules measure from."""
    lists = conf.get("versions") or {}
    entry = lists.get("known" if held else "current", {}).get(product["name"])
    claims, labels = [], {}
    for row in finding.get("records", ()):
        for made in row.get("version_claims", ()):
            pair = (made[0], made[1])
            if pair not in labels:
                labels[pair] = not excluded_label(product, made[1]) and label_applies(
                    product["match"], *pair, lambda: list(labelled_contexts(finding, *pair)))
            if labels[pair]:
                claims.append(made)
    named = [made for made in claims if entry and made[1].casefold() in entry["labels"]]
    shown = named or claims
    ranges = version_claims.describe(shown) if len({made[1].casefold() for made in shown}) == 1 else ""
    verdict = {"status": "unknown", "ranges": ranges, "label": " ".join(shown[0][1].split()) if ranges else "", "gap": False}
    if status != "confirmed":
        return {**verdict, "reason": "the product itself is uncertain"}
    if not entry:
        return {**verdict, "reason": "no current list of installed versions"}
    versions = installed.supported(entry, held["since"][:10] if held else lists["day"])
    found, reason = version_claims.compare(named, versions)
    if found == "not_affected":
        others = [made for made in claims if made not in named]
        doubt = next((made[1] for made in others for text, _ in versions if version_claims.judge(
            made, version_claims.number(text))[0] in ("affected", "unknown")), None)
        wording = [row[key] for row in finding.get("records", ()) for key in ("title", "description", "advisory_text")
                   if row.get(key)]
        if doubt:
            found, reason = "unknown", f"the ranges for {doubt} could also apply"
        elif conf.get("version_doubt") and _matches(wording, conf["version_doubt"]):
            found, reason = "unknown", "a report casts doubt on the fix or the affected versions"
    gap = found == "unknown" and not held and version_claims.incomplete(named, versions)
    return {**verdict, "status": found, "reason": reason, "gap": gap}


def assess(finding, conf):
    """The one place a flaw is judged. For each product it affects, returns
    {"product", "ctx", "ignored_by", "set_aside", "results": [(rule, fired)], "version", "holds", "holding"}.
    An ignore entry sets aside only the evidence it matches, and rules see the rest. A product with no evidence
    left is ignored and has no results. An entry with mode hold does the same, but `holds` keeps the rules it
    stopped, so the alert can still be sent if the entry stops applying. `holding` names the hold entries that
    matched, and `silenced` tells whether they left no evidence.
    Alerts, --explain and the back test all read this, so they cannot disagree."""
    group_origins(finding, conf)
    entries = conf.get("ignores", [])
    out, verdicts = [], {}
    for p, vendor, product, status in product_evidence(finding, conf["products"]):
        condition = p["possible"] if status == "uncertain" else p["match"]
        held = finding.get("_held", {}).get(p["name"])
        if (p["name"], status) not in verdicts:
            today = version_verdict(finding, p, status, conf)
            verdicts[p["name"], status] = version_verdict(finding, p, status, conf, held) if held else today, today
        version, today = verdicts[p["name"], status]
        ctx = {**finding, "vendor": vendor, "product": product,
               "stack": {"name": p["name"], "tags": p.get("tags", []), "version_status": version["status"]}}
        contexts = []
        for evidence in labelled_contexts(finding,vendor,product):
            evidence["stack"] = ctx["stack"]
            if evaluate(condition, evidence):
                contexts.append(evidence)
        rules = [rule for rule in conf["rules"] if rule.get("scope", "confirmed") == status]
        found = _apply_entries(entries, rules, contexts)
        if held and today["status"] != version["status"]:
            # What held the earlier alert may be out of date by now. It must not stop a more urgent one.
            level = conf["tiers"].get(held["tier"], {}).get("rank", float("inf"))
            urgent = [rule for rule in rules if conf["tiers"][rule["tier"]]["rank"] < level]
            stack = {**ctx["stack"], "version_status": today["status"]}
            newer = _apply_entries(entries, urgent, [{**c, "stack": stack} for c in contexts])
            found = _apply_entries(entries, [rule for rule in rules if rule not in urgent], contexts)
            found["matched"].update(newer["matched"])
            found["holds"] += newer["holds"]
        results = [] if found["ignored_by"] else [(rule, rule["name"] in found["matched"]) for rule in rules]
        out.append({"product": p, "ctx": ctx, "considered": len(contexts), "results": results, "status": status,
                    "version": version, **found})
    return out


def _apply_entries(entries, rules, contexts):
    """What the ignore entries leave of one product's evidence, and which rules fire on it."""
    set_aside, holds, holding = {}, [], []
    for ig in entries:
        if ig.get("mode", "ignore") != "ignore":
            continue
        kept = [c for c in contexts if not evaluate(ig["when"], c)]
        if len(kept) < len(contexts):
            entry = ig.get("name") or "ignore entry"
            set_aside[entry] = set_aside.get(entry, 0) + len(contexts) - len(kept)
            contexts = kept
    ignored = ", ".join(map(repr, set_aside)) if set_aside and not contexts else None
    matched = {} if ignored else _firing(rules, contexts)
    for ig in entries:
        if ignored or ig.get("mode", "ignore") == "ignore":
            continue
        kept = [c for c in contexts if not evaluate(ig["when"], c)]
        if len(kept) == len(contexts):
            continue
        left = _firing(rules, kept)
        stopped = [(rule, matched[rule["name"]]) for rule in rules
                   if rule["name"] in matched and rule["name"] not in left]
        if stopped:
            holds.append({"entry": ig.get("name") or "ignore entry", "stopped": stopped})
        contexts, matched = kept, left
        holding.append(ig.get("name") or "ignore entry")
    return {"ignored_by": ignored, "set_aside": set_aside, "matched": matched, "holds": holds, "holding": holding,
            "silenced": bool(holding) and not contexts}


def _firing(rules, contexts):
    """{rule name: the first piece of evidence that fires it}"""
    choices = ((rule["name"], next((c for c in contexts if evaluate(rule["when"], c)), None)) for rule in rules)
    return {name: choice for name, choice in choices if choice is not None}


def uses_advisory(condition):
    if "field" in condition:
        return condition["field"] in ("advisory_source", "advised_at", "advisory_text", "advisory_category", "advisory_signals", "advisory_id_basis")
    if "not" in condition:
        return uses_advisory(condition["not"])
    return any(uses_advisory(c) for c in condition.get("all", condition.get("any", [])))


def apply_rules(findings, conf, *, matched_pairs=None, holds=None, gaps=None):
    """Turn findings into alerts. Keep the most urgent tier per flaw.
    `holds` collects the alerts a hold entry stopped. `gaps` collects the IDs of alerts whose
    affected versions another source might still settle."""
    alerts = []
    sources = conf.get("cfg", {}).get("sources", {})
    labels = conf.get("cfg", {}).get("delivery", {}).get("timeline_labels", {})
    for f in findings.values():
        by_tier, pages = {}, {}
        for hit in assess(f, conf):
            p, ctx = hit["product"], hit["ctx"]
            if holds is not None:
                holds.extend(version_holds.candidates(f["id"], hit, conf["tiers"], lambda rule, c: render(
                    rule.get("why") or rule["name"], c, labels)))
            for r, fired in hit["results"]:
                if fired:
                    if gaps is not None and hit["version"]["gap"]:
                        gaps.add(f["id"])
                    ctx = hit["matched"][r["name"]]
                    if matched_pairs is not None:
                        matched_pairs.setdefault((f["id"], r["tier"]), set()).add((ctx["vendor"], ctx["product"]))
                    a = by_tier.setdefault(r["tier"], {"stack": [], "why": [], "rules": [],
                                                       "assessment_sources": [], "score": ctx["cvss"],
                                                       "applicability": hit["status"],
                                                       "link": ctx.get("_rating_link") or ctx["link"],
                                                       "_title": ctx.get("_rating_title") or ctx["title"],
                                                       "_published": ctx["published"]})
                    if r.get("send_on_first_run"):
                        a["send_on_first_run"] = True
                    source = ctx.get("assessment_source")
                    if ctx.get("advisory_link") and uses_advisory(r["when"]):
                        pages[r["tier"]] = (ctx["advisory_link"], ctx["title"])
                    elif r["tier"] not in pages:
                        # Product labels can differ between a bulletin and its structured rating.
                        page = csaf_reader.advisory_page(sources.get(source, {}), ctx.get("_rating_link"),
                                                         f.get("records", ()))
                        if page:
                            pages[r["tier"]] = (page["link"], page["title"] or ctx["_rating_title"])
                    if source and source not in a["assessment_sources"]:
                        a["assessment_sources"].append(source)
                    why = render(r.get("why") or r["name"], ctx, labels)
                    a["stack"] += [p["name"]] if p["name"] not in a["stack"] else []
                    line = version_line(p["name"], hit["version"])
                    if line and line not in a.setdefault("versions", []):
                        a["versions"].append(line)
                    a["why"] += [why] if why not in a["why"] else []
                    a["rules"] += [r["name"]] if r["name"] not in a["rules"] else []
        tiers = sorted(by_tier, key=lambda t: conf["tiers"][t]["rank"])
        for t in (tiers[:1] if conf["escalate_only"] else tiers):
            published = by_tier[t].pop("_published")
            when = f["exploited_at"] or published or f["updated"]
            title = by_tier[t].pop("_title")
            if t in pages:
                by_tier[t]["link"], title = pages[t]
            alerts.append({"tier": t, "id": f["id"], "exploited": f["exploited"], **by_tier[t],
                           "title": (title or "Affects: " + ", ".join(by_tier[t]["stack"]))[:220],
                           "date": when.isoformat() if when else None})
    alerts.sort(key=lambda a: a["date"] or "", reverse=True)       # newest first...
    alerts.sort(key=lambda a: conf["tiers"][a["tier"]]["rank"])    # ...most urgent tier on top
    return alerts


def version_line(name, version):
    """What an alert says about versions. Never which versions we run."""
    line = f"Affected {version['label'] or name} versions: {version['ranges']}" if version["ranges"] else ""
    if version["status"] == "affected":
        line += (". " if line else f"{name}: ") + "An installed version is affected"
    return line


def skipped_products(conf, state):
    """Names from vendors we watch that no watched product matches, for a person to decide on. Two kinds:
    "narrowed"   our own product entry leaves out a name that the shared catalog's entry includes
    "exploited"  a recently exploited flaw that names only products we do not watch"""
    now, watched, settings = clock(), conf["products"], conf["cfg"].get("skipped_names", {})
    oldest = now - timedelta(days=settings.get("days", skipped_names.DAYS))

    def could_match(product, vendor, label):
        """By name alone. None when the flaw's own text decides."""
        verdicts = [label_applies(product[key], vendor, label, lambda: [{"vendor": vendor, "product": label}])
                    for key in ("match", "possible") if key in product]
        return any(verdicts) or (None if any(_from_label(product[key], {"vendor": vendor, "product": label}) is None
                                             for key in ("match", "possible") if key in product) else False)
    names = {}
    for vid, rows in state["evidence"].items():
        for row in rows:
            for vendor, label in row["pairs"]:
                if vendor.strip() and label.strip():
                    names.setdefault((vendor.strip(), label.strip()), set()).add(vid)
    verdicts = {pair: [could_match(p, *pair) for p in watched] for pair in names}
    vendors = {vendor.casefold() for (vendor, _), found in verdicts.items() if True in found}

    def answered(vendor, label):
        # An explicit exclusion on a watched product is an answer as well.
        return any(evaluate(entry["when"], {"vendor": vendor, "product": label}) for entry in settings.get("not_used", ())) \
            or any(hit and excluded_label(p, label) for p, hit in zip(watched, verdicts[vendor, label]))
    rows = []
    shared = conf["shared_catalog"]
    changed = [shared[p["name"]] for p in watched if p["name"] in shared
               and any(p.get(key) != shared[p["name"]].get(key) for key in ("match", "possible"))]
    for pair, vids in names.items():
        if not any(found is not False for found in verdicts[pair]) and not answered(*pair):
            rows += [("narrowed", p["name"], *pair, dict.fromkeys(vids)) for p in changed if could_match(p, *pair)]
    left_out = {(vendor, label) for _, _, vendor, label, _ in rows}
    chosen = {p["name"] for p in watched}
    for vid, saved in state["evidence"].items():
        if not any(row.get("exploited_sources") for row in saved):
            continue
        finding = stored_finding(conf, state, vid, now, now)
        when = finding and finding["exploited_first_at"]
        if not when or when < oldest or any(product_evidence(finding, watched)):
            continue
        for pair in {(vendor.strip(), label.strip()) for vendor, label in finding["pairs"]} & names.keys() - left_out:
            if pair[0].casefold() in vendors and not answered(*pair):
                heading = next((name for name, p in shared.items() if name not in chosen and could_match(p, *pair)), pair[0])
                rows.append(("exploited", heading, *pair, {vid: when}))
    return skipped_names.group(rows)


def explain(vid, findings, conf, errors=()):
    f = findings.get(vid.upper()) or findings.get(vid)
    if errors:
        print("These sources could not be read in full, so what follows may be incomplete:")
        for e in errors:
            print(f"  {e}")
    if not f:
        asked = ", ".join(sorted({e.split(":")[0] for e in errors}))
        print(f"{vid}: no source that answered reported this flaw inside the lookback window."
              + (f" That is not the same as 'not known': {asked} could not be read in full." if errors else ""))
        return
    hits = assess(f, conf)
    shown = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in f.items()
             if k not in ("records", "pairs", "text", "complete_catalogs", "listing_complete")}
    shown["exploited_since"] = {k: v.date().isoformat() for k, v in f["exploited_since"].items()}
    shown["observations"] = [{"source": r["sources"][0], "observed_at": r["observed_at"].isoformat()}
                             for r in f.get("records", []) if r.get("observed_at")]
    print(json.dumps(shown, indent=1, ensure_ascii=False, default=datetime.isoformat))
    print("vendor / product pairs:", "; ".join(f"{v} / {p}" for v, p in f["pairs"][:12]),
          "..." if len(f["pairs"]) > 12 else "")
    print("\nproducts matched:", ", ".join(h["product"]["name"] for h in hits) or "none (so no rule can fire)")
    for h in hits:
        name = h["product"]["name"]
        print(f"  {name}: {h['status']}")
        if h["version"]["ranges"]:
            print(f"    Affected versions: {h['version']['ranges']}")
        print(f"    Installed versions: {h['version']['status']} ({h['version']['reason']})")
        for held in h["holds"]:
            print(f"    HELD BACK by {held['entry']!r}: " + ", ".join(rule["name"] for rule, _ in held["stopped"]))
        if "inventory" in conf:
            print("    Watched via", selection_reason(conf, h["product"]))
        if h["ignored_by"]:
            print(f"  {name:<34} IGNORED by {h['ignored_by']}: no rule is applied")
        else:
            for entry, count in h["set_aside"].items():
                print(f"  {name:<34} ignore {entry!r} set aside {count} of {h['considered']} pieces of evidence; rules see the rest")
        for r, fired in h["results"]:
            print(f"  {name:<34} rule {r['name']!r}: {'FIRES -> ' + r['tier'] if fired else 'no'}")


# ---------- delivery ----------

def headline(alerts, tiers):
    present = sorted({a["tier"] for a in alerts}, key=lambda t: tiers[t]["rank"])
    parts = [f"{sum(a.get('group_count',1) for a in alerts if a['tier'] == t)} {tiers[t].get('count_word', t)}" for t in present]
    prefix = tiers[present[0]].get("subject_prefix", "") if present else ""
    return f"{prefix}Patch-priority alerts: {', '.join(parts) or 'none'}"


def subject(alerts, tiers, notice):
    """A message is either a batch of alerts or a notice (a title and some lines, such as the daily one)."""
    return notice["title"] if notice else headline(alerts, tiers)


def alert_timeline(finding, alert, seen, tiers, now, labels, pairs):
    """Snapshot the observations available at decision time, including earlier recorded levels."""
    moments = {}

    def add(when, text, *, row=None, relevant=True, tier=None):
        if when and when <= now:
            minute = when.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
            sources, levels = moments.setdefault(minute, ({}, []))
            if tier is not None:
                dot = TIMELINE_DOTS.get(tier.get("timeline_dot"), "•")
                levels.append((when, dot, text + tier["label"]))
            else:
                scores, reporters = sources.setdefault(text, (set(), set()))
                if relevant and row.get("cvss") is not None:
                    scores.add(row["cvss"])
                reporters.update(row.get("exploited_sources") or ())

    for row in finding["records"]:
        if row.get("versions_only"):
            continue
        incidental = row.get("advisory_id_basis") == "body" and not row["pairs"] and row.get("cvss") is None
        if not row.get("exploited_sources") and (row.get("daily_score") or incidental):
            continue
        relevant = not row["pairs"] or not pairs.isdisjoint(row["pairs"])
        # Exploitation is evidence for the CVE, even if the catalog names
        # an upstream component. Its score stays with that component.
        if relevant or row.get("exploited_sources"):
            add(row.get("observed_at"), row["sources"][0], row=row, relevant=relevant)
    for tier, settings in tiers.items():
        add(parse_dt(seen.get(f"{tier}|{alert['id']}")), "Recorded ", tier=settings)
    add(now, "→ ", tier=tiers[alert["tier"]])
    lines = []
    transitions = set()
    for minute, (sources, levels) in sorted(moments.items()):
        entries = []
        for source, (scores, reporters) in sorted(sources.items()):
            name = labels.get(source, source)
            if scores:
                name += " (CVSS " + ", ".join(str(score) for score in sorted(scores)) + ")"
            later = {r for r in reporters if r in finding["exploited_since"]
                     and finding["exploited_since"][r] > finding["exploited_first_at"]}
            for group, phrase in ((reporters - later, "exploitation reported by "), (later, "corroborated by ")):
                if group:
                    name += " (" + phrase + ", ".join(sorted(labels.get(r, r) for r in group)) + ")"
            entries.append(name)
        detail = " · ".join(entries)
        if len(detail) > 140:
            detail = detail[:137] + "..."
        dot = "•"
        if levels:
            transitions.add(len(lines))
            levels.sort(key=lambda level: level[0])
            _, dot, first = levels[0]
            detail = " · ".join(filter(None, [detail, first]))
            for _, marker, label in levels[1:]:
                detail += f" · {marker} {label}"
        lines.append(f"{dot} {minute}  {detail}")
    if len(lines) > 8:
        # Keep the first observation, then favour level changes over routine updates.
        priority = sorted(range(1, len(lines)), key=lambda i: (i in transitions, i), reverse=True)
        lines = [lines[0], f"… {len(lines) - 7} entries omitted …", *(lines[i] for i in sorted(priority[:6]))]
    return "\n".join(["Timeline (UTC)", *lines])


def reasons(alert):
    return [*alert["why"], *alert.get("versions", ())]


def plain_text(alerts, errors, tiers, notice=None):
    lines = list(notice["lines"]) if notice else []
    for a in alerts:
        lines += [f"[{tiers[a['tier']]['label']}] {', '.join(a['stack'])}", f"  {a['id']}  {a['title']}",
                  f"  {' / '.join(reasons(a))}"]
        if a.get("timeline"):
            lines.extend(["", a["timeline"]])
        if a["link"]:
            lines.append(f"  {a['link']}")
        lines.append("")
        if a.get("references"):
            lines.append(", ".join(vid for vid,_ in a["references"]))
    lines += [f"Source failed: {e}" for e in errors]
    return "\n".join(lines)


def json_body(payload):
    return json.dumps(payload).encode("utf-8")


def post_json(url, payload, timeout, *, bearer=None):
    req = urllib.request.Request(url, data=json_body(payload),
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    send = urllib.request.urlopen
    if bearer:
        req.add_unredirected_header("Authorization", "Bearer " + bearer)
        send = urllib.request.build_opener(feed_io.NoRedirect).open
    with send(req, timeout=timeout) as resp:
        return resp.status


def more_note(alerts, shown):
    return [f"...and {len(alerts) - len(shown)} more in the log file."] if len(alerts) > len(shown) else []


TEAMS_MAX_BYTES = 28_000


def teams_payload(alerts, errors, tiers, limit, notice=None):
    shown = alerts[:limit]   # everything in the payload comes from this slice, so its size does not grow with the batch
    title = subject(alerts, tiers, notice)
    body = [{"type": "TextBlock", "size": "Large", "weight": "Bolder", "wrap": True, "text": title}]
    body += [{"type": "TextBlock", "wrap": True, "text": line} for line in (notice or {}).get("lines", [])]
    for a in shown:
        t = tiers[a["tier"]]
        body += [
            {"type": "TextBlock", "weight": "Bolder", "color": t.get("teams_colour", "Default"), "wrap": True,
             "separator": True, "text": f"{t['label']} | {', '.join(a['stack'])}"},
            {"type": "TextBlock", "wrap": True, "text": f"**{a['id']}** {a['title']}"},
            {"type": "TextBlock", "wrap": True, "isSubtle": True, "text": " / ".join(reasons(a))},
        ]
        if a.get("references"):
            links = " · ".join(f"[{vid}]({url})" for vid,url in a["references"])
            body.append({"type":"TextBlock","wrap":True,"text":links})
        if a.get("timeline"):
            body.append({"type": "TextBlock", "wrap": True, "text": a["timeline"].replace("\n", "\n\n")})
        if a["link"]:
            body.append({"type": "TextBlock", "wrap": True, "text": f"[Details]({a['link']})"})
    for line in more_note(alerts, shown):
        body.append({"type": "TextBlock", "wrap": True, "text": line})
    for e in errors:
        body.append({"type": "TextBlock", "wrap": True, "color": "Attention", "text": f"Source failed: {e}"})
    text = "\n".join([plain_text(shown, errors, tiers, notice)] + more_note(alerts, shown))
    payload = {"type": "message", "summary": title, "text": text,
               "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                                            "type": "AdaptiveCard", "version": "1.4", "body": body}}]}
    return payload


def teams_pages(page, errors, tiers, limit):
    """Split before delivery so each successful subpage has its own checkpoint."""
    if len(page) > 1:
        payload = teams_payload([chat_row(group) for group in page], errors, tiers, limit)
        if len(json_body(payload)) > TEAMS_MAX_BYTES:
            middle = len(page) // 2
            yield from teams_pages(page[:middle], errors, tiers, limit)
            yield from teams_pages(page[middle:], [], tiers, limit)
            return
    yield page


def send_teams(ch, alerts, errors, tiers, limit, timeout, notice=None):
    payload = teams_payload(alerts, errors, tiers, limit, notice)
    if len(json_body(payload)) > TEAMS_MAX_BYTES:
        # A single card can fit even when its duplicate plain-text fallback does not.
        payload["text"] = payload["summary"]
    post_json(ch["url"], payload, timeout)


SLACK_MAX_BLOCKS = 50   # Slack rejects a message with more


def send_slack(ch, alerts, errors, tiers, limit, timeout, notice=None):
    esc = lambda s: (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # header + (divider + section) per alert + one closing section must fit in Slack's block limit
    shown = alerts[:min(limit, (SLACK_MAX_BLOCKS - 2) // 2)]
    title = subject(alerts, tiers, notice)
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": title[:150]}}]
    for a in shown:
        t = tiers[a["tier"]]
        heading = (f"{t.get('slack_icon', '')} *{esc(t['label'])}* | {esc(', '.join(a['stack']))}\n"
                   f"*{esc(a['id'])}* {esc(a['title'])}")
        links = ""
        if a.get("references"):
            links = "\n" + " · ".join(f"<{url}|{vid}>" for vid,url in a["references"])
        if a["link"]:
            links += f"\n<{a['link']}|Details>"
        timeline = ""
        if a.get("timeline"):
            title_line, _, entries = esc(a["timeline"]).partition("\n")
            timeline = f"\n\n*{title_line}*\n{entries}"
        # Keep the identity and advisory intact when Slack escaping expands the timeline.
        room = 2900 - len(heading) - len(links)
        if len(timeline) > room:
            timeline = "\n… timeline omitted for length …"
        reason = esc(" / ".join(reasons(a)))
        budget = room - len(timeline) - 3
        if len(reason) > budget:
            reason = reason[:max(0, budget - 1)] + "…"
        text = heading + (f"\n_{reason}_" if budget > 0 else "") + timeline + links
        blocks += [{"type": "divider"}, {"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}]
    closing = ([esc(line) for line in (notice or {}).get("lines", [])] + more_note(alerts, shown)
               + [f":x: Source failed: {esc(e)}" for e in errors])
    if closing:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(closing)[:2900]}})
    post_json(ch["url"], {"text": title, "blocks": blocks}, timeout)


def incident_description(alert, errors, tiers, notice):
    """Keep priority in metadata without changing shared alerts or advisory text."""
    timeline = alert.get("timeline", "")
    labels = {}
    for name, tier in tiers.items():
        label = tier["label"]
        priority = tier.get("incident_io_priority")
        plain = label.removeprefix(f"{priority} · ") if priority else label
        labels[name] = {"label": plain}
        if plain != label:
            for marker in ("Recorded ", "→ "):
                timeline = timeline.replace(marker + label, marker + plain)
    return plain_text([{**alert, "timeline": timeline}], errors, labels, notice)


def send_incident_io(ch, alerts, errors, tiers, limit, timeout, notice=None):
    """Reuse the issue and tier key on retries so an escalation gets its own alert."""
    if alerts:
        alert, = alerts
        title = f"{alert['id']} | {', '.join(alert['stack'])} | {alert['title']}"
        description = incident_description(alert, errors, tiers, notice)
        key = alert_key(alert)
        if alert.get("reopened"):
            key += "|" + alert["reopened"]      # incident.io would drop it as a copy of the earlier alert
        metadata = {"id": alert["id"], "tier": alert["tier"], "test": alert["id"] == "TEST-0000"}
        priority = tiers[alert["tier"]].get("incident_io_priority")
        if priority:
            metadata["priority_id"] = priority
    elif notice:
        title = notice["title"]
        description = plain_text([], errors, tiers, notice)
        key = "heartbeat"
        metadata = {"kind": key}
    else:
        for source, details in source_groups(errors).items():
            send_incident_source(ch, source, details, timeout)
        return
    payload = {"title": title, "description": description,
               "status": "resolved" if notice else "firing", "metadata": metadata,
               "deduplication_key": "setpoint:" + key}
    if alerts and feed_io.https(alert["link"]):
        payload["source_url"] = alert["link"]
    post_json(ch["url"], payload, timeout, bearer=ch["token"])


def source_groups(errors):
    grouped = {}
    for error in errors:
        grouped.setdefault(error.partition(":")[0], []).append(error)
    return grouped


def send_incident_source(ch, source, errors, timeout):
    title = f"Setpoint source failure · {source}"
    payload = {"title": title, "deduplication_key": f"setpoint:sources:{source}",
               "metadata": {"kind": "sources", "source": source},
               "status": "firing" if errors else "resolved",
               "description": "\n".join(errors) or f"{source} is no longer reporting a failure."}
    post_json(ch["url"], payload, timeout, bearer=ch["token"])


class PartialEmailDelivery(Exception):
    """SMTP accepted the message for only part of the envelope."""

    def __init__(self, retry):
        self.retry = sorted(retry)
        super().__init__(f"{len(retry)} email recipient(s) refused")


def recipient_key(address):
    return hashlib.sha256(address.encode("utf8")).hexdigest()


def send_email(ch, alerts, errors, tiers, limit, timeout, notice=None):
    title = subject(alerts, tiers, notice)
    rows = [f"<p>{escape(line)}</p>" for line in (notice or {}).get("lines", [])]
    for a in alerts:
        t = tiers[a["tier"]]
        link = f' <a href="{escape(a["link"])}">Details</a>' if a["link"] else ""
        rows.append(f'<p style="margin:0 0 14px 0"><b style="color:{escape(t.get("email_colour", "#333"))}">'
                    f'{escape(t["label"])}</b> | {escape(", ".join(a["stack"]))}<br><b>{escape(a["id"])}</b> '
                    f'{escape(a["title"])}<br><span style="color:#555">{escape(" / ".join(reasons(a)))}</span>{link}</p>')
        if a.get("timeline"):
            rows.append(f'<pre style="white-space:pre-wrap">{escape(a["timeline"])}</pre>')
    rows += [f'<p style="color:#c62828">Source failed: {escape(e)}</p>' for e in errors]
    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = ch["from"]
    msg["To"] = ", ".join(ch["to"])
    # Retry only addresses still authorized by the current configuration.
    retry = set(ch.get("email_retry", ()))
    if retry:
        selected = [a for a in msg["To"].addresses if recipient_key(a.addr_spec) in retry]
        if not selected:
            raise smtplib.SMTPRecipientsRefused({})
        msg.replace_header("To", ", ".join(map(str, selected)))
    msg.set_content(plain_text(alerts, errors, tiers, notice))
    msg.add_alternative(f'<html><body style="font-family:Segoe UI,Arial,sans-serif;font-size:14px">'
                        f'<h3>{escape(title)}</h3>{"".join(rows)}</body></html>', subtype="html")
    security = (ch.get("security") or "starttls").lower()
    if security == "ssl":
        smtp = smtplib.SMTP_SSL(ch["smtp_host"], ch.get("smtp_port", 465), timeout=timeout,
                                context=ssl.create_default_context())
    else:
        smtp = smtplib.SMTP(ch["smtp_host"], ch.get("smtp_port", 587), timeout=timeout)
    with smtp:
        if security == "starttls":
            smtp.starttls(context=ssl.create_default_context())
        if ch.get("username"):
            smtp.login(ch["username"], ch["password"])
        refused = smtp.send_message(msg)
        if refused:
            raise PartialEmailDelivery({recipient_key(address) for address in refused})


WEBHOOKS = {"teams": send_teams, "slack": send_slack, "incident_io": send_incident_io}
SENDERS = {**WEBHOOKS, "email": send_email}


def active_channels(delivery, *, warn=None):
    """Return {name: settings} for every channel that is enabled and fully configured."""
    out = {}
    for name in WEBHOOKS:
        c = delivery.get(name, {})
        url = c.get("webhook_url") or os.environ.get(c.get("webhook_env") or "", "")
        if not c.get("enabled", True) or not url:
            continue
        if name == "incident_io":
            token = os.environ.get(c.get("token_env") or "", "").strip()
            if not token or not feed_io.https(url) or urllib.parse.urlsplit(url).hostname != "api.incident.io":
                if warn:
                    warn("WARNING: incident_io inactive. Check the HTTPS URL on api.incident.io and the "
                         "source secret in the environment variable named by token_env.")
                continue
            out[name] = {"url": url, "token": token, "exploited_only": c.get("exploited_only", False)}
        else:
            out[name] = {"url": url}
    e = delivery.get("email", {})
    if e.get("enabled", True) and e.get("smtp_host") and e.get("to") and e.get("from"):
        out["email"] = {**e, "password": os.environ.get(e.get("password_env") or "", "")}
    return out


def intended_channels(delivery, active):
    """Keep configured webhook obligations even when the runtime lacks credentials."""
    routes = {name: {} for name in active}
    for name in WEBHOOKS:
        spec = delivery.get(name, {})
        if spec.get("enabled", True) and (spec.get("enabled") or spec.get("webhook_env") or spec.get("webhook_url")):
            routes[name] = {"exploited_only": name == "incident_io" and spec.get("exploited_only", False)}
    if delivery.get("email", {}).get("enabled", True) and delivery.get("email", {}).get("smtp_host"):
        routes["email"] = {}
    return routes


def shared_versions(group):
    """One line when every issue in the row has the same ranges, otherwise one per issue."""
    lines = [a.get("versions", []) for a in group]
    if all(line == lines[0] for line in lines):
        return lines[0]
    return [f"{a['id']}: {'. '.join(line)}" for a, line in zip(group, lines) if line]


def chat_row(group):
    if len(group)==1:
        return group[0]
    first = group[0]
    shared = first.get("timeline", "")
    if any(a.get("timeline", "") != shared for a in group):
        shared = ""
    return {**first, "group_count":len(group), "id":f"{len(group)} CVEs",
            "title":first["date"][:10], "why":first["rules"], "link":"", "timeline":shared,
            "versions":shared_versions(group),
            "references":[(a["id"],a["link"]) for a in group]}


def deliver(channels, new, errors, pending, tiers, limit, timeout, checkpoint=None, audit=None, deferred=(),
            *, error_channels=None, senders=None):
    """Commit each accepted batch. A failed channel resumes at its first unconfirmed alert."""
    if senders is None:
        senders = SENDERS
    queues = queue_for(channels, new, pending, tiers)
    failures = []
    for name, ch in channels.items():
        if name in deferred:
            continue
        waiting = queues.get(name, [])
        unknown = [a for a in waiting if a["tier"] not in tiers]
        if unknown:
            message = f"{name}: {len(unknown)} queued alert(s) use missing tiers. Restore those tiers to retry."
            print(message)
            failures.append(message)
        batch = [a for a in waiting if a["tier"] in tiers]
        channel_errors = errors if error_channels is None or name in error_channels else []
        if not batch and not channel_errors:
            continue
        size = min(limit, {"slack": (SLACK_MAX_BLOCKS - 2) // 2, "incident_io": 1}.get(name, limit))
        remaining = {alert_key(a): a for a in batch}
        pages = delivery_pages(name, batch, tiers, size)
        if name == "teams":
            pages = (part for i, page in enumerate(pages)
                     for part in teams_pages(page, channel_errors if i == 0 else [], tiers, size))
        for index, page in enumerate(pages):
            retry = page[0][0].get("email_retry") if page else None
            destination = {**ch, "email_retry": retry} if retry else ch
            chunk = [a for group in page for a in group]
            if retry:
                chunk = [dict(a) for a in chunk]
                for a in chunk:
                    del a["email_retry"]
            started = clock().isoformat()
            try:
                senders[name](destination, [chat_row(g) for g in page], channel_errors if not index else [], tiers, size, timeout)
            except PartialEmailDelivery as exc:
                failures.append(f"{name}: {exc}")
                print(f"  {name}: {exc}." + (" Will retry only those recipients." if checkpoint else ""))
                for a in chunk:
                    remaining[alert_key(a)] = dict(a, email_retry=exc.retry)
                if audit and chunk:
                    audit(name, chunk, started, None, exc.retry)
            except Exception as e:
                failures.append(f"{name}: {type(e).__name__}")
                if audit and chunk:
                    audit(name, chunk, started, None)
                print(f"  {name} delivery FAILED ({type(e).__name__})." + (" Will retry next run." if checkpoint else ""))
                if retry and isinstance(e, smtplib.SMTPRecipientsRefused):
                    # A refused retry must not stop new mail to other recipients.
                    continue
                break
            else:
                if audit and chunk:
                    audit(name, chunk, started, clock().isoformat())
                print(f"  sent {len(chunk)} alert(s) to {name}")
                for a in chunk:
                    remaining.pop(alert_key(a))
            if chunk:
                if remaining or unknown:
                    queues[name] = list(remaining.values()) + unknown
                else:
                    queues.pop(name, None)
                if checkpoint:
                    problem = checkpoint(queues)
                    if problem:
                        print(problem)
                        failures.append(problem)
                        return queues, failures
    return queues, failures


# ---------- main ----------

def scheduled_intervals(cfg):
    readers = enabled_readers(cfg)
    return {name: minutes for name, minutes in cfg.get("poll_minutes", {}).items() if name in readers}


def rotate_log(path, incoming=0):
    if not path.exists():
        return
    size = path.stat().st_size
    if size and size + incoming >= LOG_BYTES:
        for i in range(LOG_FILES - 1, 0, -1):
            source = Path(f"{path}.{i-1}") if i > 1 else path
            if source.exists():
                source.replace(f"{path}.{i}")


@contextlib.contextmanager
def watch_output():
    target = os.environ.get("SETPOINT_WATCH_LOG")
    if not target:
        yield
        return
    path = Path(target)
    stderr = sys.stderr

    def warn(exc):
        with contextlib.suppress(OSError):
            print(f"Watcher log unavailable ({type(exc).__name__}). Using standard output.", file=stderr)

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        rotate_log(path)
        stream = path.open("a", encoding="utf-8", buffering=1)
    except OSError as exc:
        warn(exc)
        stream = None

    # Both redirects share a file. A failed write disables it for this cycle
    # only. The service manager may also send stdout and stderr to that disk.
    log = stream

    class Output:
        def __init__(self, fallback):
            self.fallback = fallback

        def write(self, text):
            nonlocal log
            if log is not None:
                try:
                    return log.write(text)
                except OSError as exc:
                    log = None
                    warn(exc)
            with contextlib.suppress(OSError):
                return self.fallback.write(text)
            return 0

        def flush(self):
            with contextlib.suppress(OSError):
                (log or self.fallback).flush()

    try:
        with contextlib.redirect_stdout(Output(sys.stdout)), contextlib.redirect_stderr(Output(stderr)):
            yield
    finally:
        if stream is not None:
            try:
                stream.close()
            except OSError as exc:
                if log is not None:
                    warn(exc)


def watch(args, minutes):
    """Each iteration reloads settings and uses the usual single-run lock and durable queues."""
    def schedule(cfg, coverage):
        nonlocal delay, minutes
        intervals = scheduled_intervals(cfg)
        minutes = min(intervals.values(), default=15)
        # Keep a normal cycle for retries and delivery even without a poll deadline.
        delay = minutes * 60 - (time.monotonic() - started)
        now = clock()
        for name, interval in intervals.items():
            record = coverage.get(name, {})
            deadline = poll_deadline(record, interval)
            if deadline:
                delay = min(delay, (deadline - now).total_seconds())
            elif record.get("backlog"):
                pause = cfg.get("sources", {}).get(name, {}).get("pause_seconds", 0)
                delay = min(delay, max(60, pause))

    try:
        while True:
            started = time.monotonic()
            delay = None
            with watch_output():
                try:
                    status = main(args, on_complete=schedule)
                except Exception as exc:
                    # Exceptions may contain credentials or private configuration.
                    frame = traceback.extract_tb(exc.__traceback__, limit=-1)[0]
                    print(f"Cycle failed with {type(exc).__name__} at "
                          f"{Path(frame.filename).name}:{frame.name}:{frame.lineno}. "
                          "Retrying next cycle.", file=sys.stderr)
                else:
                    if status == 2:
                        return status
                    if status:
                        print("Cycle incomplete. Check the run output and --health. Retrying next cycle.")
            if delay is None:
                delay = minutes * 60 - (time.monotonic() - started)
            time.sleep(max(1, delay))
    except KeyboardInterrupt:
        return 0


def require_readers(cfg):
    readers = enabled_readers(cfg)
    if not readers:
        raise ConfigError("No enabled source for the selected products. Check sources, sources_dir, "
                          "include_default_sources and for_products.")
    return readers


def main(argv=None, *, on_complete=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        cfg_file, flags, explain_id = parse_args(argv)
    except UsageError as e:
        print(f"{e}\n\n{USAGE}")
        return 2
    if "--help" in flags:
        print(USAGE)
        return 0
    snapshot = None
    try:
        conf = load_config(Path(cfg_file) if cfg_file else project_layout.SETTINGS, defer_inventory=True)
        if "inventory_source" in conf and flags and "--test" not in flags:
            # Project and inspect one consistent snapshot, even if the watcher commits meanwhile.
            snapshot = load_state(conf["state_path"])
            select_products(conf, snapshot, applied="--health" in flags)
        if "--test" not in flags and "products" in conf:
            readers = require_readers(conf["cfg"])
    except StateError as e:
        print(f"State file problem: {e}")
        return 2
    except ConfigError as e:
        print(f"Configuration problem: {e}")
        return 2
    cfg, tiers = conf["cfg"], conf["tiers"]
    state_path = conf["state_path"]
    delivery = cfg.get("delivery", {})
    channels = active_channels(delivery, warn=print if "--check" in flags else None)
    limit, timeout = delivery.get("max_alerts_per_message", 15), cfg.get("timeout_seconds", 60)

    if "--watch" in flags:
        if not channels:
            print("No usable delivery channel. Watcher was not started.")
            return 1
        interval = min(scheduled_intervals(cfg).values(), default=15)
        print("Watching for scheduled polls. Press Ctrl+C to stop.")
        return watch([cfg_file] if cfg_file else [], interval)
    if "--health" in flags:
        result = health(conf, snapshot)
        if not channels:
            print("No usable delivery channel is configured.")
            return 1
        missing = intended_channels(delivery, channels).keys() - channels.keys()
        if missing:
            print("Inactive delivery channels:", ", ".join(sorted(missing)))
            return 1
        return result
    if "--held" in flags:
        try:
            version_holds.show(load_state(state_path).get("held", {}), tiers)
        except StateError as e:
            print(f"State file problem: {e}")
            return 2
        return 0
    if "--skipped" in flags:
        try:
            state = load_state(state_path)
        except StateError as e:
            print(f"State file problem: {e}")
            return 2
        if not state["evidence"]:
            print("No evidence is stored yet. Run Setpoint first.")
            return 0
        skipped_names.show(skipped_products(conf, state), cfg.get("skipped_names", {}).get("days", skipped_names.DAYS))
        return 0
    if "--check" in flags:
        print("Configuration is valid.")
        versions = load_versions(conf, {})
        print("Installed versions:", "; ".join(versions.lines) or "none listed, so every version is unknown")
        if "inventory" in conf:
            conf["inventory"].report()
        print(f"Products ({len(conf['products'])} enabled of {len(conf['all_products'])}):")
        for p in conf["all_products"]:
            if p["_on"] or len(conf["all_products"]) <= 25:
                why = f"  ({selection_reason(conf, p)})" if p["_on"] else ""
                print(f"  {'on ' if p['_on'] else 'off'} {p['name']}  tags={p.get('tags', [])}{why}")
        if len(conf["all_products"]) > 25:
            print("  (catalog products that are not switched on are not listed)")
        for w in conf["warnings"]:
            print(f"WARNING: {w}")
        print(f"Rules ({len(conf['rules'])} enabled of {len(conf['all_rules'])}):")
        for r in conf["all_rules"]:
            print(f"  {'on ' if r.get('enabled', True) else 'off'} {r.get('name')}  -> {r['tier']}")
        print(f"Ignore entries: {len(conf['ignores'])}")
        print("Tiers:", ", ".join(f"{t} (rank {d['rank']})" for t, d in sorted(tiers.items(), key=lambda x: x[1]["rank"])))
        print("Delivery channels configured:", ", ".join(channels) or "none")
        if delivery.get("incident_io", {}).get("exploited_only"):
            print("incident.io: known exploitation only")
        if not channels:
            print("Delivery inactive. A normal run will stop before collecting data.")
        for name, reader in readers.items():
            kind = "Advisory" if reader in (src_cisa, src_advisory) else "Structured"
            print(f"{kind} feed: {name}")
        beat = delivery.get("heartbeat", {})
        print("Daily still-running message:", f"on, first run then daily from {beat.get('hour', 8)}:00 local time" if beat.get("enabled", False)
              else "OFF - monitor runs independently with --health")
        return 0

    if "--test" in flags:
        if not channels:
            print("No delivery channel is configured."); return 2
        tier = max(tiers, key=lambda t: tiers[t]["rank"])
        test = {"tier": tier, "id": "TEST-0000", "stack": ["Test"], "title": "This is a test alert from setpoint.py",
                "why": ["Nothing is wrong; this checks delivery."], "rules": ["test"], "link": "", "date": None, "score": None}
        channels.get("incident_io", {}).pop("exploited_only", None)  # Explicit tests exercise every active channel.
        _, failures = deliver(channels, [test], [], {}, tiers, limit, timeout)
        return 1 if failures else 0

    real_run = "--explain" not in flags and "--dry-run" not in flags
    if real_run and not channels:
        # Sending nothing while marking alerts as seen would lose them for good.
        print("No delivery channel is usable (check the webhook addresses, their environment variables and the "
              "email settings).\nNothing was fetched, sent or remembered. Use --dry-run to preview alerts.")
        return 1
    try:
        if not real_run:
            # A preview reuses connections but stores nothing, so it always shows a full download.
            with feed_io.session():
                return investigate(conf, explain_id, timeout, snapshot)
        with run_lock(Path(str(state_path) + ".lock"), cfg.get("lock_stale_minutes", 60)) as lock, \
                feed_io.session(conf["http_cache"]):
            return alert_run(conf, channels, limit, timeout, lock.refresh, on_complete=on_complete)
    except ConfigError as e:
        print(f"Configuration problem: {e}")
        return 2
    except LostLock:
        print("Stopped after losing the run lock. Check the delivery queue and last accepted batch.")
        return 1
    except AlreadyRunning as e:
        print(f"Another run is in progress ({e}); this one did nothing.")
        return 0
    except StateError as e:
        print(f"State file problem: {e}")
        return 2


# What a source's coverage record says about the attempt itself; everything else is the reader's own
# position (a cursor, a queue, a scan in progress).
ATTEMPT_FIELDS = ("success", "count", "retry_from", "started", "failures", "attempted", "problem", "backlog")
RETRY_MINUTES = 5       # delay before the second retry; it doubles from there, up to the source's interval


def position(record):
    """How far a reader has got, in a form that ignores the order of its queue."""
    return json.dumps({k: v for k, v in record.items() if k not in ATTEMPT_FIELDS}, sort_keys=True, default=str)


def remember_failure(progress, key, options, before=None):
    """before is the reader's position going in. An attempt that moved it was not wasted, so the next
    retry stays immediate; attempts that changed nothing are counted and spaced out."""
    record = progress.setdefault(key, {})
    record.setdefault("retry_from", record.get("success") or options.get("_last_run") or clock().isoformat())
    moved = before is not None and position(record) != before
    record["failures"] = 1 if moved else record.get("failures", 0) + 1
    record["attempted"] = clock().isoformat()


def poll_deadline(record, minutes):
    """None means due next cycle. Stalled retries back off up to the normal interval."""
    if record.get("retry_from"):
        last = parse_dt(record.get("attempted"))
        failures = record.get("failures", 0)
        if not isinstance(failures, int) or failures < 2:
            return None
        minutes = min(minutes, RETRY_MINUTES * 2 ** min(failures - 2, 30))
    else:
        last = parse_dt(record.get("started") or record.get("success"))
    return last + timedelta(minutes=minutes) if last else None


def recovery_window(progress, key, cutoff, options):
    retry = parse_dt(progress.get(key, {}).get("retry_from"))
    if not retry:
        return cutoff, None
    since = max(retry, clock() - timedelta(days=options.get("_max_gap", 60)))
    return min(cutoff, since - timedelta(days=1)), since


def check_health(rows, opts):
    observed = clock()
    valid = [row for row in rows if row["id"] and not any(
        too_far_ahead(when, observed)
        for when in [row.get(k) for k in ("updated", "published", "exploited_at", "exploited_first_at", "advised_at")]
        + list((row.get("exploited_since") or {}).values()))]
    if len(valid) != len(rows):
        raise PartialSourceError(f"{len(rows)-len(valid)} record(s) lacked an ID or had future dates", valid)
    if opts.get("type")=="epss_csv":
        return  # score_date and size apply to the full file, before the local join
    if len(rows) < opts.get("min_records", 0):
        raise PartialSourceError(f"only {len(rows)} records, expected at least {opts['min_records']}", rows)
    if opts.get("max_age_days") is not None:
        dates = [r.get(k) for r in rows for k in ("updated", "published", "exploited_at", "advised_at") if r.get(k)]
        if not dates or max(dates) < clock() - timedelta(days=opts["max_age_days"]):
            raise PartialSourceError(f"stale source, no dated record within {opts['max_age_days']} days", rows)


def checked_read(reader, opts, products, cutoff, timeout, *args):
    """Use the same boundary for complete reads and rows salvaged from a broken page."""
    try:
        rows = reader(opts, products, cutoff, timeout, *args)
    except PartialSourceError as exc:
        try:
            check_health(exc.facts, opts)
        except PartialSourceError as health:
            raise PartialSourceError(f"{exc}. {health}", health.facts) from exc
        raise
    check_health(rows, opts)
    return rows


def gather(options_for, products, cutoff, timeout, say=print, readers=None):
    """Ask every enabled source for its facts. options_for(name) gives a source's settings.
    Returns (facts, {source: message} for sources that failed outright, {source: message} for sources that
    failed in part).
    One source failing, wholly or partly, never stops the others."""
    facts, failed, partial = [], {}, {}
    for name, fn in (SOURCES if readers is None else readers).items():
        opts = options_for(name)
        if not opts.get("enabled", True):
            continue
        progress = opts.get("_coverage", {})
        start, since = recovery_window(progress, name, cutoff, opts)
        if start < cutoff:
            opts = {**opts, "all_history": True}
        # A request for an early wake applies to one attempt only.
        progress.get(name, {}).pop("backlog", None)
        before = position(progress.get(name, {}))
        try:
            got = checked_read(fn, {**opts, "_name": name}, products, start, timeout)
            checkpoint = progress.get(name,{})
            progress[name] = {"success": clock().isoformat(), "count": len(got),
                              **{k:checkpoint[k] for k in ("cursor","pending") if k in checkpoint}}
            say(f"  {name}: {len(got)} record(s)")
        except PartialSourceError as e:
            got = [{**r, "_partial": True} for r in e.facts]
            remember_failure(progress, name, opts, before)
            partial[name] = str(e)
            say(f"  {name}: {len(got)} record(s), PARTIAL: {e}")
        except Exception as e:
            remember_failure(progress, name, opts, before)
            failed[name] = f"{type(e).__name__}: {e}"
            say(f"  {name}: FAILED {failed[name]}")
            continue
        facts.extend({**row, "_rule_time": since} if since else row for row in got)
    return facts, failed, partial


def plan(conf, state):
    """Decide how far back to look and what 'now' means for the rules, from when the tool last ran.

    Returns (cutoff, full, rule_time, baseline):
      cutoff     start of the fetch window: the normal lookback, stretched to reach back to the last run;
      full       ask sources for their whole history (first run, or a gap longer than the lookback);
      rule_time  the moment date tests are measured from: the last run, so that after a pause things are
                 judged as if no time had passed (bounded by max_catch_up_days);
      baseline   apply the first-run policy of each tier and matching rule."""
    cfg, now = conf["cfg"], clock()
    lookback, max_gap = cfg.get("lookback_days", 14), cfg.get("max_catch_up_days", 60)
    last = parse_dt(state.get("last_run"))
    if not last:
        return now - timedelta(days=lookback), True, now, True
    gap = min(max((now - last).total_seconds() / 86400, 0), max_gap)
    return now - timedelta(days=max(lookback, gap + 1)), gap > lookback, now - timedelta(days=gap), False


def poll_plan(conf, cutoff, full, state):
    """A failed request keeps its recovery window even while other sources advance."""
    cfg = conf["cfg"]
    def options(name):
        opts = {**cfg.get("sources", {}).get(name, {}), "_coverage": state.setdefault("coverage", {}),
                "_last_run": state.get("last_run"), "_max_gap": cfg.get("max_catch_up_days", 60)}
        if opts.get("type") == "cisa":
            opts["_known_listings"] = state.get("listings", {}).get("cisa-kev", {})
        if full:
            opts["all_history"] = True
        return opts

    readers = enabled_readers(cfg)
    now = clock()
    progress = state.setdefault("coverage", {})
    reconcile = parse_dt(state.get("reconciled_at"))
    if cfg.get("poll_minutes") and not full:
        if not reconcile and not state.get("last_run"):
            state["reconciled_at"] = now.isoformat()
        elif not reconcile or now - reconcile >= timedelta(days=1):
            full = True
    if full:
        state["reconciled_at"] = now.isoformat()
    for name, minutes in cfg.get("poll_minutes", {}).items():
        if full or name not in readers:
            continue
        deadline = poll_deadline(progress.get(name, {}), minutes)
        if deadline and deadline > now + timedelta(seconds=1):
            readers.pop(name, None)
    settings = {name:reader_options(name,options(name)) for name in readers}
    return readers, settings, now


def collection_stages(settings, jobs, collected, known=()):
    """Join probability snapshots only after collecting the IDs in this cycle."""
    scores = {k for k in jobs if settings[k].get("type")=="epss_csv"}
    if len(scores)<len(jobs):
        yield {k:v for k,v in jobs.items() if k not in scores}
    if scores:
        ids = set(known)
        ids.update(r["id"] for r in collected)
        for name in scores:
            settings[name]["_ids"] = ids
        yield {k:v for k,v in jobs.items() if k in scores}


def polling_batches(conf, timeout, cutoff, full, state, keep_alive):
    readers, settings, started = poll_plan(conf, cutoff, full, state)
    progress = state["coverage"]
    # A source waiting for its next retry has not recovered. Its problem stays on the record for this
    # cycle, so alerts, health and the daily message do not report it as fixed.
    waiting = [f"{name}: {progress[name].get('problem') or 'earlier read failed'} (not read this cycle; retry pending)"
               for name in enabled_readers(conf["cfg"]) if name not in readers and progress.get(name, {}).get("retry_from")]
    if not settings:
        yield [], waiting, [], True
        return

    def read(name):
        # Workers cannot change the live checkpoint while another batch is sent.
        opts = settings[name]
        local = opts["_coverage"]
        facts, failed, partial = gather(lambda _: opts, conf["products"], cutoff, timeout,
                                        say=lambda _: None, readers={name: readers[name]})
        stamp = local[name]
        problem = failed.get(name) or partial.get(name)
        if not problem:
            stamp["started"] = started.isoformat()
        else:
            # Measure the retry delay from the start of the cycle, as a successful poll measures its interval.
            stamp.update(attempted=started.isoformat(), problem=problem)
        return facts, problem, stamp

    requests = {}
    for name, opts in settings.items():
        opts["_coverage"] = {name: dict(progress.get(name, {}))}
        if "_known_listings" in opts:
            opts["_known_listings"] = set(opts["_known_listings"])
        requests[name] = source_poll.origins(name, opts)
    intervals = conf["cfg"].get("poll_minutes", {})
    order = sorted(requests, key=lambda name: intervals.get(name, float("inf")))
    def groups():
        collected, remaining = [], len(order)
        ordered = {name:requests[name] for name in order}
        for jobs in collection_stages(settings,ordered,collected,state.get("evidence",{})):
            remaining -= len(jobs)
            for group, final in source_poll.batches(jobs,read,keep_alive):
                if remaining:
                    collected.extend(r for rows,_,_ in group.values() for r in rows)
                yield group,final and not remaining
    for group, final in groups():
        facts, errors = [], []
        # Launch short-interval readers first, but merge ties in configuration order.
        for name in settings:
            if name not in group:
                continue
            rows, problem, stamp = group[name]
            progress[name] = stamp
            facts.extend(rows)
            if problem:
                errors.append(f"{name}: {problem}")
            print(f"  {name}: {len(rows)} record(s)" + (f", INCOMPLETE: {problem}" if problem else ""))
        # Reported with the first batch, so every alert sent in this cycle carries it.
        errors.extend(waiting)
        waiting = []
        yield facts, errors, list(group), final


def lookup_batch(conf, state, timeout):
    cfg = conf["cfg"]
    progress = state.setdefault("coverage", {})
    now = clock()
    errors, polled = [], []
    extra, problems = enrich(conf, state, timeout)
    errors.extend(problems)
    if extra or problems:
        polled.append("cve_org")
        if not problems:
            progress["cve_org"] = {"success": now.isoformat(), "count": len(extra)}
    if cfg.get("enrichment", {}).get("enabled") and not problems:
        outstanding = sum(bool(e.get("failed")) for e in state.get("unresolved", {}).values())
        if outstanding:
            errors.append(f"cve_org: {outstanding} unresolved lookup failure(s) awaiting retry")
    return extra, errors, polled


def collect(conf, timeout, cutoff, full, state=None):
    """Read-only checks inspect every result together, without delivery or persistence."""
    if state is None:
        state = {}
    facts, errors, polled = [], [], []
    for rows, issues, sources, _ in polling_batches(conf, timeout, cutoff, full, state, lambda: None):
        facts.extend(rows)
        errors.extend(issues)
        polled.extend(sources)
    extra, problems, queried = lookup_batch(conf, state, timeout)
    facts.extend(extra)
    errors.extend(problems)
    state["polled"] = polled + queried
    without_id = sum(not f["id"] for f in facts)
    if without_id:
        errors.append(f"collection: {without_id} record(s) had no ID and were left out")
    return facts, errors


def stored_finding(conf, state, vid, now, rule_time, options=None, added=None):
    """An issue from the evidence on disk. Without `options` it includes sources that are switched off."""
    rows = (restore_record(row) for row in state["evidence"].get(vid, ()))
    finding = combine(r for r in rows if options is None or usable_evidence(r, now, options, explicit=True)).get(vid)
    if finding:
        return prepare_finding(finding, state, conf, now, rule_time, added)


def revisit_selection(conf, state, findings, now, rule_time, options):
    """Revisit untouched issues once on expansion. Never insert a synthetic observation."""
    watched = sorted(p["name"] for p in conf["products"])
    previous = set(state.get("judged_selection", ()))
    added = set(watched) - previous
    state["judged_selection"] = watched
    context = state["_decision"]
    context["watched"] = watched
    # A checkpointed startup batch can precede the first completed run.
    if not added or not (previous or state.get("last_run")):
        return
    context["selection_added"] = sorted(added)
    products = [p for p in conf["products"] if p["name"] in added]
    for vid in state["evidence"]:
        if vid in findings:
            continue
        stored = stored_finding(conf, state, vid, now, rule_time, options, products)
        if stored:
            findings[vid] = stored


def subscribed_sources(cfg, reporting=()):
    """Only live collection can supply additional reader names, never recorded inputs."""
    sources = cfg.get("sources", {})
    names = set(enabled_readers(cfg))
    if cfg.get("include_default_sources", True):
        names.update(row["sources"][0] for row in reporting)
    names.discard("cve_org")
    options = {name: sources.get(name, {}) for name in names if sources.get(name, {}).get("enabled", True)}
    enrichment = cfg.get("enrichment", {})
    if enrichment.get("enabled"):
        options["cve_org"] = enrichment
    if version_lookup(cfg).get("enabled"):
        options.update((name, {}) for name in VERSION_LOOKUPS)
    return options


def load_versions(conf, state):
    """Settle the installed versions once per run. A problem with the list only makes versions unknown."""
    cfg = conf["cfg"]
    view = installed.read(conf["base"] / cfg.get("installed_path", installed.DEFAULT_FILE), "installed_path" in cfg,
                          conf.get("all_products", conf["products"]), state.get("installed", {}), clock())
    conf["versions"] = {"current": view.current, "known": view.known, "day": clock().date().isoformat()} if view.known else {}
    conf["version_notes"] = view.notes
    return view


def decide(conf, findings, vids, matched_pairs, holds, gaps=None):
    """Judge these issues, each with date tests measured from its own rule time."""
    groups, alerts = {}, []
    for vid in vids:
        groups.setdefault(findings[vid]["rule_time"], {})[vid] = findings[vid]
    for since, group in groups.items():
        with clock_set(since):
            alerts.extend(apply_rules(group, conf, matched_pairs=matched_pairs, holds=holds, gaps=gaps))
    return alerts


def judge(conf, state, facts, rule_time, baseline, *, track_selection=False, explain_id=None, subscriptions=None,
          lookup=None):
    """Reconcile current observations with earlier evidence before checking the rules.

    `lookup(findings, ids, undecided)` can add affected versions for alerts that are about to go out. Its rows
    join the inputs of this cycle, so a replay sees the same evidence."""
    now = clock()
    cfg = conf.get("cfg", {})
    facts = list(facts)
    if subscriptions is None and (track_selection or explain_id or not cfg.get("include_default_sources", True)):
        subscriptions = subscribed_sources(cfg, facts)
    if subscriptions is not None:
        # Removed readers must not establish aliases or first observations during replay.
        facts = [row for row in facts if row["sources"][0] in subscriptions]
    state["_inputs"] = []
    state["_decision"] = {
        "at": now.isoformat(), "baseline": baseline, "rule_time": rule_time.isoformat(),
        "partial": sorted({r["sources"][0] for r in facts if r.get("_partial")}),
        "recovery": {r["sources"][0]: r["_rule_time"].isoformat() for r in facts if r.get("_rule_time")},
    }
    if conf.get("versions"):
        # The list changes over time. A replay has to use the one that applied here.
        state["_decision"]["installed"] = conf["versions"]
    if "versions" in conf:
        state["installed"] = conf["versions"].get("known", {})
    facts = reconcile_ids(state, facts)
    if conf["escalate_only"]:
        for batch in state.get("pending", {}).values():
            collapse_escalations(batch, conf["tiers"])
    options = subscriptions if subscriptions is not None else cfg.get("sources")
    findings = combine(remember_evidence(state, facts, now, options, explicit=subscriptions is not None))
    observe(findings, state, now, baseline, conf=conf, rule_time=rule_time)
    if explain_id:
        vid = issue_identity.resolve(state["aliases"], explain_id)
        if vid.upper() in state["evidence"]:
            vid = vid.upper()
        if vid not in findings:
            stored = stored_finding(conf, state, vid, now, rule_time, options)
            if stored:
                print("Using stored evidence. This issue was absent from the current responses.")
                findings[vid] = stored
    if track_selection:
        revisit_selection(conf, state, findings, now, rule_time, options)
    held = state.setdefault("held", {})
    for vid in held.keys() & findings.keys():
        findings[vid]["_held"] = version_holds.standing(held, vid)
    # Outstanding work prevents requeueing without claiming that a sender has accepted it.
    outstanding = {alert_key(a) for batch in state.get("pending", {}).values() for a in batch}
    def unsent(alert):
        return is_new(alert, state["seen"], conf) and is_new(alert, outstanding, conf)
    matched_pairs, holds, gaps = {}, [], set()
    alerts = decide(conf, findings, findings, matched_pairs, holds, gaps)
    if lookup and gaps and not baseline:
        wanted = [a["id"] for a in by_urgency([a for a in alerts if a["id"] in gaps and unsent(a)], conf["tiers"])
                  if CVE_RE.fullmatch(a["id"])]
        def undecided(vid, rows):
            wider = {**findings[vid], "records": findings[vid]["records"] + rows}
            return any(hit["version"]["gap"] for hit in assess(wider, conf))
        rows = lookup(findings, list(dict.fromkeys(wanted)), undecided) if wanted else []
        rows = [row for row in rows if options is None or row["sources"][0] in options]
        looked_up = {row["id"] for row in rows}
        list(remember_evidence(state, rows, now, options, explicit=subscriptions is not None))
        for vid in looked_up:
            stored = [restore_record(row) for row in state["evidence"][vid] if row.get("versions_only")]
            findings[vid]["records"] = [row for row in findings[vid]["records"] if not row.get("versions_only")] + [
                row for row in stored if usable_evidence(row, now, options, explicit=subscriptions is not None)]
        if looked_up:
            alerts = [a for a in alerts if a["id"] not in looked_up]
            holds = [h for h in holds if h["id"] not in looked_up]
            alerts += decide(conf, findings, looked_up, matched_pairs, holds)
    queue = state.setdefault("unresolved", {})
    for vid, finding in findings.items():
        if finding.get("verified_at"):
            queue.pop(vid, None)
    for a in alerts:
        if a["applicability"] == "confirmed":
            queue.pop(a["id"], None)
        elif CVE_RE.fullmatch(a["id"]):
            queue.setdefault(a["id"], {"since": now.isoformat()})
    # A slower source may qualify a silently recorded tier in this same startup.
    # Never reopen a delivered tier or one already queued for delivery.
    if baseline:
        silent = state.get("_baseline_silent", set())
        for a in alerts:
            key = alert_key(a)
            if a.get("send_on_first_run") and key in silent:
                silent.remove(key)
                state["seen"].pop(key, None)
    new = by_urgency([a for a in alerts if unsent(a)], conf["tiers"])
    rank = {name: tier["rank"] for name, tier in conf["tiers"].items()}
    def lost(hold):
        # Not lost when other evidence still raises the same product at that level, or the baseline is silent.
        return unsent(hold) and not any(
            a["id"] == hold["id"] and hold["product"] in a["stack"] and rank[a["tier"]] <= rank[hold["tier"]]
            for a in alerts) and not (baseline and not hold["announce"]
                                       and conf["tiers"][hold["tier"]].get("first_run", "send") == "record")
    def stopped_alert(hold):
        """What would have gone out for this product if nothing had held it back."""
        finding = findings[hold["id"]]
        alone = {**conf, "products": [p for p in conf["products"] if p["name"] == hold["product"]],
                 "ignores": [ig for ig in conf.get("ignores", []) if ig.get("mode", "ignore") == "ignore"],
                 "escalate_only": False}
        with clock_set(finding["rule_time"]):
            return next(a for a in apply_rules({hold["id"]: finding}, alone) if a["tier"] == hold["tier"])
    version_holds.remember(held, [hold for hold in holds if lost(hold)], rank, now, {
        vid: finding["rule_time"].isoformat() for vid, finding in findings.items()}, stopped_alert)
    # A hold can also end because our versions changed, with no news about the issue itself.
    new = release_holds(conf, state, findings, new, matched_pairs, now, unsent, (
        lambda vid: stored_finding(conf, state, vid, now, rule_time, options),
        lambda vid: stored_finding(conf, state, vid, now, rule_time)))
    labels = cfg.get("delivery", {}).get("timeline_labels", {})
    for a in new:
        a["timeline"] = alert_timeline(findings[a["id"]], a, state["seen"], conf["tiers"], now, labels,
                                       matched_pairs[a["id"], a["tier"]])
    return findings, new


def release_holds(conf, state, findings, new, matched_pairs, now, unsent, stored):
    """Send what a hold kept back once no hold entry applies any more, judged as of the day it began.

    The issue may already have alerted for another product, its dates may have left every rule's window, and
    later evidence may have changed what the rules see. None of that may keep the alert from going out.
    `stored` reads an issue from disk, first as the rules would see it, then with sources switched off since."""
    held, tiers = state["held"], conf["tiers"]
    enabled = {rule["name"] for rule in conf["rules"]}
    entries = {ig.get("name") or "ignore entry" for ig in conf.get("ignores", []) if ig.get("mode") == "hold"}
    for vid in sorted(vid for vid in held if version_holds.active(held, vid)):
        seen = findings.get(vid) or stored[0](vid)
        for name, entry in version_holds.standing(held, vid).items():
            product = next((p for p in conf["products"] if p["name"] == name), None)
            if not product:
                continue      # not watched now; decide when it is watched again
            # Switching a source off takes its alerts away, but not one it had already raised.
            finding = next((f for read in (lambda _: seen, stored[1]) if (f := read(vid))
                            and any(product_evidence(f, [product]))), None)
            if not finding:
                continue      # every source took the product back
            alone, then = {**conf, "products": [product]}, {**finding, "_held": {name: entry}}
            with clock_set(parse_dt(entry["judged"])):
                hits = assess(then, alone)
                alerts = apply_rules({vid: then}, alone)
            if all(h["ignored_by"] for h in hits):
                continue      # another entry ignores it
            verdict = hits[0]["version"]
            level = tiers.get(entry["tier"], {}).get("rank", float("inf"))
            def as_urgent(a):
                return tiers[a["tier"]]["rank"] <= level
            sent = [a for a in new if a["id"] == vid and name in a["stack"] and as_urgent(a)]
            fresh = sent or sorted((a for a in alerts if as_urgent(a)), key=lambda a: a["tier"] != entry["tier"])
            # Another entry keeps the alert only if it stops the rule too, or leaves nothing to judge.
            own = {entry["entry"]} & entries or entries
            if not fresh and any(own & set(h["holding"]) or h["silenced"] or any(
                    as_urgent(rule) for stop in h["holds"] for rule, _ in stop["stopped"]) for h in hits):
                # It still holds. A hold that was narrowed since can let a less urgent alert through.
                if not any(a["id"] == vid for a in new) and alerts and unsent(alerts[0]):
                    findings[vid] = finding
                    matched_pairs.setdefault((vid, alerts[0]["tier"]), set()).update(finding["pairs"])
                    new.append(alerts[0])
                continue
            saved = entry["alert"]
            if not fresh and saved["tier"] in tiers and enabled & set(saved.get("rules", ())):
                line = version_line(name, verdict)
                fresh = [{**saved, "id": vid, "versions": [line] if line else []}]
            fresh = fresh or alerts
            entry.update(ended=now.isoformat(), ended_reason="no enabled rule raises it" if not fresh else verdict["reason"]
                         if verdict["status"] != "not_affected" else "the entry no longer covers it")
            if not fresh:
                continue
            findings[vid] = finding
            waiting = [a for batch in state.get("pending", {}).values() for a in batch if a["id"] == vid]
            alert = version_holds.reopen(fresh[0], entry, [*waiting, *(a for a in new if a["id"] == vid)], tiers, now,
                                         verdict["status"])
            matched_pairs.setdefault((vid, alert["tier"]), set()).update(
                (h["ctx"]["vendor"], h["ctx"]["product"]) for h in hits)
            # The joined alert speaks for the issue, unless every level is meant to go out.
            new = [a for a in new if a["id"] != vid or not conf["escalate_only"] and alert_key(a) != alert_key(alert)]
            new.append(alert)
    return by_urgency(new, tiers)


def due_again(state):
    """Issues held back on an answer we had to ask for, which no reader would correct. They are asked about daily."""
    now, due = clock(), {}
    for vid in state["held"]:
        entries = version_holds.standing(state["held"], vid).values()
        rows = [restore_record(row) for row in state["evidence"].get(vid, ())]
        asked = [row["observed_at"] for row in rows if row["sources"][0] in VERSION_LOOKUPS]
        if entries and asked and CVE_RE.fullmatch(vid) and all(
                (parse_dt(entry.get("ask_after")) or max(asked) + timedelta(days=1)) <= now for entry in entries):
            due[vid] = {"records": rows}
    return due


def ask_again(state, lookup):
    now = clock()
    rows, answered = lookup.again(due_again(state))
    for vid, complete in answered.items():
        for entry in version_holds.standing(state["held"], vid).values():
            entry["ask_after"] = (now + (timedelta(days=1) if complete else timedelta(hours=1))).isoformat()
    return rows


def first_run_policy(alerts, tiers, state, now):
    send = []
    for a in alerts:
        if tiers[a["tier"]].get("first_run", "send") == "record" and not a.get("send_on_first_run"):
            state["seen"][alert_key(a)] = now
            state.setdefault("_baseline_silent", set()).add(alert_key(a))
        else:
            send.append(a)
    return send


def investigate(conf, explain_id, timeout, state=None):
    """--dry-run and --explain: look, but send nothing and remember nothing."""
    if state is None:
        state = load_state(conf["state_path"])
    load_versions(conf, state)
    cutoff, full, rule_time, baseline = plan(conf, state)
    # A read-only inspection must not look empty simply because a poll is not due.
    conf = {**conf, "cfg": {**conf["cfg"], "poll_minutes": {}}}
    facts, errors = collect(conf, timeout, cutoff, full, state)
    if "inventory" in conf:
        errors.extend(conf["inventory"].errors)
        if not explain_id:
            conf["inventory"].report()
    find_versions = lookup_for(conf, timeout)
    findings, new = judge(conf, state, facts, rule_time, baseline, track_selection=True, explain_id=explain_id,
                          lookup=find_versions)
    if find_versions:
        errors.extend(find_versions.take_errors())
    if baseline:
        new = first_run_policy(new, conf["tiers"], state, clock().isoformat())
    if explain_id:
        explain_id = issue_identity.resolve(state.get("aliases", {}), explain_id)
        match = findings.get(explain_id.upper()) or findings.get(explain_id)
        if match:
            rule_time = match["rule_time"]
        with clock_set(rule_time):
            explain(explain_id, findings, conf, errors)
        return 1 if errors else 0
    if new:
        print("\n" + plain_text(new, [], conf["tiers"]))
    print(f"{len(findings)} flaw(s) examined, {len(new)} new alert(s), {len(errors)} source error(s).")
    if baseline:
        print("First run. Alerts would go out for tiers set to send and matching rules with send_on_first_run.")
    print("Dry run: nothing sent, nothing remembered.")
    return 1 if errors else 0


# ----- state, lock -----

class StateError(Exception):
    pass


class AlreadyRunning(Exception):
    pass


def restore_observation_history(state):
    """Seed missing history before aliases or new revisions can replace old snapshots."""
    first = state.setdefault("first_observed", {})
    flaws = state.setdefault("flaws", {})
    for vid, saved in state.get("evidence", {}).items():
        if vid in first and vid in flaws:
            continue
        rows = [restore_record(row) for row in saved if not row.get("versions_only")]
        earliest = min((row["observed_at"] for row in rows if row.get("observed_at")), default=None)
        if earliest:
            first.setdefault(vid, earliest.isoformat())
            if vid not in flaws:
                track_ratings(combine(rows)[vid], flaws, earliest)


def load_state(path):
    if not path.exists():
        return {"evidence": {}, "coverage": {}, "seen": {}, "pending": {}, "source_errors": {}, "heartbeat": {}, "listings": {}, "flaws": {},
                "last_run": None}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        for key in ("pending", "evidence", "seen", "aliases", "issue_links", "flaws", "listings", "unresolved",
                    "coverage", "heartbeat", "source_errors", "first_observed"):
            if key in state and not isinstance(state[key], dict):
                raise ValueError(f"invalid {key} mapping")
        validate_delivery_state(state)
        inventory.validate_memory(state.get("inventory", {}))
        if any(not isinstance(stamp, str) or not parse_dt(stamp)
               for stamp in state.get("first_observed", {}).values()):
            raise ValueError("invalid first_observed timestamp")
        version_holds.validate(state.get("held", {}), state.get("installed", {}))
        selection = state.get("judged_selection", [])
        if not isinstance(selection, list) or not all(isinstance(name, str) for name in selection):
            raise ValueError("invalid judged_selection")
        if state.get("last_run") and not parse_dt(state["last_run"]):
            raise ValueError("invalid last_run timestamp")
        recover_receipt(path, state)
        validate_delivery_state(state)
        restore_observation_history(state)
        silent = state.get("baseline_silent", [])
        if not isinstance(silent, list) or not all(isinstance(k, str) and k in state.get("seen", {}) for k in silent):
            raise ValueError("invalid baseline_silent alert keys")
        return {"run_failed": state.get("run_failed"), "reconciled_at": state.get("reconciled_at"),
                "judged_selection": selection,
                "first_observed": state.get("first_observed", {}),
                "inventory": state.get("inventory", {}),
                "held": state.get("held", {}), "installed": state.get("installed", {}),
                **({"_baseline_silent": set(silent)} if silent and not state.get("last_run") else {}),
                "issue_links": dict(state.get("issue_links") or {}),
                "aliases": dict(state.get("aliases") or {}), "unresolved": dict(state.get("unresolved") or {}),
                "evidence": dict(state.get("evidence") or {}), "coverage": dict(state.get("coverage") or {}),
                "seen": dict(state.get("seen") or {}), "pending": dict(state.get("pending") or {}),
                "source_errors": dict(state.get("source_errors") or {}),
                "heartbeat": dict(state.get("heartbeat") or {}),
                "listings": dict(state.get("listings") or {}), "flaws": dict(state.get("flaws") or {}),
                "last_run": state.get("last_run")}
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as e:
        # Starting from empty here would resend every alert, so stop and say so instead.
        raise StateError(f"{path} cannot be read ({type(e).__name__}: {e}). Repair or delete it; deleting it "
                         f"makes every current alert count as new.")


def recover_receipt(path, state):
    """Replay acceptance if the queue's subsequent checkpoint could not replace the state file."""
    receipt = Path(str(path) + ".accepted")
    if not state.get("cycle") or not receipt.exists():
        return
    data = json.loads(receipt.read_text(encoding="utf-8"))
    if data.get("cycle") != state["cycle"]:
        return
    for alert in state.get("pending", {}).get("email", []):
        key = alert_key(alert)
        if key in data.get("email_retry", {}):
            alert["email_retry"] = data["email_retry"][key]
    for name, keys in data["accepted"].items():
        batch = state.get("pending", {}).get(name, [])
        remaining = [a for a in batch if alert_key(a) not in keys]
        if remaining:
            state["pending"][name] = remaining
        else:
            state.get("pending", {}).pop(name, None)
        for key, stamp in keys.items():
            state["seen"].setdefault(key, stamp)
    if data.get("heartbeat"):
        state["heartbeat"] = data["heartbeat"]


def write_state_file(path, state):
    atomic_json(path, state)


def atomic_json(path, state):
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
    tmp.replace(path)   # swap in one step, so a crash never leaves half a file


def save_state(path, state, tries=4):
    """Save the state, retrying a few times: on Windows the file can be briefly held by another program.
    Returns None on success, or a description of the problem."""
    for attempt in range(tries):
        try:
            write_state_file(path, state)
            return None
        except OSError as e:
            problem = f"{type(e).__name__}: {e}"
            time.sleep(0.5 * (attempt + 1))
    return f"The state file {path} could not be saved ({problem})."


class LostLock(AlreadyRunning):
    pass


class RunLock:
    """Ownership of the lock file. The owner refreshes it while it works and removes it only if still its own."""

    def __init__(self, path):
        self.path, self.token = path, uuid.uuid4().hex

    def owned(self):
        try:
            return self.token in self.path.read_text(encoding="utf-8")
        except OSError:
            return False

    def refresh(self):
        if not self.owned():
            raise LostLock("another process took ownership")
        os.utime(self.path)


def process_started(pid):
    """When a running process started, from its age. None if `ps` cannot say."""
    try:
        done = subprocess.run(["ps", "-o", "etime=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    age = re.fullmatch(r"(?:(?:(\d+)-)?(\d+):)?(\d+):(\d+)", done.stdout.strip())
    if done.returncode or not age:
        return None
    days, hours, minutes, seconds = (int(n or 0) for n in age.groups())
    return clock() - timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)


def lock_owner_alive(path, overdue):
    """On POSIX signal zero checks process existence without signalling the watcher. A process number is used
    again after a crash or a restart, so when the lock is overdue for a refresh, a process that started after
    the lock was written is another program and the owner is dead."""
    if os.name != "posix":
        return None
    try:
        match = re.fullmatch(r"\S+ pid ([1-9]\d*) started (.+)", path.read_text(encoding="utf-8"))
        if not match:
            return None
        pid = int(match[1])
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except (OSError, ValueError, OverflowError):
        return None
    if overdue:
        locked, started = parse_dt(match[2]), process_started(pid)
        if locked and started and started > locked + timedelta(seconds=2):  # `ps` counts whole seconds
            return False
    return True


@contextlib.contextmanager
def run_lock(path, stale_minutes):
    """Allow one alerting run at a time: two overlapping runs would both send the same alerts.
    Fall back to the age threshold when owner liveness cannot be checked."""
    lock = RunLock(path)
    for attempt in (1, 2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                original = path.stat()
                age_minutes = (time.time() - original.st_mtime) / 60
                alive = lock_owner_alive(path, overdue=age_minutes > stale_minutes)
                if not os.path.samestat(original, path.stat()):
                    continue
            except OSError:
                continue          # it vanished between the two calls: try again
            if attempt == 2 or alive or (alive is None and age_minutes <= stale_minutes):
                raise AlreadyRunning(f"lock file {path.name} was last refreshed {age_minutes:.0f} minute(s) ago")
            path.unlink(missing_ok=True)
    else:
        raise AlreadyRunning(f"lock file {path.name} could not be taken")
    try:
        os.write(fd, f"{lock.token} pid {os.getpid()} started {clock().isoformat()}".encode())
        os.close(fd)
        yield lock
    finally:
        if lock.owned():          # if another run took the lock over, it is theirs to remove
            path.unlink(missing_ok=True)


def told_sources(previous):
    """Last successful notice per source. Older checkpoints shared one timestamp."""
    told = previous.get("announced", previous.get("names", []))
    if isinstance(told, dict):
        return told
    return dict.fromkeys(told, previous.get("notified_at"))


def source_notices(summary, delivery, new, final):
    """Include every failure with alerts and only due failures in standalone notices."""
    if new:
        return summary.errors
    if not final or not summary.errors:
        return []
    now = clock()
    grace = delivery.get("error_grace_minutes", 0) * 60
    reminder = delivery.get("error_reminder_hours", 24) * 3600
    due = set()
    for name, start in summary.since.items():
        if name in summary.announced or (now - parse_dt(start)).total_seconds() < grace:
            continue
        last = parse_dt(summary.previous_notices.get(name))
        if not last or (now - last).total_seconds() >= reminder:
            due.add(name)
    return [error for error in summary.errors if error.partition(":")[0] in due]


def sync_incident_sources(ch, previous, summary, notices, timeout):
    """Resolve only accepted standalone events, after all readers have finished."""
    opened = set(previous.get("incident_io_open", []))
    retry = set(previous.get("incident_io_retry", [])) & summary.since.keys()
    current = source_groups(summary.errors)
    if ch and ch.get("exploited_only"):
        # Still resolve previously opened incidents when their source recovers.
        notices, retry = [], set()
    due = set(source_groups(notices)) | retry
    failures = []
    if ch:
        for name in sorted(due | (opened - current.keys())):
            errors = current.get(name, [])
            try:
                send_incident_source(ch, name, errors, timeout)
            except Exception as exc:
                if errors:
                    retry.add(name)
                failures.append(f"incident_io: {name} notification failed ({type(exc).__name__})")
                print(failures[-1])
            else:
                retry.discard(name)
                if errors:
                    opened.add(name)
                    summary.announced[name] = clock().isoformat()
                else:
                    opened.discard(name)
    saved = {}
    if opened:
        saved["incident_io_open"] = sorted(opened)
    if retry:
        saved["incident_io_retry"] = sorted(retry)
    return saved, failures


def heartbeat_channel(settings, previous, channels):
    """The channel the daily 'still running' message should go to now, or None when it is not due.
    It is due when it has never been sent, or on the first run at or after the set hour (this machine's own
    time) on a later day than the last one. The channel is the one named if it is usable, else any that is."""
    if not settings.get("enabled", False) or not channels:
        return None
    last, now = parse_dt(previous.get("sent_at")), clock().astimezone()
    if last and not (now.date() > last.astimezone().date() and now.hour >= settings.get("hour", 8)):
        return None
    return settings["channel"] if settings.get("channel") in channels else next(iter(channels))


def heartbeat_lines(tally, examined, products, pending):
    since = parse_dt(tally.get("sent_at"))
    lines = [f"{tally['runs']} run(s) and {tally['alerts']} alert(s) since "
             f"{since.astimezone().strftime('%Y-%m-%d %H:%M') if since else 'setup'}.",
             f"The latest run examined {examined} flaw(s) against {products} product(s)."]
    lines += [f"{len(batch)} alert(s) waiting for {name}, which could not be reached." for name, batch in pending.items()]
    return lines


def health(conf, state=None):
    """Read only. An external watchdog can catch a stopped scheduler even when delivery is down."""
    cfg = conf["cfg"]
    try:
        if state is None:
            state = load_state(conf["state_path"])
        last = parse_dt(state["last_run"])
        if not last:
            print("No completed run recorded.")
            return 1
        age = (clock() - last).total_seconds() / 60
        queued = sum(len(batch) for batch in state["pending"].values())
        failing = set(state["source_errors"].get("names", []))
        if "inventory_source" in conf:
            name, opts, _ = conf["inventory_source"]
            if inventory.health(state.get("inventory", {}), name, opts, clock()):
                failing.add(inventory.ERROR_SOURCE)
        for source, interval in cfg.get("poll_minutes", {}).items():
            if not cfg.get("sources", {}).get(source, {}).get("enabled", True):
                continue
            success = parse_dt(state["coverage"].get(source, {}).get("success"))
            if not success or clock() - success > timedelta(minutes=interval + cfg.get("health_minutes", 60)):
                failing.add(source)
        print(f"Last run {last.isoformat()} ({age:.1f} minutes ago). Queued deliveries {queued}. "
              f"Unresolved products {len(state.get('unresolved', {}))}.")
        if failing:
            print("Incomplete or overdue sources:", ", ".join(sorted(failing)))
        if cfg.get("history_path"):
            count, failed, accepted = alert_history.summary(conf["base"] / cfg["history_path"])
            print(f"Recorded alerts {count}. Historical failed attempts {failed}. Latest acceptance {accepted}.")
        return int(bool(queued or failing or state.get("run_failed") or age < 0 or age > cfg.get("health_minutes", 60)))
    except (StateError, OSError, ValueError, alert_history.sqlite3.Error) as exc:
        print(f"Unable to check health: {exc}")
        return 1


class DeliveryJournal:
    """Track responses separately from work waiting for delivery. Checkpoint before sending another batch."""

    def __init__(self, path, record, keep_alive):
        self.path = path
        self.record = record
        self.keep_alive = keep_alive
        self.attempts = []
        self.errors = []
        self.receipt = {"cycle": record["cycle"], "accepted": {}}
        self.first_accepted = {}

    def save_receipt(self):
        try:
            atomic_json(Path(str(self.path) + ".accepted"), self.receipt)
        except OSError as exc:
            self.errors.append(f"Acceptance receipt could not be saved ({type(exc).__name__})")
            print(self.errors[-1])

    def attempted(self, name, batch, started, stamp, retry=None):
        self.attempts.append((name, batch, started, stamp, bool(retry)))
        if retry:
            self.receipt.setdefault("email_retry", {}).update({alert_key(a): retry for a in batch})
            self.save_receipt()
        if stamp:
            seen = self.record["seen"]
            keys = {alert_key(a): stamp for a in batch}
            self.first_accepted.update({alert_key(a): a for a in batch
                                        if alert_key(a) not in seen or a.get("reopened")})
            self.receipt["accepted"].setdefault(name, {}).update(keys)
            for key in keys:
                seen.setdefault(key, stamp)
            self.save_receipt()

    def checkpoint(self, queues):
        self.keep_alive()
        return save_state(self.path, {**self.record, "pending": queues})

    def heartbeat(self, tally):
        self.receipt["heartbeat"] = tally
        self.save_receipt()

    def log(self, conf, state, findings, errors, now):
        def matches(finding):
            with clock_set(finding["rule_time"]):
                return list(product_evidence(finding, conf["products"]))

        if conf["cfg"].get("history_path"):
            path = conf["base"] / conf["cfg"]["history_path"]
            try:
                alert_history.record(path, state, findings, matches, list(self.first_accepted.values()), errors, now)
                for attempt in self.attempts:
                    alert_history.delivery(path, *attempt)
                alert_history.prune(path, now, conf["cfg"].get("history_retention_days",
                                                               alert_history.DEFAULT_RETENTION_DAYS))
            except (OSError, ValueError, TypeError, alert_history.sqlite3.Error) as exc:
                self.errors.append(f"history: {exc}")
                print(self.errors[-1])
        for name, batch, _, stamp, _ in self.attempts:
            if stamp:
                error = write_log(conf["log_path"], batch, stamp, [name])
                if error:
                    print(error)
                    self.errors.append(error)


def cancel_ignored_retries(conf, state, findings):
    """An explicit current ignore can withdraw queued work without marking it delivered."""
    if not conf.get("ignores"):
        return
    decisions = {}
    for channel, batch in list(state["pending"].items()):
        retained = []
        for alert in batch:
            vid = alert["id"]
            if vid not in decisions:
                finding = findings.get(vid)
                if not finding:
                    rows = [restore_record(row) for row in state["evidence"].get(vid, [])]
                    finding = combine(rows).get(vid)
                ignored, allowed = set(), set()
                if finding:
                    for hit in assess(finding, conf):
                        (ignored if hit["ignored_by"] else allowed).add(hit["product"]["name"])
                decisions[vid] = ignored - allowed
            if alert["stack"] and set(alert["stack"]) <= decisions[vid]:
                print(f"  {channel}: cancelled queued {vid} under current ignore policy")
            else:
                retained.append(alert)
        if retained:
            state["pending"][channel] = retained
        else:
            del state["pending"][channel]


class RunSummary:
    """One heartbeat and one retry opportunity per channel across all ready groups."""
    def __init__(self, previous):
        self.errors = []
        self.failed = False
        self.deferred = set()
        self.examined = set()
        self.announced = {}
        self.since = {}
        self.previous_starts = previous.get("since", {})
        self.previous_notices = told_sources(previous)

    def add_errors(self, errors):
        """Start the grace period on receipt, before processing this or later batches."""
        for error in errors:
            self.errors.append(error)
            name = error.partition(":")[0]
            if name not in self.since:
                self.since[name] = (parse_dt(self.previous_starts.get(name)) or clock()).isoformat()


class VersionLookup:
    """Affected versions on request, with one time budget for the whole run, however many groups it reads."""
    def __init__(self, conf, timeout):
        self.conf, self.timeout = conf, timeout
        self.left = version_lookup(conf["cfg"])["seconds"]
        self.errors = []

    def __call__(self, findings, wanted, undecided, answered=None):
        started = time.monotonic()
        try:
            return look_up_versions(self.conf, findings, wanted, undecided, self.timeout, self.left, self.errors, answered)
        finally:
            self.left -= time.monotonic() - started

    def again(self, findings):
        """Repeat earlier questions. {issue: whether everyone answered} decides when to ask next."""
        answered = {}
        rows = self(findings, list(findings), lambda *_: True, answered)
        return rows, answered

    def take_errors(self):
        errors, self.errors = self.errors, []
        return errors


def lookup_for(conf, timeout):
    return VersionLookup(conf, timeout) if conf.get("versions") and version_lookup(conf["cfg"])["enabled"] else None


def alert_run(conf, channels, limit, timeout, keep_alive=lambda: None, *, on_complete=None):
    """Commit ready observations on the lock-owning thread while other origins finish."""
    state = load_state(conf["state_path"])
    # Older queued alerts predate the exploitation flag. Use the evidence saved with the queue.
    for alert in state["pending"].get("incident_io", []):
        if "exploited" not in alert:
            rows = state["evidence"].get(alert["id"], [])
            alert["exploited"] = any(row.get("exploited_sources") for row in rows)
    summary = RunSummary(state["source_errors"])
    if "inventory_source" in conf:
        select_products(conf, state)
        require_readers(conf["cfg"])
        summary.add_errors(conf["inventory"].errors)
        for error in summary.errors:
            print("INCOMPLETE:", error)
    load_versions(conf, state)
    find_versions = lookup_for(conf, timeout)
    cutoff, full, rule_time, baseline = plan(conf, state)
    lookup = conf["cfg"].get("enrichment", {}).get("enabled", False)
    recheck = bool(find_versions)

    def follow_up():
        return lookup and state["unresolved"] or recheck and due_again(state)

    def dispatch(facts, errors, sources, last):
        state["polled"] = sources
        summary.add_errors(errors)
        keep_alive()
        findings, new = judge(conf, state, facts, rule_time, baseline, track_selection=True, lookup=find_versions)
        if find_versions:
            summary.add_errors(find_versions.take_errors())
        cancel_ignored_retries(conf, state, findings)
        summary.examined.update(findings)
        final = last and not follow_up()
        return dispatch_batch(conf, state, new, findings, channels, limit, timeout, keep_alive,
                              summary, baseline, final)

    for facts, errors, sources, last in polling_batches(conf, timeout, cutoff, full, state, keep_alive):
        if not dispatch(facts, errors, sources, last):
            return 1
    if follow_up():
        # A freshly issued uncertain warning is immediately eligible for confirmation.
        extra, problems, sources = lookup_batch(conf, state, timeout) if lookup and state["unresolved"] else ([], [], [])
        # New alerts had the first claim on the time for version lookups. What is left checks the open holds.
        extra += ask_again(state, find_versions) if recheck else []
        lookup = recheck = False
        if not dispatch(extra, problems, sources, True):
            return 1
    if on_complete:
        on_complete(conf["cfg"], state["coverage"])
    return int(summary.failed or bool(summary.errors))


def dispatch_batch(conf, state, new, findings, channels, limit, timeout, keep_alive,
                   summary, baseline, final):
    cfg, tiers = conf["cfg"], conf["tiers"]
    errors = summary.errors
    keep_alive()
    seen, now = state["seen"], clock().isoformat()

    if baseline:
        # First run: what already exists is recorded as known. Matching rules may opt into announcements.
        total = len(new)
        new = first_run_policy(new, tiers, state, now)
        print(f"First run: baseline taken. {total - len(new)} existing alert(s) recorded without sending.")
    if new:
        print("\n" + plain_text(new, [], tiers))
    print(f"{len(findings)} flaw(s) examined, {len(new)} new alert(s), {len(errors)} source error(s).")

    # Persist outstanding work before delivery. Only successful responses update sent memory.
    cycle = uuid.uuid4().hex
    record = {"cycle": cycle, "run_failed": True, "reconciled_at": state.get("reconciled_at"),
              "judged_selection": state["judged_selection"],
              "first_observed": state["first_observed"],
              "issue_links": state["issue_links"],
              "held": state["held"], "installed": state.get("installed", {}),
              "aliases": state["aliases"], "unresolved": state["unresolved"],
              "evidence": state["evidence"], "coverage": state["coverage"],
              "seen": seen, "source_errors": state["source_errors"],
              "heartbeat": state["heartbeat"],
              "listings": state["listings"], "flaws": state["flaws"], "last_run": state["last_run"]}
    if "inventory" in conf:
        record["inventory"] = conf["inventory"].memory
    # Until the first cycle commits, a later reader may turn a silent baseline
    # into a send_on_first_run alert. Accepted alerts must never be reopened.
    if baseline and state.get("_baseline_silent"):
        record["baseline_silent"] = sorted(state["_baseline_silent"])
    delivery = cfg.get("delivery", {})
    routes = intended_channels(delivery, channels)
    prepared = queue_for(routes, new, state["pending"], tiers)
    for alert in new:
        alert["destinations"] = sorted(name for name, batch in prepared.items() if alert in batch)
        alert["queued_at"] = now
    problem = save_state(conf["state_path"], {**record, "pending": prepared})
    if problem:
        print(f"{problem}\nNothing was sent, because alerts that cannot be remembered would repeat on every run.")
        return False

    journal = DeliveryJournal(conf["state_path"], record, keep_alive)
    announce = source_notices(summary, delivery, new, final)
    recipients = channels.keys() - summary.deferred
    if not new or channels.get("incident_io", {}).get("exploited_only"):
        # Standalone incident.io events have their own per-source recovery state.
        recipients.discard("incident_io")
    pending, failures = deliver(channels, [], announce, prepared, tiers, limit, timeout,
                                journal.checkpoint, journal.attempted, summary.deferred, error_channels=recipients)
    if announce and len(failures) < len(recipients):
        summary.announced.update({error.partition(":")[0]: now for error in announce})
    summary.deferred.update(name for name, _, _, stamp, _ in journal.attempts if not stamp)
    keep_alive()

    # The daily message. Its counts are kept until one gets through, so a failed one is tried again next run.
    beat = state["heartbeat"]
    tally = {**beat, "sent_at": beat.get("sent_at"), "runs": beat.get("runs", 0) + int(final), "alerts": beat.get("alerts", 0) + len(new)}
    to = heartbeat_channel(cfg.get("delivery", {}).get("heartbeat", {}), beat, channels) if final else None
    if to:
        notice = {"title": "Setpoint is running",
                  "lines": heartbeat_lines(tally, len(summary.examined), len(conf["products"]), pending)}
        notice["lines"] += version_holds.summary(state["held"], parse_dt(beat.get("sent_at")))
        notice["lines"] += conf.get("version_notes", [])
        review = record.get("inventory", {}).get("review")
        if review:
            notice["lines"].append(f"Inventory review due for {review} product(s). Run --check.")
        try:
            destination = channels[to]
            today = clock().astimezone().date().isoformat()
            if to == "email" and beat.get("email_retry") and beat.get("retry_day") == today:
                destination = {**destination, "email_retry": beat["email_retry"]}
            SENDERS[to](destination, [], errors, tiers, limit, timeout, notice=notice)
            tally = {"sent_at": now, "runs": 0, "alerts": 0}
            journal.heartbeat(tally)
            print(f"  sent the daily still-running message to {to}")
        except PartialEmailDelivery as exc:
            failures.append(f"{to}: {exc}")
            tally["email_retry"] = exc.retry
            tally["retry_day"] = today
            journal.heartbeat(tally)
            print(f"  daily still-running message: {exc}. Will retry only those recipients.")
        except Exception as e:
            failures.append(f"{to}: {type(e).__name__}")
            print(f"  the daily still-running message to {to} FAILED ({type(e).__name__}). Will retry next run.")
    record["heartbeat"] = tally
    if final:
        incident_state, problems = sync_incident_sources(
            channels.get("incident_io"), state["source_errors"], summary, [] if new else announce, timeout)
        failures.extend(problems)
        failing = sorted(summary.since)
        told = summary.previous_notices | summary.announced
        record["source_errors"] = ({"names": failing, "since": summary.since,
                                    "announced": {name: told[name] for name in failing if told.get(name)}}
                                   if failing else {})
        record["source_errors"].update(incident_state)
        record["last_run"] = now
        record.pop("baseline_silent", None)
    journal.log(conf, state, findings, errors, now)
    summary.failed |= bool(failures or journal.errors)
    record["run_failed"] = bool(not final or errors or summary.failed)
    state.update(record, pending=pending)
    problem = save_state(conf["state_path"], {**record, "pending": pending})
    if problem:
        print(f"{problem}\nFailed to checkpoint delivery. Stopping before the next batch.")
        return False
    return True


def write_log(path, alerts, now, channels):
    """Append alerts to the log. Returns a problem description instead of raising: the alerts are already
    sent and remembered, so a log failure must not crash the run or cause them to be sent again."""
    if not alerts:
        return None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        for a in alerts:
            line = (json.dumps({**a, "alerted_at": now, "channels": channels}) + "\n").encode()
            rotate_log(path, len(line))
            with path.open("ab") as fh:
                fh.write(line)
    except OSError as e:
        return f"Could not write the log {path} ({type(e).__name__}: {e}). The alerts were sent and are remembered."
    return None


if __name__ == "__main__":
    sys.exit(main())
