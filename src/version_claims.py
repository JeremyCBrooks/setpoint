"""Which versions a publisher says are affected, and whether an installed version is one of them.

Facts and comparison only. No network, no product names and no decision about alerts.
A claim is a small JSON list, because the state file keeps one for almost every known flaw:
    [vendor, product, default, ranges]     default: "a" affected, "u" unaffected, "?" not stated
    [status, low, high, op]                op: "<" or "<=" high, "*" no upper limit, "=" exactly low
A range that cannot be read is kept as UNREADABLE. It can never help to clear a version."""
import re

STATUS = {"affected": "a", "unaffected": "u"}
UNREADABLE = ["?", "", "", "?"]
NO_LOWER = {"", "0", "unspecified"}
# Commits and distribution packages do not follow the upstream version order.
OTHER_ORDER = {"git", "rpm", "deb", "apk"}
_NUMBER = re.compile(r"v?(\d{1,9}(?:\.\d{1,9}){0,7})", re.I)
_BRANCH = re.compile(r"v?(\d{1,9}(?:\.\d{1,9}){0,6})\.[x*]", re.I)
_TERM = re.compile(r"(>=|<=|>|<|==?)?\s*([^\s,|<>=]+)")


# ---------- versions ----------

def number(text):
    """An exact dotted version as integers. Suffixes, packages and pre-releases are not exact versions."""
    match = _NUMBER.fullmatch(text.strip()) if isinstance(text, str) else None
    return tuple(map(int, match.group(1).split("."))) if match else None


def _bound(text):
    """(components, whether they name a whole branch) or None."""
    exact = number(text)
    if exact is not None:
        return exact, False
    match = _BRANCH.fullmatch(text.strip())
    return (tuple(map(int, match.group(1).split("."))), True) if match else None


def _compare(left, right):
    size = max(len(left), len(right))
    a, b = (v + (0,) * (size - len(v)) for v in (left, right))
    return (a > b) - (a < b)


def _less_exact(short, long):
    """Whether `short` could stand for any release of the branch `long` belongs to."""
    return len(short) < len(long) and long[:len(short)] == short and any(long[len(short):])


# ---------- ranges ----------

def span(status, low, high="", op="="):
    """One range, or UNREADABLE when its limits cannot be compared or contradict each other."""
    low, high = (str(v if v is not None else "").strip() for v in (low, high))
    if status not in ("a", "u"):
        return UNREADABLE
    if op == "=":
        if low == "*":
            return [status, "", "", "*"]
        return [status, low, "", "="] if _bound(low) and low != "0" else UNREADABLE
    low = "" if low.casefold() in NO_LOWER or low == "*" else low
    if low and not _bound(low):
        return UNREADABLE
    if op == "*" or high == "*":
        return [status, low, "", "*"]
    if not _bound(high):
        return UNREADABLE
    if low:
        (start, _), (end, branch) = _bound(low), _bound(high)
        order = _compare(start[:len(end)] if branch else start, end)
        if order > 0 or order == 0 and op == "<" and not branch:
            return UNREADABLE
    return [status, low, high, op]


def expression(status, text):
    """Ranges written as text, such as ">= 8.3.0, < 8.3.38", ">=7.6.0|<=7.6.7" or "8.0 all versions"."""
    text = text.strip() if isinstance(text, str) else ""
    whole = re.fullmatch(r"(\S+)\s+all versions", text, re.I)
    if whole:
        return span(status, whole.group(1) + ".*") if number(whole.group(1)) else UNREADABLE
    terms = _TERM.findall(text)
    if not terms or _TERM.sub("", text).strip(" ,|"):
        return UNREADABLE
    low, high, op = "", "", "*"
    for sign, value in terms:
        if sign in ("", "=", "=="):
            return span(status, value) if len(terms) == 1 else UNREADABLE
        if sign[0] == ">" and not low:
            # Reading an excluded lower limit as included adds doubt to an affected range, but would clear
            # the limit itself in an unaffected one.
            if status == "u" and sign == ">":
                return UNREADABLE
            low = value
        elif sign[0] == "<" and not high:
            high, op = value, sign
        else:
            return UNREADABLE
    return span(status, low, high, op)


def contains(row, version):
    """True, False, or None when either side is not precise enough to tell."""
    _, low, high, op = row
    if op == "=":
        limit, branch = _bound(low)
        if _less_exact(version, limit) or not branch and _less_exact(limit, version):
            return None
        return version[:len(limit)] == limit if branch else _compare(version, limit) == 0
    above = below = True
    if low:
        limit, _ = _bound(low)
        above = None if _less_exact(version, limit) else _compare(version, limit) >= 0
    if op != "*":
        limit, branch = _bound(high)
        if _less_exact(version, limit) or op == "<=" and not branch and _less_exact(limit, version):
            below = None
        elif branch:
            below = _compare(version[:len(limit)], limit) <= 0
        else:
            order = _compare(version, limit)
            below = order < 0 or order == 0 and op == "<="
            if op == "<=" and len(version) < len(limit) and order == 0:
                below = None
    if above is False or below is False:
        return False
    return None if above is None or below is None else True


def _past_fix(row, version):
    """At or after the fix that ends an affected range, in the release branch that range ends in.
    "<= 8.3.37" names the last version known to be affected, not a fix, so it says nothing about 8.3.38."""
    status, _, high, op = row
    if status != "a" or op != "<":
        return False
    limit, branch = _bound(high)
    return (not branch and len(limit) >= 3 and version[:len(limit) - 1] == limit[:-1]
            and contains(["a", "", high, op], version) is False)


# ---------- claims ----------

def claim(vendor, product, default, ranges):
    """None when the publisher gave nothing to compare."""
    unique, default = [], STATUS.get(default, "?") if isinstance(default, str) else "?"
    for row in ranges:
        if row not in unique:
            unique.append(list(row))
    # "Affected by default" covers every version, so it says something even without a range.
    return [str(vendor or "").strip(), str(product or "").strip(), default, unique] if unique or default == "a" else None


def _cve_spans(entry):
    status = STATUS.get(entry.get("status"))
    if entry.get("versionType") in OTHER_ORDER:
        return [UNREADABLE]
    low = entry.get("version")
    high, op = next(((entry[key], sign) for key, sign in (("lessThan", "<"), ("lessThanOrEqual", "<="))
                     if key in entry), ("", "="))
    if op == "=" and isinstance(low, str) and re.search(r"[<>]", low):
        return [expression(status, low)]
    changes = entry.get("changes") or []
    if not changes:
        if status == "a" and op == "<=" and isinstance(low, str) and low == high:
            low = ""      # publishers write "12.1.2 and earlier" as 12.1.2 to <= 12.1.2
        return [span(status, low, high, op)]
    # The status switches at each listed version until the end of the range.
    rows = []
    for change in changes:
        rows.append(span(status, low, change.get("at"), "<"))
        status, low = STATUS.get(change.get("status")), change.get("at")
    rows.append(span(status, low, high, op if high else "*"))
    return rows


def from_cve(entries):
    """Claims from the `affected` list of a CVE record. Malformed entries are unreadable, never ignored."""
    result = []
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, dict) or not isinstance(entry.get("product"), str):
            continue
        rows, versions = [], entry.get("versions") or ()
        for version in versions if isinstance(versions, list) else [None] if versions else ():
            try:
                rows += _cve_spans(version)
            except (AttributeError, KeyError, TypeError):
                rows.append(UNREADABLE)
        made = claim(entry.get("vendor"), entry["product"], entry.get("defaultStatus"), rows)
        if made:
            result.append(made)
    return result


def from_expressions(vendor, product, affected, unaffected=()):
    made = claim(vendor, product, None, [*(expression("a", text) for text in affected),
                                         *(expression("u", text) for text in unaffected)])
    return [made] if made else []


def from_packages(vendor, product, packages):
    """Claims from (package name, affected range) rows of a repository advisory.

    One package often has a row per release branch without a lower limit: "< 8.3.36" and "< 8.5.12". Each then
    covers its own branch, and the lowest also covers everything before it. Packages are read apart."""
    groups = {}
    for name, text in packages:
        groups.setdefault(str(name), []).append(expression("a", text))
    rows = []
    for group in groups.values():
        ends = {}
        for index, (_, _, high, op) in enumerate(group):
            limit = number(high) if op in ("<", "<=") else None
            if limit and len(limit) >= 3:
                ends[index] = limit[:-1]
        for index, row in enumerate(group):
            if index in ends and not row[1] and ends[index] != min(ends.values()):
                row = [row[0], ".".join(map(str, ends[index])), *row[2:]]
            rows.append(row)
    made = claim(vendor, product, None, rows)
    return [made] if made else []


def from_nvd(record):
    """Claims from NVD's analysed configurations. A product version NVD leaves out is not affected."""
    if record.get("vulnStatus") not in ("Analyzed", "Modified"):
        return []
    products = {}
    for config in record.get("configurations") or ():
        for node in config.get("nodes") or ():
            for match in node.get("cpeMatch") or ():
                if match.get("vulnerable") is not True:
                    continue
                parts = re.split(r"(?<!\\):", match["criteria"])
                vendor, product, version, update = (re.sub(r"\\(.)", r"\1", p) for p in parts[3:7])
                limits = {key: match.get("version" + key) for key in
                          ("StartIncluding", "StartExcluding", "EndIncluding", "EndExcluding")}
                low = limits["StartIncluding"] or limits["StartExcluding"] or ""
                if node.get("negate") or version == "-" or update not in ("*", "-"):
                    row = UNREADABLE
                elif version != "*":
                    row = span("a", version)
                elif limits["EndExcluding"]:
                    row = span("a", low, limits["EndExcluding"], "<")
                elif limits["EndIncluding"]:
                    row = span("a", low, limits["EndIncluding"], "<=")
                else:
                    row = span("a", low, "", "*")
                products.setdefault((vendor.replace("_", " "), product.replace("_", " ")), []).append(row)
    return [claim(vendor, product, "unaffected", rows) for (vendor, product), rows in products.items()]


# ---------- judgement ----------

def judge(made, version):
    """What one claim says about one exact version: (verdict, basis).

    affected   it is inside an affected range, or outside every range of a product affected by default
    clear      "stated" inside an unaffected range, "fixed" past the fix in its own branch, or
               "default" because the publisher says versions it does not list are unaffected
    unknown    a range that cannot be read or compared could cover it
    silent     the publisher says nothing about it"""
    _, _, default, ranges = made
    hits = [(row, contains(row, version)) for row in ranges if row[0] != "?"]
    if any(row[0] == "a" and hit for row, hit in hits):
        return "affected", "listed"
    if len(hits) < len(ranges) or any(hit is None for _, hit in hits):
        return "unknown", "unreadable"
    if any(hit for _, hit in hits):
        return "clear", "stated"
    if default == "a":
        return "affected", "default"
    if any(_past_fix(row, version) for row, _ in hits):
        return "clear", "fixed"
    return ("clear", "default") if default == "u" else ("silent", "")


def compare(claims, versions):
    """Judge every installed version against every claim about the product.

    `versions` holds (text, supported) pairs. Returns (status, reason). A version is cleared when at least
    one publisher clears it and none leaves doubt. Publishers often leave unsupported versions out, so
    being left out clears only a version known to be supported."""
    if not claims:
        return "unknown", "no source gives affected versions"
    problems, bases = [], set()
    for text, supported in versions:
        version = number(text)
        if version is None:
            problems.append(f"{text} is not an exact version")
            continue
        verdicts = [judge(made, version) for made in claims]
        if any(verdict == "affected" for verdict, _ in verdicts):
            return "affected", f"{text} is in an affected range"
        clear = {basis for verdict, basis in verdicts if verdict == "clear"}
        if any(verdict == "unknown" for verdict, _ in verdicts):
            problems.append(f"a published range cannot be compared with {text}")
        elif clear - {"default"} or clear and supported:
            bases |= clear
        elif clear:
            problems.append(f"{text} is not listed, and it is not known to be supported")
        else:
            problems.append(f"no source says whether {text} is affected")
    if problems or not versions:
        return "unknown", "; ".join(problems) or "no installed version is listed"
    words = {"stated": "listed as unaffected", "fixed": "at or past the fix", "default": "outside every affected range"}
    return "not_affected", "every installed version is " + " or ".join(words[b] for b in sorted(bases))


def _text(row):
    _, low, high, op = row
    if op == "=":
        return low
    end = f"{op} {high}" if op != "*" else "and later" if low else "all versions"
    return f"{low} to {end}" if low and op != "*" else f"{low} {end}".strip()


def _all_but(ranges):
    """Text for a product that is affected unless a version is listed as unaffected."""
    listed = [_text(row) for row in ranges if row[0] == "u"]
    unread = ["some not readable here"] if UNREADABLE in ranges else []
    exceptions = (listed if len(listed) <= 12 else [f"{len(listed)} listed ranges"]) + unread
    return "all versions" + (" except " + ", ".join(exceptions) if exceptions else "")


def describe(claims, limit=5):
    """The affected ranges as short text, for people."""
    texts, exact, unread, everything, unlisted = [], [], False, [], False
    for _, _, default, ranges in claims:
        sides = {row[0] for row in ranges}
        if default == "a" and ("u" in sides or "a" not in sides):
            everything.append(_all_but(ranges))
            continue
        unlisted = unlisted or default == "a"
        for row in ranges:
            if row[0] == "?":
                unread = True
            elif row[0] == "a":
                (exact if row[3] == "=" else texts).append(_text(row))
    if everything:
        return "; ".join(dict.fromkeys(everything))
    exact = list(dict.fromkeys(exact))
    texts = list(dict.fromkeys(texts)) + (exact if len(exact) <= limit else [f"{len(exact)} listed versions"])
    if not texts:
        return ""
    more = [f"{len(texts) - limit} more"] if len(texts) > limit else []
    return ", ".join(texts[:limit] + more + (["other versions not readable here"] if unread else [])
                     + (["any version not listed"] if unlisted else []))


def incomplete(claims, versions):
    """Whether another source could still settle this: nobody left doubt, but nobody cleared every version."""
    for text, supported in versions:
        version = number(text)
        verdicts = [judge(made, version) for made in claims] if version else [("unknown", "")]
        if any(verdict == "unknown" for verdict, _ in verdicts):
            return False
        if not any(verdict == "clear" and (basis != "default" or supported) for verdict, basis in verdicts):
            return True
    return False
