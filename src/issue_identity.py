"""Stable identifiers for reports. Only official observations can change alert aliases."""
from hashlib import sha256
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def canonical_url(url):
    """Keep substantive parameters and fragments. Never follow links or infer redirects."""
    try:
        p = urlsplit(url.strip())
        if p.scheme != "https" or not p.hostname or p.username is not None or p.port not in (None,443):
            return ""
        if not p.path.strip("/") or any(c.isspace() for c in p.netloc):
            return ""
        query = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True, max_num_fields=100)
                 if not k.lower().startswith("utm_") and k.lower() not in ("fbclid","gclid","msclkid")]
        return urlunsplit(("https",p.hostname.lower(),p.path.rstrip("/"),urlencode(sorted(query)),p.fragment))
    except (ValueError, AttributeError):
        return ""


def digest(value):
    return sha256(value.encode("utf-8")).hexdigest()[:32]


def link_id(url, feed_url=""):
    normalized = canonical_url(url)
    if not normalized or normalized == canonical_url(feed_url):
        return ""
    return "URL-" + digest(normalized)


def resolve(aliases, key):
    return aliases.get(key) or key


def official_aliases(state, facts):
    """Learn one-to-one relationships only. A shared article must never join different CVEs."""
    aliases = state.setdefault("aliases", {})
    links = state.setdefault("issue_links", {})
    for row in facts:
        vid = row["id"]
        if not vid:
            continue
        if CVE_RE.fullmatch(vid):
            for alias in row.get("aliases", []):
                if alias and not CVE_RE.fullmatch(alias):
                    known = aliases.setdefault(alias, vid)
                    if known != vid:
                        aliases[alias] = None
        ref = row.get("issue_link")
        if ref and vid != ref:
            links[ref] = sorted(set(links.get(ref, ())) | {vid})
    # Explicit identifiers have priority. Collect proposed edges before accepting any
    # so that feed ordering cannot choose a winner when two reports disagree.
    proposals = {}
    for ref, keys in links.items():
        cves = {key for key in keys if CVE_RE.fullmatch(key)}
        others = set(keys) - cves
        if len(others) == 1 and cves:
            proposals.setdefault(next(iter(others)), set()).update(cves)
        if len(cves) > 1 or len(others) > 1:
            aliases[ref] = None
    for key, cves in proposals.items():
        if key not in aliases:
            aliases[key] = next(iter(cves)) if len(cves) == 1 else None
        elif aliases[key] and cves != {aliases[key]}:
            aliases[key] = None
    for ref, keys in links.items():
        ids = {resolve(aliases, k) for k in keys}
        aliases[ref] = next(iter(ids)) if len(ids) == 1 else None
    return aliases
