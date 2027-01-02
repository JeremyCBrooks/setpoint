"""CSAF 2.0 advisories from CSV, RSS or HTML indexes. Never follow publisher-provided external URLs."""
import csv
from io import StringIO
import json
import re
import time
from urllib.parse import urljoin, urlsplit
from datetime import datetime, timezone

from advisory_feed import CVE_RE, feed_date, item_date, rss_items
from evidence_store import parse_dt
import feed_io
import version_claims


def labels(tree):
    result = {}
    def visit(branch, vendor="", product=""):
        if branch["category"] == "vendor":
            vendor = branch["name"]
        if branch["category"] in ("product_name","product_family","product"):
            product = branch["name"]
        if "product" in branch and vendor and product:
            result[branch["product"]["product_id"]] = (vendor,product)
        for child in branch.get("branches",[]):
            visit(child,vendor,product)
    for branch in tree.get("branches",[]):
        visit(branch)
    for relation in tree.get("relationships",[]):
        # A deployment identifies the installed software, not a flaw in its host.
        product = result.get(relation.get("product_reference"))
        if relation.get("category") == "installed_on" and product:
            result[relation["full_product_name"]["product_id"]] = product
    return result


def version_texts(tree):
    """{product ID: the version or range its branch names}. An installed product keeps its software's version."""
    result = {}
    def visit(branch, product="", text=""):
        if branch["category"] in ("product_name", "product_family", "product"):
            product = branch["name"]
        if branch["category"] in ("product_version", "product_version_range", "service_pack", "patch_level"):
            text = branch.get("name")
            text = text if isinstance(text, str) else ""
        if "product" in branch and text:
            # Some publishers repeat the product: "FortiOS/>=7.6.0|<=7.6.7"
            result[branch["product"]["product_id"]] = text.removeprefix(f"{product}/").strip()
        for child in branch.get("branches", []):
            visit(child, product, text)
    for branch in tree.get("branches", []):
        visit(branch)
    for relation in tree.get("relationships", []):
        if relation.get("category") == "installed_on" and relation.get("product_reference") in result:
            result[relation["full_product_name"]["product_id"]] = result[relation["product_reference"]]
    return result


def claims_by_product(status, products, texts):
    """Affected and unaffected versions per product. An affected product without a version stays unreadable,
    and so does one under investigation: the vendor has not cleared it yet."""
    products = {ref: pair for ref, pair in products.items() if all(isinstance(name, str) for name in pair)}
    names = {product: (vendor, product) for vendor, product in products.values()}
    found = {}
    for field, side in (("known_affected", 0), ("first_affected", 0), ("last_affected", 0), ("under_investigation", 0),
                        ("known_not_affected", 1), ("fixed", 1), ("first_fixed", 1)):
        refs = status.get(field)
        for ref in refs if isinstance(refs, list) else ():
            if not isinstance(ref, str) or not ref:
                continue
            pairs, text = [products.get(ref)], texts.get(ref, "")
            if not pairs[0]:
                # A version can appear only as "FortiOS-7.6.8", outside the product tree.
                name, _, text = ref.rpartition("-")
                # An affected product that cannot be placed could be any of them.
                pairs = [names[name]] if name in names else [] if side else list(names.values())
                text = text if name in names else ""
            for pair in pairs:
                if text or not side:
                    found.setdefault(pair, ([], []))[side].append("" if field == "under_investigation" else text)
                if field in ("first_affected", "last_affected"):
                    found[pair][side].append("")      # the versions between the two are affected as well
    return {pair: version_claims.from_expressions(*pair, *sides) for pair, sides in found.items()}


def doubts(name, key, link, claims, fact):
    """A row for products this document leaves in doubt without matching them. It carries versions and nothing else."""
    made = [c for group in claims.values() for c in group if version_claims.UNREADABLE in c[3]]
    return [{**fact(name, key, [], link=link), "versions_only": True, "version_claims": made}] if made else []


def observations(doc, link, name, fact, partial, opts=None):
    tracking = doc["document"]["tracking"]
    published = parse_dt(tracking["initial_release_date"])
    updated = parse_dt(tracking["current_release_date"])
    if not published or not updated:
        raise ValueError("missing CSAF revision dates")
    if doc["document"].get("category")=="csaf_informational_advisory" and not doc.get("vulnerabilities"):
        return []
    products = labels(doc.get("product_tree",{}))
    if "vulnerabilities" not in doc and not products:
        return []  # a title-only placeholder states no issue and no product
    facts, invalid = [], 0
    try:
        texts = version_texts(doc.get("product_tree", {}))
    except (TypeError, KeyError, AttributeError):
        texts = {}      # every affected version is then unreadable, but the flaws are still reported
    for item in doc["vulnerabilities"]:
        try:
            key = item.get("cve")
            if not key:
                continue
            if not CVE_RE.fullmatch(key):
                raise ValueError("invalid CVE")
            if "product_status" not in item:
                facts.append(fact(name,key,[],item.get("title",""),published=published,updated=updated,link=link))
                continue
            status = item["product_status"]
            errors_before = invalid
            claims = claims_by_product(status, products, texts)
            affected, unconfirmed = set(), set()
            other_statuses = ("under_investigation", "known_not_affected", "fixed", "first_fixed")
            for field in ("known_affected", "first_affected", "last_affected", *other_statuses):
                ids = status.get(field, [])
                if not isinstance(ids, list):
                    invalid += 1
                    continue
                for ref in ids:
                    if not isinstance(ref, str) or not ref:
                        invalid += 1
                    elif field in other_statuses:
                        unconfirmed.add(ref)
                    else:
                        affected.add(ref)
            if unconfirmed and not affected and invalid == errors_before:
                # Retract only this document's earlier pairs. Do not turn a
                # negative statement into a product match via the headline.
                row = fact(name,key,[],published=published,updated=updated,link=link)
                facts.append({**row, "retract_document": True})
                facts += doubts(name, key, link, claims, fact)
                continue
            invalid += len(affected-products.keys())
            ratings = {}
            for entry in item.get("scores",[]):
                for ref in entry.get("products",[]):
                    ratings.setdefault(ref,[]).extend(entry[k] for k in ("cvss_v3","cvss_v4") if k in entry)
            emitted = set()
            for pid in sorted(affected & products.keys()):
                pair = products[pid]
                scores = ratings.get(pid)
                if not scores and (opts or {}).get("score_by_name") and pair[1] not in products:
                    scores = ratings.get(pair[1])
                for score in scores or [{}]:
                    identity = (pair,score.get("baseScore"),score.get("baseSeverity"),score.get("vectorString"))
                    if identity in emitted:
                        continue
                    emitted.add(identity)
                    facts.append(fact(name,key,[products[pid]],item.get("title") or doc["document"].get("title",""),
                                      published=published,updated=updated,cvss=score.get("baseScore"),
                                      severity=score.get("baseSeverity"),vector=score.get("vectorString",""),link=link))
                    made = claims.pop(pair, None)      # once per product is enough
                    if made:
                        facts[-1]["version_claims"] = made
            facts += doubts(name, key, link, claims, fact)
        except (ValueError,TypeError,KeyError,AttributeError):
            invalid += 1
    for row in facts:
        row["document_scoped"] = True
    if invalid:
        raise partial(f"CSAF contains {invalid} unreadable issue or product entries",facts)
    return facts


def validate(opts):
    disputes = opts.get("disputed_products", [])
    if not isinstance(disputes, list):
        raise ValueError("disputed_products must be a list")
    for entry in disputes:
        if not isinstance(entry, dict) or not feed_io.https(entry.get("document")):
            raise ValueError("disputed_products needs an HTTPS document URL")
        updated = entry.get("updated")
        if not isinstance(updated, str) or "T" not in updated or not parse_dt(updated):
            raise ValueError("disputed_products needs the exact updated timestamp")
        products = entry.get("products")
        if not isinstance(products, list) or not products or not all(isinstance(p, str) and p.strip() for p in products):
            raise ValueError("disputed_products needs a non-empty list of product names")
        if not isinstance(entry.get("reason", ""), str):
            raise ValueError("disputed_products reason must be text")
    mode = opts.get("index_format","csv")
    if mode not in ("csv","rss","html"):
        raise ValueError("index_format must be csv, rss or html")
    for key in ("lowercase_id","score_by_name"):
        if key in opts and not isinstance(opts[key],bool):
            raise ValueError(f"{key} must be boolean")
    if mode == "csv":
        if any(k in opts for k in ("document_pattern","document_template","lowercase_id","date_format")):
            raise ValueError("CSV uses relative paths, not document_template or date options")
        return
    template = opts.get("document_template")
    if (not feed_io.https(template) or "{id}" not in urlsplit(template).path
            or "{" in urlsplit(template).netloc or re.search("[{}]",template.replace("{id}",""))):
        raise ValueError("document_template requires {id} in a fixed HTTPS path")
    try:
        pattern = re.compile(opts.get("document_pattern"),re.I)
        if "id" not in pattern.groupindex or pattern.search("") or mode=="html" and "date" not in pattern.groupindex:
            raise ValueError
    except (re.error, TypeError, ValueError, OverflowError):
        raise ValueError("document_pattern needs id and, for HTML, date groups") from None
    if "date_format" in opts:
        try:
            fmt = opts["date_format"]
            if mode!="html" or not isinstance(fmt,str) or "%Y" not in fmt:
                raise ValueError
            datetime.strptime(datetime(2026,2,3).strftime(fmt),fmt)
        except (ValueError,re.error):
            raise ValueError("date_format requires an HTML index and a four digit year") from None


def document_url(opts, match):
    token = match and match.group("id")
    if not token or not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,399}", token):
        return None
    return opts["document_template"].replace("{id}", token.lower() if opts.get("lowercase_id") else token)


def advisory_page(opts, document, records):
    """Find a published page that the configured RSS index maps to this exact CSAF document."""
    if not document or opts.get("type") != "csaf" or opts.get("index_format") != "rss":
        return None
    host = urlsplit(opts["url"]).hostname
    for row in records:
        if not row.get("advised_at") or not feed_io.https(row["link"]):
            continue
        page = urlsplit(row["link"])
        if page.hostname != host:
            continue
        # Index patterns can start partway through the publisher's path.
        path = page.path.rstrip("/")
        match = re.search(opts["document_pattern"], path, re.I)
        if match and match.end() == len(path) and document_url(opts, match) == document:
            return row
    return None


def index_entries(index,opts):
    mode = opts.get("index_format","csv")
    if mode=="csv":
        for row in csv.reader(StringIO(index)):
            if len(row)!=2 or not re.fullmatch(r"(?:[\w-]+/)*[\w.-]+\.json",row[0]):
                yield None,None
            else:
                yield urljoin(opts["url"],row[0]),parse_dt(row[1])
        return
    pattern = re.compile(opts["document_pattern"],re.I)
    if mode=="rss":
        matches = ((pattern.search(text),item_date(fields)) for fields,text in rss_items(index))
    else:
        matches = ((m,None) for m in pattern.finditer(index))
    for match,date in matches:
        url = document_url(opts, match)
        if not url:
            yield None,None
            continue
        if mode=="html":
            stamp = match.group("date")
            try:
                date = (datetime.strptime(stamp,opts["date_format"]).replace(tzinfo=timezone.utc)
                        if opts.get("date_format") else feed_date(stamp))
            except (ValueError,TypeError):
                date = None
        yield url,date


def collect(opts, cutoff, timeout, fact, partial):
    index = feed_io.read_feed(opts["url"],timeout).decode("utf-8-sig")
    targets, errors, facts = {}, [], []
    seen = 0
    try:
        for url,date in index_entries(index,opts):
            seen += 1
            if not url or not date:
                errors.append("bad index row or missing document link")
            elif date>=cutoff:
                targets[url] = max(targets.get(url,cutoff),date)
    except (ValueError,csv.Error) as exc:
        errors.append(str(exc))
    if not seen:
        raise ValueError("empty or unrecognized CSAF index")
    for i,url in enumerate(sorted(targets,key=targets.get,reverse=True)):
        if i>=opts["max_pages"]:
            errors.append("CSAF document limit reached")
            break
        if i:
            time.sleep(opts["pause_seconds"])
        try:
            doc = json.loads(feed_io.read_feed(url,timeout))
            facts.extend(observations(doc,url,opts["_name"],fact,partial,opts))
        except partial as exc:
            facts.extend(exc.facts)
            errors.append(str(exc))
        except Exception as exc:
            errors.append(f"{urlsplit(url).path} ({type(exc).__name__})")
    if errors:
        raise partial(f"{len(errors)} CSAF problem(s). {errors[0]}",facts)
    return facts
