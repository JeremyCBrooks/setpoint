"""RSS, Atom and HTML observations shared by the alert runner and benchmarks."""
import io
import json
from urllib.parse import quote, urljoin, urlsplit
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape

from feed_io import https
from html_feed import EmptyList, Listing, formatted_date, html_items
from issue_identity import CVE_RE, link_id


def feed_date(text):
    """Read the date formats advisory feeds use. Returns an aware datetime, or None."""
    text = (text or "").strip()
    try:
        d = parsedate_to_datetime(text)
        if d.year < 100:  # CISA writes two-digit years
            d = d.replace(year=d.year + 2000)
    except (TypeError, ValueError):
        try:
            d = datetime.fromisoformat(text)
        except ValueError:
            d = None
        if d is None:
            for pattern in ("%b %d, %Y","%B %d, %Y","%d %b %Y"):
                try:
                    d = datetime.strptime(text,pattern)
                    break
                except ValueError:
                    continue
            else:
                return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def strip_tags(s):
    s = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", s or "", flags=re.S)
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", unescape(s)))).strip()


def rss_items(data, feed=None):
    """Keep the raw item for embedded references, even before a CVE exists."""
    count = invalid = 0
    pattern = (feed or {}).get("rss_id_link_pattern")
    description = (feed or {}).get("rss_fields",{}).get("description","description")
    stream = io.StringIO(data) if isinstance(data,str) else io.BytesIO(data)
    try:
        events = ET.iterparse(stream,events=("start","end"))
        _, root = next(events)
        if root.tag.split("}")[-1] not in ("feed", "rss", "RDF"):
            raise ValueError("expected an RSS or Atom feed")
        for event, item in events:
            if event != "end" or item.tag.split("}")[-1] not in ("item", "entry"):
                continue
            fields = {}
            body = ""
            for child in item:
                key = child.tag.split("}")[-1]
                if key == "link" and child.get("rel","alternate") != "alternate":
                    continue
                value = child.get("href") or " ".join(child.itertext())
                fields[key] = strip_tags(value)
                if key == description:
                    body = value
            for key,tag in (feed or {}).get("rss_fields",{}).items():
                fields[key]=fields.get(tag,"")
            count += 1
            if pattern:
                links = Listing({"item":"a","link":"a"})
                links.feed(body)
                links.close()
                if links.invalid or links.stack:
                    invalid += 1
                    continue
                fields["ids"] = " ".join(url for row in links.rows if (url := row.get("link"))
                                         and https(url) and re.fullmatch(pattern,url,re.I))
            yield fields, ET.tostring(item, encoding="unicode")
            item.clear()
    except (ET.ParseError, LookupError, RecursionError, StopIteration) as exc:
        raise ValueError(f"invalid advisory XML: {exc}") from exc
    if invalid:
        raise ValueError(f"{invalid} item(s) with malformed advisory links")
    if not count:
        raise EmptyList("advisory feed contains no items")


def at_path(obj, path):
    """Object keys only, never expressions or code."""
    if path:
        for key in path.split("."):
            if not isinstance(obj,dict) or key not in obj:
                return None
            obj = obj[key]
    return obj


def json_items(data, feed):
    doc = json.loads(data)
    mapping = {"title":"title", "link":"url", "date":"date_published",
               "id":"id", "description":"content_text", **feed.get("json_fields",{})}
    items = at_path(doc, feed.get("items_path","items"))
    if not isinstance(items,list) or not items:
        raise ValueError("JSON listing has no items at items_path")
    invalid = 0
    sections = {}
    suffix = feed.get("section_suffix")
    if suffix:
        for item in items:
            if isinstance(item,dict):
                url = at_path(item,mapping["link"])
                text = at_path(item,mapping["description"])
                if isinstance(url,str) and url.endswith(suffix) and isinstance(text,str):
                    sections[url[:-len(suffix)]]=text
    for item in items:
        fields = {}
        if not isinstance(item,dict):
            invalid += 1
            continue
        if feed.get("title_pattern"):
            title = at_path(item,mapping["title"])
            if isinstance(title,str) and not re.search(feed["title_pattern"],title,re.I):
                continue
        for key,path in mapping.items():
            if key=="next":
                continue
            val = at_path(item,path)
            if val is None:
                continue
            if key=="score" and type(val) in (int,float):
                val=str(val)
            if key=="date" and feed.get("date_pattern") and isinstance(val,str):
                dates = list(re.finditer(feed["date_pattern"],val))
                if len(dates)!=1:
                    break
                val=dates[0].group()
            if key in ("description","ids") and isinstance(val,list) and all(isinstance(x,str) for x in val):
                val=" ".join(val)
            if key=="id" and type(val) is int:
                val=str(val)
            if not isinstance(val,str):
                break
            fields[key]=val.strip()
        else:
            if "description" not in feed.get("json_fields",{}):
                fields["description"]=" ".join(dict.fromkeys(strip_tags(item[k]) for k in
                    ("summary","content_text","content_html") if isinstance(item.get(k),str)))
            if fields.get("link") in sections:
                fields["description"] = fields.get("description","")+" "+sections[fields["link"]]
            if fields.get("link"):
                try:
                    fields["link"]=urljoin(feed.get("link_base",feed["url"]),fields["link"])
                except ValueError:
                    invalid+=1
                    continue
                if not https(fields["link"]):
                    invalid+=1
                    continue
            if (fields.get("title") or fields.get("description") or fields.get("ids")) and item_date(fields):
                if any(key in mapping and not fields.get(key) for key in ("score","severity")):
                    invalid += 1
                reference = item.get("external_url","")
                yield fields," ".join(fields.values()) + (" " + reference if https(reference) else "")
                continue
        invalid+=1
    if invalid:
        raise ValueError(f"{invalid} malformed JSON item(s), check json_fields and dates")


def text_items(data, feed):
    """Named groups describe a single dated record in a plain text bulletin."""
    text = data.decode("utf-8-sig") if isinstance(data,bytes) else data
    found = invalid = 0
    for match in re.finditer(feed["record_pattern"],text,re.MULTILINE):
        found += 1
        fields = {k:v.strip() for k,v in match.groupdict("").items()}
        if "date_format" in feed:
            try:
                fields["date"] = formatted_date(fields["date"],feed)
            except (ValueError,OverflowError):
                invalid += 1
                continue
        if not (fields["title"] and CVE_RE.fullmatch(fields["ids"]) and item_date(fields)):
            invalid += 1
            continue
        fields.update(link=feed["url"],id=fields["ids"])
        yield fields,fields["ids"]
    if not found or invalid:
        raise ValueError(f"record_pattern matched {found} records, {invalid} malformed")


def indexed_articles(data, feed):
    """Resolve each named post separately. Commit summaries can refer to several unrelated issues."""
    invalid = 0
    for fields,_ in rss_items(data,feed):
        title = fields.get("title","")
        if feed.get("title_pattern") and not re.search(feed["title_pattern"],title,re.I):
            continue
        found = False
        for m in re.finditer(feed["article_id_pattern"],title):
            found = True
            key = m["id"] or ""
            year = m.groupdict().get("year") or ""
            if (not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,399}",key) or
                    "{year}" in feed["link_template"] and not re.fullmatch(r"[0-9]{4}",year)):
                invalid += 1
                continue
            link = feed["link_template"].replace("{id}",key).replace("{year}",year)
            stamp = item_date(fields)
            if not stamp:
                invalid += 1
                continue
            yield {"title":key,"link":link,"date":stamp.isoformat()},key
        if not found:
            invalid += 1
    if invalid:
        raise ValueError(f"{invalid} invalid or missing article_id_pattern entries")


READERS = {"rss":rss_items, "html":html_items, "json":json_items, "text":text_items}


def expected_empty(data, feed, now):
    """Some publishers start an empty list every January. Accept one only early in the year, on a page that
    proves to be the list, and only when none of the publisher's IDs is on it."""
    rule = feed.get("empty_list")
    if not rule or now.strftime("%m-%d") > rule["until"]:
        return False
    text = data.decode("utf-8-sig") if isinstance(data, bytes) else data
    return rule["contains"] in text and not ("id_pattern" in feed and re.search(feed["id_pattern"], text, re.I))


def item_date(fields):
    return next((d for k in ("pubDate", "published", "updated", "date")
                 if (d := feed_date(fields.get(k)))), None)


UPDATE_DATE = re.compile(r"([A-Z][a-z]{2} \d{1,2}, \d{4}) :")


def update_dates(body):
    """Associate dated change sentences with the IDs explicitly named in them."""
    earliest, named = None, {}
    parts = UPDATE_DATE.split(body)
    for stamp, text in zip(parts[1::2], parts[2::2]):
        date = feed_date(stamp)
        if date:
            earliest = min(earliest or date, date)
            sentence = re.split(r"(?<=[.!?])\s+", text.strip(), maxsplit=1)[0]
            for raw in CVE_RE.findall(sentence):
                vid = raw.upper()
                named[vid] = min(named.get(vid, date), date)
    return earliest, named


def cve_sentences(description):
    for part in re.split(r"(?<=[.!?])\s+|[;\n]+", description):
        yield part, {v.upper() for v in CVE_RE.findall(part)}


def issue_description(description, identifier):
    """Keep per-issue measurements local when a release has separate CVE sentences."""
    if not CVE_RE.fullmatch(identifier):
        return description
    ids = {v.upper() for v in CVE_RE.findall(description)}
    if len(ids | {identifier}) == 1:
        return description
    return " ".join(part for part, ids in cve_sentences(description) if identifier in ids)


def advisory_entries(data, feed, cutoff, strict=False, details=False, article=None):
    """A shared identity, date and cutoff policy for all bulletin formats."""
    undated = unmatched = missing_ids = 0
    fallback = feed.get("article_cve_fallback", False)
    reader = READERS[feed.get("type","rss")]
    if feed.get("article_id_pattern"):
        items = indexed_articles(data,feed)
    elif feed.get("date_from_article"):
        def changed_since(fields):
            stamp = item_date(fields)
            return stamp >= cutoff if stamp else None
        items = html_items(data,feed,article,changed_since)
        article = None
    else:
        items = reader(data,feed)
    for fields, references in items:
        title = fields.get("title", "")
        if not feed.get("article_id_pattern") and feed.get("title_pattern") and not re.search(feed["title_pattern"], title, re.I):
            continue
        if "link_template" in feed and fields.get("id"):
            fields["link"] = feed["link_template"].replace("{id}",quote(fields["id"],safe=""))
        if feed.get("https_links") and fields.get("link","").startswith("http://") and feed.get("url","").startswith("https://"):
            candidate = "https://" + fields["link"][7:]
            if candidate.split("/",3)[2] == feed["url"].split("/",3)[2]:
                fields["link"] = candidate
        if feed.get("article_trailing_slash") and https(fields.get("link")):
            url = urlsplit(fields["link"])
            if not url.path.endswith("/"):
                fields["link"] = url._replace(path=url.path+"/").geturl()
        when = item_date(fields)
        if feed.get("article_ids_pattern"):
            if not when:
                undated += 1
                continue
            if when < cutoff:
                continue
            fields["ids"] = ""
            if article is None:
                raise ValueError("article_ids_pattern requires an article reader")
        if article and not fallback and when and when >= cutoff:
            extra = article(fields.get("link",""))
            if extra is None:  # this detail was already collected earlier in this scan
                continue
            if extra:
                fields["description"] = (fields.get("description","")+" "+extra).strip()
                references += " " + extra
                if feed.get("article_ids_pattern"):
                    sections = list(re.finditer(feed["article_ids_pattern"],extra,re.I))
                    fields["ids"] = (sections[0]["ids"] or "") if len(sections)==1 else ""
                    if not CVE_RE.search(fields["ids"]):
                        missing_ids += 1
                        continue
        body = " ".join(v for k, v in fields.items() if k != "title")
        primary = title + " " + fields.get("link","")
        scope = feed.get("cve_scope")
        earliest, named = update_dates(body) if feed.get("first_update_date_in_text") else (None, {})
        abstract = fields.get("description") or fields.get("summary") or ""
        if feed.get("issue_pattern"):
            if when and when < cutoff:
                continue
            found = False
            for match in re.finditer(feed["issue_pattern"], abstract, re.I):
                vid = match.group("id") or ""
                if not CVE_RE.fullmatch(vid):
                    unmatched += 1
                    continue
                found = True
                if not when:
                    undated += 1
                    break
                text = match.group()
                entry = (when, title, text[:400], vid.upper(), fields.get("link",""))
                level = match.groupdict().get("severity")
                yield (*entry, None, text, text, level) if details else entry
            if not found and CVE_RE.search(abstract):
                unmatched += 1
            continue
        if scope == "sentence":
            # A report can cover unrelated incidents. Never borrow its title or URL as evidence.
            for part, mentions in cve_sentences(abstract):
                if len(mentions) != 1:
                    continue
                if not when:
                    undated += 1
                    break
                if when >= cutoff:
                    entry = (when, title, part[:400], next(iter(mentions)), fields.get("link", ""))
                    yield (*entry, None, part, part, None) if details else entry
            continue
        if scope == "headline" or (scope == "primary" and CVE_RE.search(primary)):
            references = primary
        elif scope == "primary" and named and CVE_RE.search(abstract):
            # Expanded articles also cite earlier, separate incidents.
            references = abstract + " " + " ".join(named)
        elif scope == "explicit":
            references = fields.get("ids","")
        ids = sorted({s.upper() for s in CVE_RE.findall(references)})
        alias = None
        if details and feed.get("id_pattern"):
            for key in ("guid","id","link"):
                match = re.search(feed["id_pattern"], fields.get(key,""), re.I)
                if match:
                    alias = match.group().upper()
                    break
        if not ids and not alias and details and feed.get("issue_links"):
            alias = link_id(fields.get("link", ""), feed["url"])
        if not ids and alias and fallback and article and when and when >= cutoff:
            # The selected article region supplies identity only. Its other text
            # must not change the feed's product, severity or advisory signals.
            extra = article(fields.get("link", ""))
            if extra is None:  # already collected in this bounded scan
                continue
            candidates = {v.upper() for v in CVE_RE.findall(extra)}
            if len(candidates) == 1:
                ids = list(candidates)
        if not ids and alias:
            ids = [alias]
        if not ids:
            continue
        if not when:
            undated += 1
            continue
        posted = when
        description = fields.get("description") or fields.get("summary") or fields.get("content") or fields.get("encoded","")
        for cve in ids:
            first = named.get(cve) if scope == "primary" and len(ids) > 1 and named else earliest
            when = min(posted, first) if first else posted
            if when < cutoff:
                continue
            near = body[:400] if len(ids) == 1 else " ".join(
                body[m.start():m.end() + 110] for m in re.finditer(re.escape(cve), body, re.I))
            entry = (when, title, near, cve, fields.get("link", ""))
            if details:
                # A multi-CVE bulletin is a reference, never an alias for a single flaw.
                summary = issue_description(description, cve) if scope == "primary" else description
                if scope == "primary" and summary != description:
                    entry = (when, title, summary[:400], cve, fields.get("link", ""))
                # A release-wide score cannot be assigned to each item in a list.
                score_text = fields.get("score",description)
                if "score" in fields and len(ids)!=1:
                    score_text = ""
                elif len(set(ids) | set(v.upper() for v in CVE_RE.findall(description))) > 1:
                    score_text = " ".join(part for part, mentions in cve_sentences(description)
                                          if mentions == {cve})
                labelled = (feed.get("type")=="text" or feed.get("selectors",{}).get("severity")
                            or feed.get("json_fields",{}).get("severity"))
                level = fields.get("severity") if labelled and len(ids)==1 else None
                yield (*entry, alias if len(ids) == 1 else None, summary, score_text, level)
            else:
                yield entry
    if missing_ids and strict:
        raise ValueError(f"{missing_ids} article(s) without readable article_ids_pattern identifiers")
    if unmatched and strict:
        raise ValueError(f"{unmatched} bulletin(s) with unreadable issue_pattern entries")
    if undated and strict:
        raise ValueError(f"{undated} advisory item(s) lacked a readable date")
