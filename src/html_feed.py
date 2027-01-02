"""Extract dated, linked bulletins from static listing pages. Never follow article links."""
from datetime import datetime, timezone
from html.parser import HTMLParser
import re
from urllib.parse import urljoin

from feed_io import https

SELECTOR = r"(?:[A-Za-z][\w-]*(?:[.#][\w-]+|\[[\w-]+=[\w -]+\])?|[.#][\w-]+)"
REQUIRED = {"item", "title", "link", "date"}
VOID = set("area base br col embed hr img input link meta param source track wbr".split())
IGNORE = {"style", "script", "template"}
BLOCKS = set("address article aside blockquote dd div dl dt figure figcaption footer h1 h2 h3 h4 h5 h6 "
             "header hr li main nav ol p pre section table td th tr ul".split())


class EmptyList(ValueError):
    """A page that could be read but lists nothing."""


def validate_date_pattern(opts):
    if "date_pattern" in opts:
        pattern = opts["date_pattern"]
        try:
            if not isinstance(pattern,str) or not pattern.strip() or re.compile(pattern).search(""):
                raise ValueError("date_pattern needs a nonempty date expression")
        except (re.error, OverflowError) as exc:
            raise ValueError(f"invalid date_pattern: {exc}") from None


def validate(opts):
    selectors = opts.get("selectors")
    detail_date = opts.get("date_from_article",False)
    if not isinstance(detail_date,bool) or detail_date and not (opts.get("article_selector") and opts.get("date_pattern")):
        raise ValueError("date_from_article requires article_selector and date_pattern")
    required = REQUIRED - {"date"} if detail_date else REQUIRED
    if (not isinstance(selectors, dict) or not required <= selectors.keys()
            or selectors.keys() - REQUIRED - {"description","score","ids","severity"}):
        raise ValueError("selectors needs item, title, link, date unless using date_from_article, and optionally description, score, severity or ids")
    for field, value in selectors.items():
        if not isinstance(value,str) or not re.fullmatch(SELECTOR,value):
            raise ValueError(f"selectors.{field} needs a tag, .class, #id, tag.class, tag#id or tag[attr=value]")
    validate_date_pattern(opts)
    validate_date_format(opts)


def validate_date_format(opts):
    if "date_format" in opts:
        fmt = opts["date_format"]
        try:
            sample = datetime(2024, 1, 20, tzinfo=timezone.utc)
            if not isinstance(fmt,str) or "%Y" not in fmt:
                raise ValueError
            datetime.strptime(sample.strftime(fmt),fmt)
        except (ValueError, re.error, OverflowError):
            raise ValueError("date_format needs a valid strptime format including %Y") from None
    zones = opts.get("date_zones",{})
    if not isinstance(zones,dict) or any(
            not re.fullmatch("[A-Za-z]+",key) or not isinstance(val,str)
            or not re.fullmatch(r"[+-](?:[01]\d|2[0-3])[0-5]\d",val) for key,val in zones.items()):
        raise ValueError("date_zones must map zone names to numeric offsets such as +0100")
    if zones and "%z" not in opts.get("date_format",""):
        raise ValueError("date_zones requires %z in date_format")


def formatted_date(text, opts):
    prefix, _, suffix = text.rpartition(" ")
    if suffix in opts.get("date_zones",{}):
        text = prefix + " " + opts["date_zones"][suffix]
    stamp = datetime.strptime(text, opts["date_format"])
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).isoformat()


def matches(selector, tag, attrs):
    if "[" in selector:
        name, field = selector[:-1].split("[",1)
        key, value = field.split("=",1)
        return name.lower()==tag and attrs.get(key.lower())==value
    name, sep, value = re.match(r"([^.#]*)([.#]?)(.*)",selector).groups()
    if name and name.lower() != tag:
        return False
    if sep == ".":
        return value in (attrs.get("class") or "").split()
    return not sep or attrs.get("id") == value


class Listing(HTMLParser):
    """Capture the first match for each selector, scoped to the current item."""
    def __init__(self, selectors):
        super().__init__()
        self.selectors = selectors
        self.stack = []
        self.rows = []
        self.invalid = 0
        self.ignored = None

    def handle_starttag(self, tag, attrs):
        if self.ignored:
            return
        if tag in IGNORE:
            self.ignored = tag
            return
        attrs = dict(attrs)
        if matches(self.selectors["item"],tag,attrs):
            if self.stack:
                self.invalid += 1
            self.stack = []
            self.values, self.active = {}, {}
            self.cells = set()
        elif not self.stack:
            return
        if tag in ("td","th") and self.stack == ["tr"]:
            self.cells.add(tag)
        # Preserve visual boundaries without splitting IDs across inline markup.
        if tag in BLOCKS:
            self.handle_data(" ")
        for field, selector in self.selectors.items():
            if field == "item" or field in self.values or not matches(selector,tag,attrs):
                continue
            attr = {"link":"href","date":"datetime"}.get(field)
            if attr and attrs.get(attr):
                self.values[field] = [attrs[attr].strip()]
            elif field != "link" or tag == "loc":
                self.values[field] = []
                self.active[field] = len(self.stack)
        if tag not in VOID:
            self.stack.append(tag)
        elif tag == "br":
            self.handle_data(" ")

    def handle_data(self, data):
        if self.stack and not self.ignored:
            for field in self.active:
                self.values[field].append(data)

    def handle_endtag(self, tag):
        if self.ignored:
            if tag == self.ignored:
                self.ignored = None
            return
        if tag not in self.stack:
            return
        if tag in BLOCKS:
            self.handle_data(" ")
        while self.stack.pop() != tag:
            pass
        self.active = {k:v for k,v in self.active.items() if v < len(self.stack)}
        if not self.stack and self.cells != {"th"}:
            self.rows.append({k:" ".join("".join(v).split()) for k,v in self.values.items()})


def article_text(data, selector):
    """Use the listing parser to scope body text and ignore unrelated page regions."""
    parser = Listing({"item":selector,"description":selector})
    parser.feed(data.decode("utf-8-sig") if isinstance(data,bytes) else data)
    parser.close()
    if parser.invalid or parser.stack or len(parser.rows)!=1 or not parser.rows[0].get("description"):
        raise ValueError("article_selector needs one complete nonempty match")
    return parser.rows[0]["description"]


def html_items(data, opts, article=None, changed_since=None):
    parser = Listing(opts["selectors"])
    parser.feed(data.decode("utf-8-sig") if isinstance(data,bytes) else data)
    parser.close()
    invalid = parser.invalid + bool(parser.stack)
    missing_description = 0
    for fields in parser.rows:
        if "title" not in fields:
            invalid += 1
            continue
        if opts.get("title_pattern") and not re.search(opts["title_pattern"],fields["title"],re.I):
            continue
        try:
            if not fields.get("link") or not fields.get("title"):
                raise ValueError
            link = urljoin(opts["url"],fields["link"])
            if not https(link):
                raise ValueError
            fields["link"] = link
            if opts.get("date_from_article"):
                # A sitemap lastmod can save a detail fetch. It never dates the warning.
                if changed_since and "date" in opts["selectors"]:
                    recent = changed_since(fields)
                    if recent is False:
                        continue
                    if recent is None:
                        invalid += 1
                if not article:
                    raise ValueError
                text = article(link)
                if text is None:
                    continue
                fields["description"] = text
                fields["date"] = text
            if not fields.get("date"):
                raise ValueError
            if "date_pattern" in opts:
                matches = list(re.finditer(opts["date_pattern"], fields["date"]))
                if len(matches) != 1 or not matches[0].group():
                    raise ValueError
                fields["date"] = matches[0].group()
            if "date_format" in opts:
                fields["date"] = formatted_date(fields["date"],opts)
        except (ValueError,OverflowError):
            invalid += 1
            continue
        if (opts["selectors"].keys() & {"score","ids","severity"}) - fields.keys():
            invalid += 1
        if "description" in opts["selectors"] and "description" not in fields:
            missing_description += 1
        yield fields, " ".join(fields.values())
    problems = []
    if invalid:
        problems.append(f"{invalid} malformed HTML item(s), check selectors, links and dates")
    if missing_description:
        problems.append(f"{missing_description} item(s) missing configured description")
    if problems:
        raise ValueError(", ".join(problems))
    if not parser.rows:
        raise EmptyList("HTML listing contains no items matching selectors.item")
