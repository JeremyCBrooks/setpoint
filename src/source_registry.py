"""Merge named publisher files into the ordinary source and scheduling configuration."""
from datetime import datetime
import re
from pathlib import Path
from urllib.parse import urlsplit

import feed_io
import project_layout
import html_feed
from advisory_feed import READERS
from config_keys import check_keys

SCHEMA = project_layout.SCHEMAS / "source.schema.json"
NAME = r"[A-Za-z][A-Za-z0-9_-]*"
PATH = r"[\w-]+(?:\.[\w-]+)*"
JSON_FIELDS = {"title","link","date","description","id","ids","next","score","severity"}


def expand(cfg, base, read):
    if "sources_dir" in cfg:
        load_directory(cfg,base,read)
    sources=cfg.get("sources",{})
    if not isinstance(sources,dict):
        raise ValueError("sources must be an object")
    explicit={key:doc["products"] for key,doc in sources.items()
              if isinstance(doc,dict) and "products_from" not in doc and isinstance(doc.get("products"),list)}
    for key,opts in sources.items():
        if not isinstance(opts,dict) or "products_from" not in opts:
            continue
        ref=opts.pop("products_from")
        if not isinstance(ref,str) or ref not in explicit:
            raise ValueError(f"sources.{key}.products_from needs another explicit product mapping")
        local=opts.get("products",[])
        if not isinstance(local,list):
            raise ValueError(f"sources.{key}.products needs a list")
        opts["products"]=explicit[ref] + [item for item in local if item not in explicit[ref]]


def select_products(cfg, catalog, active):
    """Resolve local subscriptions before scheduling, caching or collecting any source."""
    selected = {p["name"] for p in active}
    for name, opts in cfg.get("sources", {}).items():
        if not isinstance(opts,dict) or "for_products" not in opts:
            continue
        targets = opts.pop("for_products")
        if not isinstance(targets,list) or not targets or any(
                not isinstance(n,str) or n not in catalog for n in targets):
            raise ValueError(f"sources.{name}.for_products needs known product names")
        if selected.isdisjoint(targets):
            opts["enabled"] = False
            if isinstance(cfg.get("poll_minutes"),dict):
                cfg["poll_minutes"].pop(name,None)


def load_directory(cfg, base, read):
    directory = cfg["sources_dir"]
    if not isinstance(directory,str) or not directory.strip():
        raise ValueError("sources_dir requires a directory name")
    folder = base / directory
    if not folder.is_dir():
        raise ValueError(f"sources_dir not found: {folder}")
    sources = cfg.setdefault("sources",{})
    polls = cfg.setdefault("poll_minutes",{})
    if not isinstance(sources,dict) or not isinstance(polls,dict):
        raise ValueError("sources and poll_minutes must be objects")
    keys = {key.casefold() for key in sources}
    schema = read(SCHEMA)
    for path in sorted(folder.iterdir()):
        if path.suffix.lower() != ".json":
            continue
        try:
            doc = read(path)
            check_keys(doc, schema, "source")
            name = doc.pop("name",path.stem)
            doc.pop("$schema",None)
            if not isinstance(name,str) or not re.fullmatch(NAME,name) or name.casefold() in keys:
                raise ValueError(f"invalid or duplicate source name {name!r}")
            if doc.get("type") not in schema["properties"]["type"]["enum"]:
                raise ValueError("unsupported publication type")
            if "poll_minutes" in doc:
                if name in polls:
                    raise ValueError(f"duplicate schedule for {name}")
                polls[name] = doc.pop("poll_minutes")
            keys.add(name.casefold())
            doc["_registered"] = True
            sources[name] = doc
        except (ValueError, OSError) as exc:
            raise ValueError(f"{path.name}: {exc}") from exc


def named_pattern(opts, field, required):
    try:
        pattern = re.compile(opts.get(field),re.MULTILINE)
        if pattern.search("") or not required <= pattern.groupindex.keys():
            raise ValueError
        return pattern.groupindex.keys()
    except (ValueError,TypeError,re.error,OverflowError):
        raise ValueError(f"{field} requires a nonempty expression with named groups {sorted(required)}") from None


def validate(opts):
    if opts["type"]=="text":
        html_feed.validate_date_format(opts)
        groups = named_pattern(opts,"record_pattern",{"date","ids","title"})
        if groups - {"date","ids","title","severity","description","score"}:
            raise ValueError("record_pattern contains an unsupported field")
    elif "record_pattern" in opts:
        raise ValueError("record_pattern requires type text")
    if "empty_list" in opts:
        rule = opts["empty_list"]
        try:
            if rule.keys() != {"until","contains"} or not rule["contains"].strip():
                raise ValueError
            # A leap year, so that 02-29 is a date. The form must sort by text.
            if datetime.strptime("2000-"+rule["until"],"%Y-%m-%d").strftime("%m-%d") != rule["until"]:
                raise ValueError
        except (AttributeError, TypeError, ValueError):
            raise ValueError("empty_list needs 'until' as MM-DD and 'contains' with text from the page") from None
    if "article_ids_pattern" in opts:
        named_pattern(opts,"article_ids_pattern",{"ids"})
        if (opts["type"]!="rss" or opts.get("cve_scope")!="explicit" or not opts.get("article_selector")
                or "rss_id_link_pattern" in opts):
            raise ValueError("article_ids_pattern requires RSS, explicit scope and article_selector without rss_id_link_pattern")
    if "rss_id_link_pattern" in opts:
        named_pattern(opts,"rss_id_link_pattern",set())
        if opts["type"]!="rss" or opts.get("cve_scope")!="explicit" or "article_id_pattern" in opts:
            raise ValueError("rss_id_link_pattern requires RSS and explicit scope without article_id_pattern")
    if "article_id_pattern" in opts:
        groups = named_pattern(opts,"article_id_pattern",{"id"})
        template = opts.get("link_template")
        if (opts["type"]!="rss" or not opts.get("article_selector") or not feed_io.https(template)
                or not feed_io.https(opts.get("url")) or urlsplit(template).hostname != urlsplit(opts["url"]).hostname
                or "{year}" in template and "year" not in groups
                or re.search("[{}]",template.replace("{id}","").replace("{year}",""))):
            raise ValueError("article_id_pattern requires RSS, article_selector and a same-origin link_template")
    if "date_from_article" in opts and opts["type"]!="html":
        raise ValueError("date_from_article requires HTML")
    if opts["type"] == "html":
        html_feed.validate(opts)
    if "rss_fields" in opts:
        mapping = opts["rss_fields"]
        if (opts["type"]!="rss" or not isinstance(mapping,dict)
                or mapping.keys()-{"title","id","description","link","date"}
                or any(not isinstance(v,str) or not re.fullmatch(r"[\w.-]+",v) for v in mapping.values())):
            raise ValueError("invalid rss_fields mapping")
    if "link_template" in opts:
        url=opts["link_template"]
        if (not feed_io.https(url) or url.count("{id}")!=1 or "{id}" not in url.partition("://")[2].partition("/")[2]):
            raise ValueError("link_template requires an HTTPS path containing {id}")
    if opts["type"] != "json" and ("items_path" in opts or "json_fields" in opts):
        raise ValueError("items_path and json_fields require type json")
    if "items_path" in opts and (not isinstance(opts["items_path"],str)
                                 or opts["items_path"] and not re.fullmatch(PATH,opts["items_path"])):
        raise ValueError("items_path needs a dotted path or empty string for a root array")
    fields = opts.get("json_fields",{})
    if (not isinstance(fields,dict) or fields.keys()-JSON_FIELDS or
            any(not isinstance(path,str) or not re.fullmatch(PATH,path) for path in fields.values())):
        raise ValueError("invalid json_fields mapping")
    if "link_base" in opts and (opts["type"]!="json" or not feed_io.https(opts["link_base"])):
        raise ValueError("link_base needs a JSON feed and HTTPS URL")
    if "section_suffix" in opts and (opts["type"]!="json" or "link" not in fields or "description" not in fields
            or not isinstance(opts["section_suffix"],str) or not re.fullmatch(r"#[\w-]+",opts["section_suffix"])):
        raise ValueError("section_suffix requires a JSON link and description and one #fragment")
    if opts["type"]=="json":
        html_feed.validate_date_pattern(opts)
    if "title_pattern" in opts:
        try:
            if not isinstance(opts["title_pattern"],str) or re.search(opts["title_pattern"],""):
                raise ValueError
        except (ValueError,re.error,OverflowError):
            raise ValueError("title_pattern needs a nonempty expression") from None
    if "issue_pattern" in opts:
        try:
            pattern = re.compile(opts["issue_pattern"], re.I)
            if "id" not in pattern.groupindex or pattern.search("") or "cve_scope" in opts:
                raise ValueError
        except (TypeError, ValueError, re.error, OverflowError):
            raise ValueError("issue_pattern needs a named id group and replaces cve_scope") from None
    if opts.get("cve_scope","document") not in ("headline","primary","sentence","document","explicit"):
        raise ValueError("invalid cve_scope")
    if (opts["type"]!="text" and opts.get("cve_scope") == "explicit" and "ids" not in fields
            and "ids" not in opts.get("selectors",{}) and not opts.keys() & {"rss_id_link_pattern","article_ids_pattern"}):
        raise ValueError("explicit CVE extraction needs json_fields.ids, selectors.ids, rss_id_link_pattern or article_ids_pattern")
    if "category" in opts and (not isinstance(opts["category"],str) or not re.fullmatch(NAME,opts["category"])):
        raise ValueError("category needs a plain name")
    signals = opts.get("signals",{})
    if not isinstance(signals,dict):
        raise ValueError("signals needs a map of names to patterns")
    for name,pattern in signals.items():
        try:
            if not re.fullmatch(NAME,name) or not isinstance(pattern,str) or re.search(pattern,""):
                raise ValueError
        except (ValueError,re.error):
            raise ValueError(f"invalid signals.{name} pattern") from None
    hosts=opts.get("citation_hosts",[])
    if not isinstance(hosts,list) or not all(isinstance(h,str) and re.fullmatch("[a-z0-9.-]+",h) for h in hosts):
        raise ValueError("citation_hosts needs a list of host names")
    archives=opts.get("archive_urls",[])
    if not isinstance(archives,list) or not all(feed_io.https(u) for u in archives):
        raise ValueError("archive_urls needs a list of HTTPS URLs")
    if not isinstance(opts.get("article_cve_fallback", False), bool):
        raise ValueError("article_cve_fallback must be a boolean")
    if opts.get("article_cve_fallback"):
        if (opts["type"] == "text" or not opts.get("article_selector")
                or not (opts.get("issue_links") or opts.get("id_pattern"))
                or opts.get("cve_scope", "document") not in ("document", "primary")
                or opts.get("date_from_article") or "issue_pattern" in opts or "article_id_pattern" in opts):
            raise ValueError("article_cve_fallback needs article_selector, issue_links or id_pattern, "
                             "and document or primary scope with a dated listing")
    if "article_selector" in opts and (not isinstance(opts["article_selector"],str)
                                       or not re.fullmatch(html_feed.SELECTOR,opts["article_selector"])):
        raise ValueError("invalid article_selector")
    if "max_articles" in opts and (type(opts["max_articles"]) is not int or opts["max_articles"]<1
                                    or "article_selector" not in opts):
        raise ValueError("max_articles needs a positive integer and article_selector")
    for mapping in opts.get("products",[]) if isinstance(opts.get("products"),list) else []:
        if isinstance(mapping,dict) and "version_pattern" in mapping:
            try:
                if re.compile(mapping["version_pattern"]).groups!=1:
                    raise ValueError
            except (TypeError,ValueError,re.error):
                raise ValueError("version_pattern needs one capture group") from None
