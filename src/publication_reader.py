"""Bounded publication and archive reads. Only configured parents may supply detail links."""
import json
from urllib.parse import urljoin, urlsplit

from advisory_feed import at_path
import feed_io
from issue_identity import digest
from html_feed import article_text


def same_origin(origin, link):
    if not link:
        raise ValueError("missing publication link")
    url = urljoin(origin, link)
    if not feed_io.https(url) or urlsplit(origin).hostname != urlsplit(url).hostname:
        raise ValueError("refused link outside configured origin")
    return url


def collect(opts, cutoff, timeout, parse, partial, read=None):
    read = read or feed_io.read_feed
    rows, errors, seen, articles = [], [], set(), {}
    limit = opts.get("max_pages",1)
    # Resume a bounded scan by link, even when the publisher reorders the listing.
    progress = opts.get("_coverage", {}).setdefault(opts["_name"], {}) if "article_selector" in opts else {}
    completed = set(progress.get("detail_done", []))
    deferred = set()
    if progress.pop("detail_failed", False):
        errors.append("detail: earlier reads failed during this scan")

    def article(link):
        try:
            url = same_origin(page,link)
            if url in articles:
                return articles[url]
            key = digest(url)
            if key in completed:
                return None
            if len(articles) >= opts.get("max_articles",5):
                deferred.add(key)
                raise ValueError("article limit reached")
            articles[url] = ""
            articles[url] = article_text(read(url,timeout),opts["article_selector"])
            return articles[url]
        except Exception as exc:
            errors.append(f"detail: {exc}")
            return ""

    for root in [opts["url"], *opts.get("archive_urls",[])]:
        page = root
        for index in range(limit):
            if page in seen:
                errors.append("repeated page or pagination cycle")
                break
            seen.add(page)
            try:
                data = read(page,timeout)
                try:
                    rows.extend(parse(opts["_name"],{**opts,"url":page},data,cutoff,
                                      article=article if "article_selector" in opts else None))
                except partial as exc:
                    rows.extend(exc.facts)
                    errors.append(str(exc))
                if opts["type"]!="json":
                    break
                path = opts.get("json_fields",{}).get("next","next_url")
                next_page = at_path(json.loads(data),path)
                if not next_page:
                    break
                if index+1==limit:
                    errors.append("page limit reached")
                    break
                page = same_origin(root,next_page)
            except Exception as exc:
                errors.append(f"page {index+1}: {exc}")
                break
    if completed:
        # This batch is a continuation, even when it completes the scan.
        rows = [{**r, "_partial": True} for r in rows]
    if deferred:
        # Rotate unsuccessful attempts too. A broken first detail must not starve
        # later links. Retry failed details on the next sweep.
        progress["detail_done"] = sorted(completed | {digest(url) for url in articles})
        progress["detail_failed"] = any(message != "detail: article limit reached" for message in errors)
    else:
        progress.pop("detail_done", None)
    if errors:
        message = ", ".join(dict.fromkeys(errors))
        if rows:
            raise partial(message,rows)
        raise ValueError(message)
    return rows
