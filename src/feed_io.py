"""Bounded reads of explicitly configured HTTPS endpoints."""
import re
from urllib import error, parse, request


def https(url):
    if not isinstance(url, str) or re.search(r"[\s\\\x00-\x1f\x7f]", url):
        return False
    try:
        parts = parse.urlsplit(url)
        return bool(parts.scheme == "https" and parts.hostname and parts.username is None
                    and parts.port in (None, 443))
    except ValueError:
        return False


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_feed(url, timeout, *, bearer=None, limit=8*1024*1024, same_host_redirect=False,
              headers=None, response_headers=None):
    if not https(url):
        raise ValueError("invalid HTTPS endpoint")
    req = request.Request(url, headers={"User-Agent":"setpoint/2.0", **(headers or {})})
    if bearer:
        req.add_unredirected_header("Authorization","Bearer "+bearer)
    try:
        response = request.build_opener(NoRedirect).open(req,timeout=timeout)
    except error.HTTPError as exc:
        with exc:
            location = (exc.headers or {}).get("Location")
            if not same_host_redirect or bearer or exc.code not in (301,302,303,307,308) or not location:
                raise
            target = parse.urljoin(url, location)
            if not https(target) or parse.urlsplit(target).hostname != parse.urlsplit(url).hostname:
                raise
            return read_feed(target, timeout, limit=limit, headers=headers, response_headers=response_headers)
    with response:
        body = response.read(limit + 1)
        if len(body) > limit:
            raise ValueError(f"feed exceeds {limit//1048576} MiB")
        if response_headers is not None:
            response_headers["Link"] = response.headers.get("Link", "")
        return body
