"""Bounded reads of explicitly configured HTTPS endpoints.

Every read asks for gzip transfer. Inside a session, reads also reuse one connection per host and,
when the session has a folder, revalidate a stored copy instead of downloading an unchanged response.
A caller always receives the same bytes a full download would have returned.
"""
import contextlib
import hashlib
import http.client
import json
import os
import re
import threading
import time
import zlib
from contextvars import ContextVar
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib import error, parse, request

AGENT = "setpoint/2.0"
COPY_SECONDS = 86400            # a stored copy is trusted for a day, then downloaded in full again
COPY_BYTES = 256 * 1024 * 1024  # the folder's size after a session ends
SETTLED_SECONDS = 60            # a Last-Modified date this far behind the response can identify a version

_session = ContextVar("feed_session", default=None)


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


class Reuse(request.HTTPSHandler):
    """Send through an idle connection to the same host when the session holds one."""
    def __init__(self, session):
        super().__init__()
        self.session = session

    def do_open(self, http_class, req, **options):
        if req._tunnel_host or req.data is not None or not req.host:
            return super().do_open(http_class, req, **options)      # proxies keep the standard path
        headers = dict(req.unredirected_hdrs)
        headers.update(req.headers)
        headers = {name.title(): value for name, value in headers.items()}

        def exchange(conn):
            try:
                try:
                    conn.request(req.get_method(), req.selector, headers=headers)
                except OSError as exc:
                    raise error.URLError(exc)
                return conn.getresponse()
            except BaseException:
                conn.close()
                raise

        response, conn = None, self.session.take(req.host)
        if conn:
            conn.timeout = req.timeout
            if conn.sock:
                conn.sock.settimeout(req.timeout)
            try:
                response = exchange(conn)
            except (OSError, http.client.HTTPException) as exc:
                # The server may have dropped an idle connection. Ask once more on a new one.
                if isinstance(getattr(exc, "reason", exc), TimeoutError):
                    raise
        if response is None:
            conn = http_class(req.host, timeout=req.timeout, **options)
            response = exchange(conn)
        response.url = req.get_full_url()
        response.msg = response.reason
        response.lease = (self.session, req.host, conn)
        return response


def settle(response, clean):
    """Close a response. Its connection is kept only when the whole body was read."""
    lease = getattr(response, "lease", None)
    response.close()
    if lease:
        session, host, conn = lease
        response.lease = None
        if clean and conn.sock:
            session.give(host, conn)
        else:
            conn.close()


def no_store(headers):
    return any(part.strip().lower() == "no-store"
               for name, value in headers.items() if name.lower() == "cache-control"
               for part in value.split(","))


def valid_etag(value):
    # A bare '*' tests existence, never the version of a cached response.
    return isinstance(value, str) and re.fullmatch(r'(?:W/)?"[\x21\x23-\x7e\x80-\xff]*"', value) is not None


def valid_conditional_headers(ask):
    if not isinstance(ask, dict) or not ask or ask.keys() - {"If-None-Match", "If-Modified-Since"}:
        return False
    if "If-None-Match" in ask and not valid_etag(ask["If-None-Match"]):
        return False
    if "If-Modified-Since" in ask:
        date = ask["If-Modified-Since"]
        if not isinstance(date, str) or not date.isascii() or not date.isprintable():
            return False
        parsedate_to_datetime(date)  # Invalid dates raise ValueError, just like malformed cache JSON.
    return True


class Copies:
    """Responses kept beside their validators, one file per request. Failures here never fail a read."""
    def __init__(self, folder, now, budget):
        self.folder, self.now, self.budget = Path(folder), now, budget

    def path(self, url, headers):
        # The name is a digest, so a signed address is never written out.
        asked = sorted((name.lower(), value) for name, value in headers.items())
        return self.folder / (hashlib.sha256(json.dumps([url, asked]).encode()).hexdigest() + ".http")

    def find(self, path):
        """The stored description of a response, while it is recent enough to rely on."""
        try:
            with open(path, "rb") as stream:
                note = json.loads(stream.readline(65536))
            age = self.now() - note["stored"]
            if not 0 <= age < COPY_SECONDS or not valid_conditional_headers(note["ask"]):
                return None
            return note if isinstance(note["link"], str) else None
        except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
            return None

    def body(self, path, note):
        try:
            with open(path, "rb") as stream:
                stream.readline(65536)
                body = stream.read()
        except OSError:
            return None
        return body if hashlib.sha256(body).hexdigest() == note.get("sha256") else None

    def keep(self, path, headers, body):
        if no_store(headers):
            return self.drop(path)
        ask = {}
        if valid_etag(headers.get("ETag")):
            ask["If-None-Match"] = headers["ETag"]
        modified = headers.get("Last-Modified")
        try:
            served = parsedate_to_datetime(headers["Date"]) if headers.get("Date") else datetime.fromtimestamp(self.now(), timezone.utc)
            changed = parsedate_to_datetime(modified) if modified else None
            if changed and (served - changed).total_seconds() >= SETTLED_SECONDS:
                ask["If-Modified-Since"] = modified
        except (ValueError, TypeError, OverflowError, OSError):
            pass
        if not ask:
            return self.drop(path)
        note = {"stored": self.now(), "ask": ask, "link": headers.get("Link") or "",
                "sha256": hashlib.sha256(body).hexdigest()}
        self.write(path, note, body)

    def write(self, path, note, body):
        draft = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            draft.write_bytes(json.dumps(note).encode() + b"\n" + body)
            os.replace(draft, path)
        except OSError:
            with contextlib.suppress(OSError):
                draft.unlink()

    def drop(self, path):
        with contextlib.suppress(OSError):
            path.unlink()

    def prune(self):
        """Remove copies too old to use, then the oldest ones beyond the size budget. Only our own files.

        Runs when the session ends, so an unfinished draft belongs to no one.
        """
        kept = []
        try:
            entries = [p for p in self.folder.iterdir()
                       if re.fullmatch(r"[0-9a-f]{64}\.http(?:\.[0-9]+\.[0-9]+\.tmp)?", p.name)]
        except OSError:
            return
        for path in entries:
            note = self.find(path) if path.suffix == ".http" else None
            try:
                kept.append((note["stored"], path.stat().st_size, path)) if note else path.unlink()
            except OSError:
                continue
        total = sum(size for _, size, _ in kept)
        for _, size, path in sorted(kept, key=lambda entry: entry[0]):
            if total <= self.budget:
                break
            self.drop(path)
            total -= size


def valid_cache_folder(name):
    """Check path syntax without creating or probing the configured directory."""
    return (isinstance(name, str) and bool(name.strip()) and "\x00" not in name
            and (os.name != "nt" or not os.path.isreserved(name)))


class Session:
    def __init__(self, cache_dir=None, now=time.time, budget=COPY_BYTES):
        self.copies = None
        if cache_dir and valid_cache_folder(os.fspath(cache_dir)):
            self.copies = Copies(cache_dir, now, budget)
        self.handler = Reuse(self)
        self.idle, self.lock = {}, threading.Lock()

    def take(self, host):
        with self.lock:
            waiting = self.idle.get(host)
            return waiting.pop() if waiting else None

    def give(self, host, conn):
        with self.lock:
            self.idle.setdefault(host, []).append(conn)

    def close(self):
        with self.lock:
            idle, self.idle = self.idle, {}
        for conns in idle.values():
            for conn in conns:
                conn.close()
        if self.copies:
            self.copies.prune()


@contextlib.contextmanager
def session(cache_dir=None, **options):
    """Reads made inside share connections. With cache_dir they also store and revalidate responses.

    Worker threads take part when they run in a copy of the caller's context.
    """
    current = Session(cache_dir, **options)
    token = _session.set(current)
    try:
        yield current
    finally:
        _session.reset(token)
        current.close()


def unpack(data, limit):
    """Decode gzip members without ever producing more than the limit allows."""
    out = b""
    try:
        while data:
            member = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out += member.decompress(data, limit + 1 - len(out))
            if len(out) > limit:
                return out
            if not member.eof:
                raise ValueError("incomplete compressed feed")
            data = member.unused_data
    except zlib.error:
        raise ValueError("invalid compressed feed") from None
    return out


def read_feed(url, timeout, *, bearer=None, limit=8*1024*1024, same_host_redirect=False,
              headers=None, response_headers=None, verbatim=False):
    """verbatim returns the bytes as served for a file that is itself an archive: no transfer encoding
    is requested and nothing is stored."""
    if not https(url):
        raise ValueError("invalid HTTPS endpoint")
    current = _session.get()
    copies = current.copies if current and not bearer and not verbatim else None
    path = copies.path(url, headers or {}) if copies else None
    note = copies.find(path) if copies else None
    return _read(url, timeout, bearer, limit, same_host_redirect, headers, response_headers, verbatim,
                 current, copies, path, note)


def _read(url, timeout, bearer, limit, same_host_redirect, headers, response_headers, verbatim,
          current, copies, path, note):
    send = {"User-Agent": AGENT, **({} if verbatim else {"Accept-Encoding": "gzip"}), **(headers or {}),
            **(note["ask"] if note else {})}
    req = request.Request(url, headers=send)
    if bearer:
        req.add_unredirected_header("Authorization","Bearer "+bearer)
    handlers = (NoRedirect, current.handler) if current else (NoRedirect,)
    try:
        response = request.build_opener(*handlers).open(req,timeout=timeout)
    except error.HTTPError as exc:
        with exc:
            reply = getattr(exc, "fp", None)
            if exc.code == 304 and note and reply is not None:
                settle(reply, exc.read(1) == b"")
                body = copies.body(path, note)
                if body is None:
                    # The stored copy is damaged: the unchanged reply cannot be honoured, so download.
                    copies.drop(path)
                    return _read(url, timeout, bearer, limit, same_host_redirect, headers, response_headers,
                                 verbatim, current, copies, path, None)
                link = exc.headers.get("Link", note["link"])
                if no_store(exc.headers):
                    copies.drop(path)
                elif link != note["link"]:
                    # Refresh the cursor without extending the lifetime of the downloaded body.
                    copies.write(path, {**note, "link": link}, body)
                if len(body) > limit:
                    raise ValueError(f"feed exceeds {limit//1048576} MiB")
                if response_headers is not None:
                    response_headers["Link"] = link
                return body
            if reply is not None:
                settle(reply, False)
            location = (exc.headers or {}).get("Location")
            if not same_host_redirect or bearer or exc.code not in (301,302,303,307,308) or not location:
                raise
            target = parse.urljoin(url, location)
            if not https(target) or parse.urlsplit(target).hostname != parse.urlsplit(url).hostname:
                raise
            return read_feed(target, timeout, limit=limit, headers=headers, response_headers=response_headers,
                             verbatim=verbatim)
    received = response.headers
    encoding = (received.get("Content-Encoding") or "").strip().lower()
    packed = not verbatim and encoding not in ("", "identity")
    # A compressed body of the largest allowed feed can be slightly longer than the feed itself.
    most = limit + limit // 1000 + 64 if packed else limit
    try:
        body = response.read(most + 1)
        # A bounded HTTPResponse.read can return early with Content-Length bytes outstanding.
        if len(body) <= most and getattr(response, "length", None):
            raise ConnectionError("incomplete feed transfer")
    except BaseException:
        settle(response, False)
        raise
    settle(response, len(body) <= most)
    if len(body) > most:
        raise ValueError(f"feed exceeds {limit//1048576} MiB")
    if packed:
        if encoding not in ("gzip", "x-gzip"):
            raise ValueError(f"unsupported content encoding {encoding[:20]!r}")
        body = unpack(body, limit)
        if len(body) > limit:
            raise ValueError(f"feed exceeds {limit//1048576} MiB")
    if copies:
        copies.keep(path, received, body)
    if response_headers is not None:
        response_headers["Link"] = received.get("Link", "")
    return body
