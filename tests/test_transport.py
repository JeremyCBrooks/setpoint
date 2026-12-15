"""Compressed transfer, conditional requests and connection reuse, against a local stand-in server."""
import contextlib
import gzip
import http.client
import json
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import setpoint as sa
from project_layout import SCHEMAS
from .test_rules import RunHarness

feed_io = sa.feed_io
START = 1_800_000_000          # an arbitrary moment for the cache's clock, in seconds
DAY = 86400


class Stub(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.server.connections += 1

    def log_message(self, *args):
        pass

    def do_GET(self):
        asked = {name.lower(): value for name, value in self.headers.items()}
        self.server.seen.append((self.path, asked))
        status, headers, body = self.server.answer(self.path, asked)
        self.server.sent.append(status)
        self.send_response_only(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if status != 304 and "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if status != 304:
            self.wfile.write(body)
        if self.server.hang_up:
            self.close_connection = True      # drop the connection without announcing it


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # A client that abandons a reply resets the connection. Anything else is a fault in the stub.
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


def tagged(versions):
    """A resource with one current version. versions maps a path to [etag, body]; tests may change it."""
    def answer(path, asked):
        etag, body = versions[path]
        if asked.get("if-none-match") == etag:
            return 304, {"ETag": etag}, b""
        return 200, {"ETag": etag, "Link": f"<{path}?after=2>"}, body
    return answer


class LocalServer(unittest.TestCase):
    URL = "https://feeds.example/list"

    def setUp(self):
        server = self.server = QuietServer(("127.0.0.1", 0), Stub)
        server.daemon_threads = True
        server.connections, server.seen, server.sent, server.hang_up = 0, [], [], False
        server.answer = lambda path, asked: (200, {}, b"plain")
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        class Local(http.client.HTTPConnection):
            """Stands in for the TLS connection: same interface, local plain socket."""
            def __init__(self, host, timeout=None, **_):
                super().__init__("127.0.0.1", port, timeout=timeout)

        self.enterContext(mock.patch.object(http.client, "HTTPSConnection", Local))
        self.enterContext(mock.patch.object(urllib.request, "getproxies", return_value={}))
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        self.cache = folder / "cache"
        self.now = START

    def session(self, cache=True, **options):
        return feed_io.session(self.cache if cache else None, now=lambda: self.now, **options)

    def read(self, url=None, **options):
        return feed_io.read_feed(url or self.URL, 5, **options)

    def asked(self, name):
        return [headers.get(name) for _, headers in self.server.seen]

    def copies(self):
        return sorted(self.cache.glob("*.http")) if self.cache.exists() else []


class CompressedTransfer(LocalServer):
    def test_asks_for_gzip_and_returns_the_decoded_body(self):
        def answer(path, asked):
            if "gzip" in asked.get("accept-encoding", ""):
                return 200, {"Content-Encoding": "gzip"}, gzip.compress(b"<rss>advisory</rss>")
            return 200, {}, b"<rss>advisory</rss>"
        self.server.answer = answer
        self.assertEqual(self.read(), b"<rss>advisory</rss>")
        self.assertEqual(self.asked("accept-encoding"), ["gzip"])

    def test_size_limit_counts_decoded_bytes(self):
        packed = gzip.compress(b"0" * 1_000_000)
        self.assertLess(len(packed), 2000)
        self.server.answer = lambda path, asked: (200, {"Content-Encoding": "gzip"}, packed)
        with self.assertRaisesRegex(ValueError, "exceeds"):
            self.read(limit=2000)
        # Decoding stops one byte past the limit, so a small reply cannot expand without bound in memory.
        self.assertEqual(feed_io.unpack(packed, 2000), b"0" * 2001)
        exact = gzip.compress(b"abcd")
        self.server.answer = lambda path, asked: (200, {"Content-Encoding": "gzip"}, exact)
        self.assertEqual(self.read(limit=4), b"abcd")

    def test_damaged_or_unsupported_encoding_is_refused(self):
        cut = gzip.compress(b"<rss>advisory</rss>" * 50)[:-12]
        for encoding, body in (("gzip", cut), ("gzip", b"not gzip at all"), ("br", b"\x8b\x03\x80abc\x03")):
            with self.subTest(encoding=encoding, body=body[:8]):
                self.server.answer = lambda path, asked: (200, {"Content-Encoding": encoding}, body)
                with self.assertRaisesRegex(ValueError, "encoding|compressed"):
                    self.read()

    def test_daily_score_archive_labelled_as_an_encoding_is_read_as_served(self):
        archive = gzip.compress(b"#model_version:v1,score_date:2026-07-13T00:00:00+00:00\n"
                                b"cve,epss,percentile\nCVE-2026-1234,0.25,0.9\n")
        self.server.answer = lambda path, asked: (200, {"Content-Encoding": "gzip"}, archive)
        with sa.clock_set(datetime(2026, 7, 14, tzinfo=timezone.utc)):
            rows = sa.src_scores({"url": self.URL, "_name": "scores", "_ids": {"CVE-2026-1234"}}, [], None, 5)
        self.assertEqual([(row["id"], row["epss"]) for row in rows], [("CVE-2026-1234", 0.25)])

    def test_verbatim_download_is_neither_negotiated_nor_stored(self):
        archive = gzip.compress(b"cve,epss\n")
        self.server.answer = lambda path, asked: (200, {"Content-Encoding": "gzip", "ETag": '"a"'}, archive)
        with self.session():
            self.assertEqual(self.read(verbatim=True), archive)
            self.assertEqual(self.read(verbatim=True), archive)
        self.assertEqual(self.asked("accept-encoding"), ["identity", "identity"])
        self.assertEqual(self.asked("if-none-match"), [None, None])
        self.assertEqual(self.copies(), [])


class ConditionalRequests(LocalServer):
    def setUp(self):
        super().setUp()
        self.versions = {"/list": ['"v1"', b"first listing"], "/other": ['"o1"', b"other listing"]}
        self.server.answer = tagged(self.versions)

    def test_unchanged_feed_is_revalidated_instead_of_downloaded(self):
        with self.session():
            first, links = self.read(), {}
        with self.session():              # a later run: the stored copy outlives the session
            second = self.read(response_headers=links)
        self.assertEqual((first, second), (b"first listing", b"first listing"))
        self.assertEqual(self.asked("if-none-match"), [None, '"v1"'])
        self.assertEqual(self.server.sent, [200, 304])
        self.assertEqual(links, {"Link": "</list?after=2>"})

    def test_wildcard_etag_cannot_hide_a_changed_response(self):
        def answer(path, asked):
            if asked.get("if-none-match") == "*":
                return 304, {}, b""
            return 200, {"ETag": "*"}, self.versions[path][1]

        self.server.answer = answer
        with self.session():
            self.read()
            self.versions["/list"][1] = b"changed"
            self.assertEqual(self.read(), b"changed")
        self.assertEqual(self.asked("if-none-match"), [None, None])

    def test_invalid_saved_validator_falls_back_to_full_download(self):
        with self.session():
            self.read()
            [copy] = self.copies()
            meta, body = copy.read_bytes().split(b"\n", 1)
            note = json.loads(meta)
            note["ask"] = {"If-None-Match": "bad\nvalue"}
            copy.write_bytes(json.dumps(note).encode() + b"\n" + body)
            self.versions["/list"] = ['W/"v2"', b"changed"]
            self.assertEqual(self.read(), b"changed")
            self.assertEqual(self.read(), b"changed")
        self.assertEqual(self.asked("if-none-match"), [None, None, 'W/"v2"'])

    def test_changed_feed_replaces_the_stored_copy(self):
        with self.session():
            self.read()
            self.versions["/list"] = ['"v2"', b"second listing"]
            self.assertEqual(self.read(), b"second listing")
            self.assertEqual(self.read(), b"second listing")
        self.assertEqual(self.asked("if-none-match"), [None, '"v1"', '"v2"'])
        self.assertEqual(self.server.sent, [200, 200, 304])

    def test_no_store_on_revalidation_discards_copy_even_when_pagination_changes(self):
        def answer(path, asked):
            if "if-none-match" in asked:
                return 304, {"Cache-Control": "private, No-Store", "Link": "</new>"}, b""
            return 200, {"ETag": '"v1"'}, b"listing"

        self.server.answer = answer
        with self.session():
            self.read()
            links = {}
            self.assertEqual(self.read(response_headers=links), b"listing")
            self.assertEqual(links["Link"], "</new>")
            self.assertEqual(self.copies(), [])
            self.read()
        self.assertEqual(self.server.sent, [200, 304, 200])

    def test_revalidation_updates_pagination_without_extending_copy_lifetime(self):
        new_link = '<https://feeds.example/list?after=new>; rel="next"'
        original = self.server.answer

        def answer(path, asked):
            if self.now == START + 600 and "if-none-match" in asked:
                return 304, {"Link": new_link}, b""
            return original(path, asked)

        self.server.answer = answer
        with self.session():
            self.read()
        for age in (600, 1200):
            self.now = START + age
            with self.session():
                links = {}
                self.assertEqual(self.read(response_headers=links), b"first listing")
                self.assertEqual(links["Link"], new_link)
        self.now = START + DAY
        with self.session():
            self.read()
        self.assertEqual(self.server.sent, [200, 304, 304, 200])

    def test_short_transfer_is_rejected_and_retried_without_a_validator(self):
        def answer(path, asked):
            if len(self.server.seen) == 1:
                return 200, {"Content-Length": "13", "ETag": '"v1"'}, b"first"
            return tagged(self.versions)(path, asked)

        self.server.answer = answer
        self.server.hang_up = True
        with self.session():
            with self.assertRaisesRegex(ConnectionError, "incomplete"):
                self.read()
            self.assertEqual(self.read(), b"first listing")
        self.assertEqual(self.asked("if-none-match"), [None, None])

    def test_stored_copy_is_downloaded_in_full_once_it_is_a_day_old(self):
        with self.session():
            self.read()
            self.now = START + DAY - 60
            self.read()
            self.now = START + DAY + 60
            self.read()
        self.assertEqual(self.asked("if-none-match"), [None, '"v1"', None])
        self.assertEqual(self.server.sent, [200, 304, 200])

    def test_last_modified_is_used_only_when_clearly_older_than_the_response(self):
        served = "Tue, 14 Jul 2026 10:00:00 GMT"
        cases = {"/old": ("Tue, 14 Jul 2026 09:00:00 GMT", ["Tue, 14 Jul 2026 09:00:00 GMT"]),
                 # A second change in the same instant would keep this date, so it proves nothing.
                 "/fresh": ("Tue, 14 Jul 2026 09:59:30 GMT", [None]),
                 "/garbled": ("yesterday", [None])}

        def answer(path, asked):
            if asked.get("if-modified-since") == cases[path][0]:
                return 304, {}, b""
            return 200, {"Last-Modified": cases[path][0], "Date": served}, b"listing"
        self.server.answer = answer
        for path, (_, expected) in cases.items():
            with self.subTest(path=path), self.session():
                self.server.seen.clear()
                url = "https://feeds.example" + path
                self.assertEqual((self.read(url), self.read(url)), (b"listing", b"listing"))
                self.assertEqual(self.asked("if-modified-since")[1:], expected)

    def test_damaged_stored_copy_is_downloaded_again(self):
        with self.session():
            self.read()
            [copy] = self.copies()
            copy.write_bytes(copy.read_bytes()[:-3] + b"XXX")
            self.assertEqual(self.read(), b"first listing")
            self.assertEqual(self.read(), b"first listing")
        self.assertEqual(self.server.sent, [200, 304, 200, 304])

    def test_invalid_cache_path_does_not_interrupt_downloads_or_session_cleanup(self):
        with feed_io.session(self.cache / "bad\x00path"):
            self.assertEqual(self.read(), b"first listing")
            self.assertEqual(self.read(), b"first listing")
        self.assertEqual(self.server.sent, [200, 200])

    def test_unreadable_stored_copy_is_ignored(self):
        with self.session():
            self.read()
            [copy] = self.copies()
            for junk in (b"", b"\xff\xfe not json\nbody", b'["a list"]\nbody', b"[" * 3000):
                copy.write_bytes(junk)
                self.assertEqual(self.read(), b"first listing")
        self.assertEqual(self.server.sent, [200, 200, 200, 200, 200])

    def test_content_negotiation_keeps_separate_copies(self):
        def answer(path, asked):
            kind = asked["accept"]
            if asked.get("if-none-match") == f'"{kind}"':
                return 304, {}, b""
            return 200, {"ETag": f'"{kind}"'}, kind.encode()
        self.server.answer = answer
        with self.session():
            for kind in ("text/a", "text/b", "text/a"):
                self.assertEqual(self.read(headers={"Accept": kind}), kind.encode())
        self.assertEqual(self.asked("if-none-match"), [None, None, '"text/a"'])

    def test_credentialed_and_unmarked_and_no_store_responses_are_not_stored(self):
        replies = {"/list": {"ETag": '"v1"'}, "/unmarked": {}, "/private": {"ETag": '"p"', "Cache-Control": "no-store"}}
        self.server.answer = lambda path, asked: (200, replies[path], b"listing")
        with self.session():
            for _ in range(2):
                self.read(bearer="sample-token")
                self.read("https://feeds.example/unmarked")
                self.read("https://feeds.example/private")
        self.assertEqual(self.asked("if-none-match"), [None] * 6)
        self.assertEqual(self.copies(), [])

    def test_without_a_cache_folder_nothing_is_stored_or_revalidated(self):
        with self.session(cache=False):
            self.read()
            self.read()
        self.assertEqual(self.asked("if-none-match"), [None, None])
        self.assertFalse(self.cache.exists())

    def test_stored_copy_does_not_reveal_the_address(self):
        self.server.answer = lambda path, asked: (200, {"ETag": '"s1"'}, b"signed listing")
        with self.session():
            self.read("https://feeds.example/list?signature=sample-signature")
        [copy] = self.copies()
        self.assertNotIn(b"sample-signature", copy.read_bytes())
        self.assertNotIn("sample-signature", copy.name)

    def test_pruning_leaves_unrelated_http_files_and_drafts_alone(self):
        names = {"requests.http", "requests.http.1.2.tmp", "a" * 64 + ".http.notes.tmp"}
        with self.session(budget=0):
            self.cache.mkdir()
            for name in names:
                (self.cache / name).write_text("not a cache entry")
            self.read()
        self.assertEqual({path.name for path in self.cache.iterdir()}, names)

    def test_old_and_excess_copies_are_removed_when_the_session_ends(self):
        bystander = self.cache / "notes.txt"
        with self.session():
            self.read()
        bystander.write_text("not ours")
        draft = self.cache / (self.copies()[0].name + ".1.2.tmp")
        draft.write_text("left by an interrupted run")
        self.now = START + 600
        with self.session():
            self.read("https://feeds.example/other")
        self.assertEqual(len(self.copies()), 2)
        self.assertFalse(draft.exists())
        self.now = START + DAY + 60
        with self.session():
            pass
        [kept] = self.copies()
        self.assertIn(b"other listing", kept.read_bytes())
        self.now = START + 900
        with self.session(budget=len(kept.read_bytes()) + 10):
            self.read()               # newer than the copy of /other, and together they exceed the budget
        [kept] = self.copies()
        self.assertIn(b"first listing", kept.read_bytes())
        self.assertEqual(bystander.read_text(), "not ours")


class ConnectionReuse(LocalServer):
    def setUp(self):
        super().setUp()
        self.versions = {"/list": ['"v1"', b"first listing"], "/other": ['"o1"', b"other listing"]}
        self.server.answer = tagged(self.versions)

    def test_a_session_keeps_one_connection_per_host_across_full_and_unchanged_replies(self):
        with self.session():
            bodies = [self.read(), self.read(), self.read("https://feeds.example/other")]
        self.assertEqual(bodies, [b"first listing", b"first listing", b"other listing"])
        self.assertEqual(self.server.sent, [200, 304, 200])
        self.assertEqual(self.server.connections, 1)

    def test_hosts_do_not_share_a_connection(self):
        opened = []
        with self.session(cache=False):
            for url in (self.URL, "https://second.example/other", self.URL):
                self.read(url)
                opened.append(self.server.connections)
        self.assertEqual([headers["host"] for _, headers in self.server.seen],
                         ["feeds.example", "second.example", "feeds.example"])
        self.assertEqual(opened, [1, 2, 2])

    def test_connection_dropped_by_the_server_is_replaced(self):
        self.server.hang_up = True
        with self.session(cache=False):
            self.assertEqual([self.read(), self.read(), self.read()], [b"first listing"] * 3)
        self.assertEqual(self.server.connections, 3)

    def test_oversized_or_refused_reply_does_not_corrupt_the_next_read(self):
        # Unread bytes shaped like a reply: a connection reused too early would hand them to the next read.
        forged = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nWRONG"

        def answer(path, asked):
            if path == "/missing":
                return 404, {}, forged
            return 200, {}, b"01234" + forged if path == "/long" else b"short"
        self.server.answer = answer
        with self.session(cache=False):
            with self.assertRaisesRegex(ValueError, "exceeds"):
                self.read("https://feeds.example/long", limit=4)
            self.assertEqual(self.read(), b"short")
            with self.assertRaises(urllib.error.HTTPError) as refused:
                self.read("https://feeds.example/missing")
            self.assertEqual(refused.exception.code, 404)
            self.assertEqual(self.read(), b"short")

    def test_same_host_redirect_is_followed_inside_a_session(self):
        def answer(path, asked):
            if path == "/list":
                return 301, {"Location": "/moved"}, b""
            return 200, {"ETag": '"m"'}, b"moved listing"
        self.server.answer = answer
        with self.session():
            self.assertEqual(self.read(same_host_redirect=True), b"moved listing")
        self.assertEqual([path for path, _ in self.server.seen], ["/list", "/moved"])


class RunWiring(RunHarness, unittest.TestCase):
    def folders(self, *argv):
        seen = []

        @contextlib.contextmanager
        def session(cache_dir=None, **options):
            seen.append(cache_dir)
            yield
        with mock.patch.object(feed_io, "session", session):
            self.go(*argv)
        return seen

    def test_alerting_run_uses_the_configured_folder_beside_the_settings(self):
        self.configure(http_cache_path="responses")
        # The settings folder can be reached through a link (macOS temporary folders are).
        self.assertEqual([p.resolve() for p in self.folders()], [(self.dir / "responses").resolve()])

    def test_preview_and_unconfigured_runs_store_nothing(self):
        self.assertEqual(self.folders(), [None])
        self.configure(http_cache_path="responses")
        self.assertEqual(self.folders("--dry-run"), [None])

    def test_check_rejects_an_embedded_null_in_the_cache_folder(self):
        self.configure(http_cache_path="bad\x00path")
        self.assertEqual(self.go("--check"), 2)
        self.assertIn("http_cache_path", self.output)

    def test_folder_setting_is_documented_and_checked(self):
        schema = json.loads((SCHEMAS / "stack.schema.json").read_text(encoding="utf8"))
        self.assertIn("description", schema["properties"]["http_cache_path"])
        invalid = ["", "  ", 7, ["a"]]
        if sys.platform == "win32":
            invalid.extend(["cache?folder", "cache/NUL"])
        for value in invalid:
            with self.subTest(value=value), self.assertRaisesRegex(sa.ConfigError, "http_cache_path"):
                sa.check_settings({"http_cache_path": value})


if __name__ == "__main__":
    unittest.main()
