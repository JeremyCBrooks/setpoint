"""Bound concurrent reads by source origin. Only the caller commits results or sends alerts."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextvars import copy_context
from time import monotonic
from urllib.parse import urlsplit


def batches(requests, read, keep_alive, workers=6, coalesce=1.0):
    """Yield ready groups in configuration order within each short collection window.

    Leave requests to a busy origin queued. A slow response must not reserve a second
    worker or block dispatch of finished results. Each read owns its coverage snapshot.
    """
    waiting = list(requests)
    active, ready = {}, {}
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="feed") as pool:
        deadline = None
        while waiting or active:
            busy = {host for _, origins in active.values() for host in origins}
            for name in waiting.copy():
                if len(active) >= workers:
                    break
                origins = requests[name]
                if not busy.isdisjoint(origins):
                    continue
                future = pool.submit(copy_context().run, read, name)
                active[future] = (name, origins)
                busy.update(origins)
                waiting.remove(name)
            timeout = 10 if deadline is None else max(0, deadline - monotonic())
            done, _ = wait(active, timeout=timeout, return_when=FIRST_COMPLETED)
            if not done:
                keep_alive()
            for future in done:
                name, _ = active.pop(future)
                ready[name] = future.result()
            if ready and deadline is None:
                deadline = monotonic() + coalesce
            final = not waiting and not active
            if ready and (final or monotonic() >= deadline):
                yield {k:ready[k] for k in requests if k in ready}, final
                ready, deadline = {}, None


def origins(name, opts):
    urls = [opts.get("url", ""), *opts.get("archive_urls", [])]
    urls.extend(opts[k] for k in ("archive_template","record_base","document_template") if k in opts)
    return frozenset(urlsplit(url).hostname or name for url in urls)
