"""Local audit trail. The JSON delivery queue remains authoritative across restarts."""
import json
import sqlite3
import itertools
import zlib
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identifiers (
    alias TEXT PRIMARY KEY, id TEXT);
CREATE TABLE IF NOT EXISTS decision_cycles (
    cycle INTEGER PRIMARY KEY, context TEXT NOT NULL, revisions BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS observations (
    revision INTEGER PRIMARY KEY,
    id TEXT NOT NULL, source TEXT NOT NULL, observed_at TEXT NOT NULL, body TEXT NOT NULL,
    UNIQUE (id, source, observed_at, body));
CREATE INDEX IF NOT EXISTS observed_time ON observations(observed_at);
CREATE TABLE IF NOT EXISTS product_matches (
    id TEXT, product TEXT, status TEXT, vendor TEXT, label TEXT, observed_at TEXT,
    UNIQUE(id, product, status, vendor, label, observed_at));
CREATE TABLE IF NOT EXISTS source_runs (
    started_at TEXT, source TEXT, status TEXT, records INTEGER, last_success TEXT);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT, tier TEXT, evaluated_at TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS deliveries (
    id TEXT, tier TEXT, channel TEXT, attempted_at TEXT, status TEXT, accepted_at TEXT);
"""


def original_observation(saved):
    row = dict(saved)
    row["id"] = row.pop("reported_id", row["id"])
    return row["id"], row["sources"][0], row["observed_at"], json.dumps(row, sort_keys=True)


def record_cycle(db, state, now):
    """Link each run, even an empty one, to the exact input revisions it evaluated."""
    context = state.get("_decision", {"at": now})
    # Older databases have an implicit rowid. Give future references stable keys
    # without rewriting the existing observations or changing their timestamps.
    if not any(col[1] == "revision" for col in db.execute("PRAGMA table_info(observations)")):
        db.execute("ALTER TABLE observations ADD COLUMN revision INTEGER")
        db.execute("CREATE UNIQUE INDEX revision_number ON observations(revision)")
    if not db.execute("SELECT 1 FROM decision_cycles LIMIT 1").fetchone():
        context = {**context, "legacy_through": db.execute(
            "SELECT max(rowid) FROM observations").fetchone()[0] or 0}
    top = db.execute("SELECT coalesce(max(revision),0) FROM observations").fetchone()[0]
    refs = []
    for saved in state.get("_inputs", ()):
        entry = original_observation(saved)
        found = db.execute("""SELECT revision FROM observations
                           WHERE id=? AND source=? AND observed_at=? AND body=?""", entry).fetchone()
        if found and found[0] is not None:
            refs.append(found[0])
            continue
        top += 1
        if found:
            db.execute("""UPDATE observations SET revision=?
                       WHERE id=? AND source=? AND observed_at=? AND body=?""", (top, *entry))
        else:
            db.execute("""INSERT INTO observations(revision,id,source,observed_at,body)
                       VALUES (?,?,?,?,?)""", (top, *entry))
        refs.append(top)
    db.execute("INSERT INTO decision_cycles(context,revisions) VALUES (?,?)",
               (json.dumps(context), zlib.compress(json.dumps(refs).encode())))


def record(path, state, findings, matches, alerts, errors, now):
    failed = {e.partition(":")[0] for e in errors}
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(SCHEMA)
        record_cycle(db, state, now)
        db.executemany("INSERT OR REPLACE INTO identifiers VALUES (?,?)", state["aliases"].items())
        for source in state.get("polled", []):
            progress = state["coverage"].get(source, {})
            bad = source in failed
            db.execute("INSERT INTO source_runs VALUES (?,?,?,?,?)",
                       (now, source, "incomplete" if bad else "ok",
                        None if bad else progress.get("count"), progress.get("success")))
        # A subscription change can yield a decision without a new observation.
        observed = {row["id"] for row in state.get("_inputs", ())}
        for vid, finding in findings.items():
            rows = state["evidence"][vid]
            if vid in observed:
                first = finding.get("first_seen_at")
                stamp = first.isoformat() if first else min(row["observed_at"] for row in rows)
                db.execute("""INSERT INTO vulnerabilities VALUES (?,?,?)
                    ON CONFLICT(id) DO UPDATE SET first_seen=min(first_seen, excluded.first_seen),
                    last_seen=excluded.last_seen""", (vid, stamp, now))
            latest = max(row["observed_at"] for row in rows)
            db.executemany("INSERT OR IGNORE INTO product_matches VALUES (?,?,?,?,?,?)",
                           ((vid, p["name"], status, vendor, label, latest)
                            for p, vendor, label, status in matches(finding)))
        db.executemany("INSERT INTO alerts VALUES (?,?,?,?)",
                       ((a["id"], a["tier"], now, json.dumps(a)) for a in alerts))


def delivery(path, channel, batch, started, accepted, partial=False):
    status = "partial" if partial else "accepted" if accepted else "failed"
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany("INSERT INTO deliveries VALUES (?,?,?,?,?,?)",
                       ((a["id"], a["tier"], channel, started, status, accepted)
                        for a in batch))


def read(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def observations(path):
    with closing(read(path)) as db:
        for body, in db.execute("SELECT body FROM observations ORDER BY observed_at, rowid"):
            yield json.loads(body)


def cycles(path):
    """Read old revision-only history first. New cycles include unchanged and empty polls."""
    with closing(read(path)) as db:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='decision_cycles'").fetchone()
        first = db.execute("SELECT context FROM decision_cycles ORDER BY cycle LIMIT 1").fetchone() if exists else None
        if not first or json.loads(first[0]).get("legacy_through"):
            bound = json.loads(first[0])["legacy_through"] if first else 2**63-1
            historic = db.execute("SELECT body FROM observations WHERE rowid<=? ORDER BY observed_at,rowid", (bound,))
            rows = (json.loads(body) for body, in historic)
            for stamp, batch in itertools.groupby(rows, key=lambda r: r["observed_at"]):
                yield {"at": stamp, "legacy": True}, list(batch)
        if not first:
            return
        for context, packed in db.execute("SELECT context,revisions FROM decision_cycles ORDER BY cycle"):
            try:
                refs = json.loads(zlib.decompress(packed))
            except zlib.error as exc:
                raise ValueError("Unreadable recorded cycle") from exc
            rows = []
            for offset in range(0, len(refs), 500):
                keys = refs[offset:offset+500]
                args = ",".join("?" for _ in keys)
                bodies = dict(db.execute(f"SELECT revision,body FROM observations WHERE revision IN ({args})", keys))
                rows.extend(json.loads(bodies[key]) for key in keys)
            yield json.loads(context), rows


def source_counts(path,start,end):
    """Count actual polls only. No database means no reliability estimate."""
    with closing(read(path)) as db:
        rows=db.execute("""SELECT source, count(*), sum(status!='ok') FROM source_runs
                           WHERE julianday(started_at) BETWEEN julianday(?) AND julianday(?)
                           GROUP BY source""",(start.isoformat(),end.isoformat()))
        return {name:(runs,failures) for name,runs,failures in rows}


def summary(path):
    with closing(read(path)) as db:
        return db.execute("""SELECT (SELECT count(*) FROM alerts),
            (SELECT count(*) FROM deliveries WHERE status IN ('failed','partial')), max(accepted_at) FROM deliveries""").fetchone()
