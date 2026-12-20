"""Local audit trail. The JSON delivery queue remains authoritative across restarts."""
import hashlib
import json
import sqlite3
import itertools
import zlib
from contextlib import closing
from datetime import datetime, timedelta, timezone

DEFAULT_RETENTION_DAYS = 90

# AUTOINCREMENT prevents reuse of pruned IDs below the legacy replay boundary.
OBSERVATIONS = """
CREATE TABLE IF NOT EXISTS observations (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL, source TEXT NOT NULL, observed_at TEXT NOT NULL, body TEXT NOT NULL,
    fingerprint BLOB NOT NULL UNIQUE);
"""

SCHEMA = OBSERVATIONS + """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identifiers (
    alias TEXT PRIMARY KEY, id TEXT);
CREATE TABLE IF NOT EXISTS decision_cycles (
    cycle INTEGER PRIMARY KEY, context TEXT NOT NULL, revisions BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS retention (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), checked TEXT, truncated_before TEXT);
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


def fingerprint(body):
    # The canonical body includes the reported ID, reader and observation timestamp.
    return hashlib.sha256(body.encode()).digest()


def unpack(packed):
    try:
        return json.loads(zlib.decompress(packed))
    except zlib.error as exc:
        raise ValueError("Unreadable recorded cycle") from exc


def prepare(db):
    """Upgrade the old full-body index atomically, preserving legacy row order and cycle links."""
    db.executescript(SCHEMA)
    db.execute("BEGIN IMMEDIATE")
    columns = {col[1]: col for col in db.execute("PRAGMA table_info(observations)")}
    if "fingerprint" not in columns:
        # The oldest schema assigned revision numbers on reuse, independently of rowid.
        if "revision" in columns and not columns["revision"][5]:
            moved = dict(db.execute("SELECT revision,rowid FROM observations WHERE revision != rowid"))
            if moved:
                for cycle, packed in db.execute("SELECT cycle,revisions FROM decision_cycles"):
                    refs = [moved.get(key, key) for key in unpack(packed)]
                    db.execute("UPDATE decision_cycles SET revisions=? WHERE cycle=?",
                               (zlib.compress(json.dumps(refs).encode()), cycle))
        db.create_function("fingerprint", 1, fingerprint)
        db.execute("ALTER TABLE observations RENAME TO old_observations")
        db.execute(OBSERVATIONS)
        db.execute("""INSERT INTO observations SELECT rowid,id,source,observed_at,body,fingerprint(body)
                      FROM old_observations""")
        db.execute("DROP TABLE old_observations")
    db.execute("CREATE INDEX IF NOT EXISTS observed_time ON observations(observed_at)")


def record_cycle(db, state, now):
    """Link each run, even an empty one, to the exact input revisions it evaluated."""
    context = state.get("_decision", {"at": now})
    if not db.execute("SELECT 1 FROM decision_cycles LIMIT 1").fetchone():
        context = {**context, "legacy_through": db.execute(
            "SELECT max(rowid) FROM observations").fetchone()[0] or 0}
    refs = []
    for saved in state.get("_inputs", ()):
        entry = original_observation(saved)
        digest = fingerprint(entry[-1])
        found = db.execute("SELECT revision FROM observations WHERE fingerprint=? AND body=?",
                           (digest, entry[-1])).fetchone()
        if found:
            refs.append(found[0])
        else:
            inserted = db.execute("""INSERT INTO observations(id,source,observed_at,body,fingerprint)
                                     VALUES (?,?,?,?,?)""", (*entry, digest))
            refs.append(inserted.lastrowid)
    db.execute("INSERT INTO decision_cycles(context,revisions) VALUES (?,?)",
               (json.dumps(context), zlib.compress(json.dumps(refs).encode())))


def record(path, state, findings, matches, alerts, errors, now):
    failed = {e.partition(":")[0] for e in errors}
    with closing(sqlite3.connect(path)) as db, db:
        prepare(db)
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


def retained_from(path):
    with closing(read(path)) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='retention'").fetchone():
            row = db.execute("SELECT truncated_before FROM retention").fetchone()
            return row and row[0]


def prune(path, now, days):
    """Expire whole UTC days. Keep any revision still needed by a retained poll."""
    today = datetime.fromisoformat(now).astimezone(timezone.utc).date()
    cutoff = (today - timedelta(days=days)).isoformat()
    with closing(sqlite3.connect(path)) as db, db:
        checked, previous = db.execute("SELECT checked,truncated_before FROM retention").fetchone() or (None, None)
        if checked == cutoff:
            return
        db.execute("BEGIN IMMEDIATE")
        expired = set()
        old = "julianday(json_extract(context,'$.at')) < julianday(?)"
        first = db.execute("SELECT context FROM decision_cycles ORDER BY cycle LIMIT 1").fetchone()
        legacy = json.loads(first[0]).get("legacy_through", 0) if first else 0
        if legacy:
            expired.update(key for key, in db.execute("""SELECT revision FROM observations
                WHERE revision<=? AND julianday(observed_at)<julianday(?)""", (legacy, cutoff)))
        for packed, in db.execute("SELECT revisions FROM decision_cycles WHERE " + old, (cutoff,)):
            expired.update(unpack(packed))
        removed = db.execute("DELETE FROM decision_cycles WHERE " + old, (cutoff,)).rowcount
        # Older databases can have poll records without corresponding decisions.
        polls = db.execute("DELETE FROM source_runs WHERE julianday(started_at)<julianday(?)", (cutoff,)).rowcount
        if removed or expired or polls:
            previous = max(previous or "", cutoff)
        if expired:
            for packed, in db.execute("SELECT revisions FROM decision_cycles"):
                expired.difference_update(unpack(packed))
                if not expired:
                    break
            db.executemany("DELETE FROM observations WHERE revision=?", ((key,) for key in expired))
        db.execute("DELETE FROM product_matches WHERE julianday(observed_at)<julianday(?)", (cutoff,))
        db.execute("DELETE FROM vulnerabilities WHERE julianday(last_seen)<julianday(?)", (cutoff,))
        db.execute("INSERT OR REPLACE INTO retention VALUES (1,?,?)", (cutoff, previous))


def observations(path):
    with closing(read(path)) as db:
        for body, in db.execute("SELECT body FROM observations ORDER BY observed_at, rowid"):
            yield json.loads(body)


def cycles(path, *, after=0):
    """Read old revision-only history first. New cycles include unchanged and empty polls."""
    with closing(read(path)) as db:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='decision_cycles'").fetchone()
        first = db.execute("SELECT context FROM decision_cycles ORDER BY cycle LIMIT 1").fetchone() if exists else None
        if not after and (not first or json.loads(first[0]).get("legacy_through")):
            bound = json.loads(first[0])["legacy_through"] if first else 2**63-1
            cutoff = retained_from(path) or "0001-01-01"
            historic = db.execute("""SELECT body FROM observations WHERE rowid<=?
                AND julianday(observed_at)>=julianday(?) ORDER BY observed_at,rowid""", (bound, cutoff))
            rows = (json.loads(body) for body, in historic)
            for stamp, batch in itertools.groupby(rows, key=lambda r: r["observed_at"]):
                yield {"at": stamp, "legacy": True}, list(batch)
        if not first:
            return
        for context, packed in db.execute(
                "SELECT context,revisions FROM decision_cycles WHERE cycle>? ORDER BY cycle", (after,)):
            refs = unpack(packed)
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
