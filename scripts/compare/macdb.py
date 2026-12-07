"""macOS SQLite databases: Atropos against a reading with Python's sqlite3.

    python macdb.py EXPORT.jsonl DATABASE EVIDENCE_ID

The database's kind is found from its tables, as Atropos finds it, and each
row that has a time is read here on its own: the quarantine events, Safari's
History.db (visits and deleted ranges), TCC.db, the Notification Center
database (the delivery time; the text inside each row's property list is
not compared), KnowledgeC and the application usage database. Compared, by
the record reference Atropos gives each event: that every row is there, and
its time, to the microsecond. Mac absolute times (seconds since 1 January
2001, a double) are converted here with exact decimal arithmetic. Times
before 1980 or after 2100 are left off the timeline by Atropos and are
left out here too. Differences can name addresses, apps and text from the
evidence: keep the output out of the repository unless the input is a
public sample.
"""
import decimal
import sqlite3
import sys

from common import load, report, same_us

if len(sys.argv) < 4:
    sys.exit(__doc__)
export, path, evid = sys.argv[1], sys.argv[2], int(sys.argv[3])

MAC_NS = 978307200 * 10**9
LO, HI = 315532800 * 10**9, 4133980800 * 10**9  # 1980-01-01, 2101-01-01


def mac(secs):
    """Mac absolute seconds as Unix nanoseconds, rounded to the microsecond."""
    if secs is None or secs == 0:
        return None
    us = (decimal.Decimal(secs) * 10**6).quantize(decimal.Decimal(1), rounding=decimal.ROUND_HALF_EVEN)
    v = MAC_NS + int(us) * 1000
    return v if LO <= v < HI else None


def unix(secs):
    if not secs or secs <= 0:
        return None
    v = int(secs) * 10**9
    return v if LO <= v < HI else None


db = sqlite3.connect("file:" + path + "?mode=ro&immutable=1", uri=True)
tables = {r[0].lower() for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def cols(t):
    return {r[1].lower() for r in db.execute(f'PRAGMA table_info("{t}")')}


theirs, notes, kinds = {}, [], []
if "lsquarantineevent" in tables:
    kinds.append("quarantine events")
    for i, ts in db.execute("SELECT LSQuarantineEventIdentifier, LSQuarantineTimeStamp FROM LSQuarantineEvent"):
        if (t := mac(ts)) is not None:
            theirs["LSQuarantineEvent " + i] = t
if "history_items" in tables and "history_visits" in tables:
    kinds.append("Safari history")
    for i, vt in db.execute("SELECT v.id, v.visit_time FROM history_visits v JOIN history_items i ON i.id = v.history_item"):
        if (t := mac(vt)) is not None:
            theirs[f"history_visits id {i}"] = t
    if "history_tombstones" in tables:
        for i, start, end in db.execute("SELECT id, start_time, end_time FROM history_tombstones"):
            # A period starting at Apple's distant past is dated by its end.
            t = mac(end) if start is not None and start < -60e9 else mac(start)
            if t is not None:
                theirs[f"history_tombstones id {i}"] = t
if "access" in tables and {"service", "client", "client_type"} <= cols("access"):
    kinds.append("TCC")
    if "last_modified" in cols("access"):
        for s, c, lm in db.execute("SELECT service, client, last_modified FROM access"):
            if (t := unix(lm)) is not None:
                theirs[f"access {s} / {c}"] = t
if "record" in tables and "app" in tables and {"data", "delivered_date", "app_id"} <= cols("record"):
    kinds.append("Notification Center")
    for i, d in db.execute("SELECT rec_id, delivered_date FROM record"):
        if (t := mac(d)) is not None:
            theirs[f"record rec_id {i}"] = t
        elif d is None:
            notes.append(f"record {i}: no delivery time here; Atropos may date it from its property list, and is not compared")
if "zobject" in tables and "zsource" in tables and {"zstreamname", "zstartdate"} <= cols("ZOBJECT"):
    kinds.append("KnowledgeC")
    for i, sd in db.execute("SELECT Z_PK, ZSTARTDATE FROM ZOBJECT"):
        if (t := mac(sd)) is not None:
            theirs[f"ZOBJECT Z_PK {i}"] = t
if "application_usage" in tables and {"bundle_id", "last_time"} <= cols("application_usage"):
    kinds.append("application usage")
    for e, b, lt in db.execute("SELECT event, bundle_id, last_time FROM application_usage"):
        if (t := unix(lt)) is not None:
            theirs[f"application_usage {e} / {b}"] = t
if not kinds:
    print(f"## macOS databases\n{path}: none of the tables read here")
    sys.exit(2)

ours, diffs = {}, []
for e in load(export, None, evid):
    ref = e.get("record_ref", "")
    if ref in ours:
        diffs.append(f"{ref}: two events in Atropos")
    ours[ref] = int(e["ts_utc_ns"])
for ref in sorted(set(ours) | set(theirs)):
    a, b = ours.get(ref), theirs.get(ref)
    if a is None:
        diffs.append(f"{ref}: a dated row here, not on the Atropos timeline")
    elif b is None:
        diffs.append(f"{ref}: on the Atropos timeline, no dated row here")
    elif not same_us(a, b, 0):
        diffs.append(f"{ref}: {a} in Atropos, {b} here")
n = report("macOS databases (" + ", ".join(kinds) + ")", "Python sqlite3", path, f"{len(ours)} events", f"{len(theirs)} dated rows", diffs, notes)
sys.exit(1 if n else 0)
