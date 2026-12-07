"""Apple property lists: Atropos against Python's plistlib.

    python plist.py EXPORT.jsonl PLIST EVIDENCE_ID

EVIDENCE_ID is the item's number in the case (the export holds every
item's events). Compared: every date the list holds, by the path of keys
that leads to it, to the microsecond (plistlib reads binary dates to the
microsecond, as Atropos does), including dates in binary lists kept as data
inside the list and the last-visit dates Safari's History.plist keeps as
text. Dates before 1980 or after 2100 are left off the timeline by Atropos
and are left out here too. plistlib does not unarchive NSKeyedArchiver
archives, so their dates are counted but not compared. Differences can name
values from the evidence: keep the output out of the repository unless the
input is a public sample.
"""
import datetime
import plistlib
import sys

from common import load, ns, report, same_us

if len(sys.argv) < 4:
    sys.exit(__doc__)
export, path, evid = sys.argv[1], sys.argv[2], int(sys.argv[3])

MAC = datetime.datetime(2001, 1, 1)
LO, HI = datetime.datetime(1980, 1, 1), datetime.datetime(2101, 1, 1)

theirs, notes = {}, []


def walk(v, p, depth=0):
    if depth > 256:
        return
    if isinstance(v, dict):
        for k, x in v.items():
            walk(x, p + "/" + str(k), depth + 1)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            walk(x, f"{p}[{i}]", depth + 1)
    elif isinstance(v, datetime.datetime):
        d = v.replace(tzinfo=None)
        if LO <= d < HI:
            theirs[p] = ns(d)
    elif isinstance(v, bytes) and v.startswith(b"bplist00"):
        try:
            walk(plistlib.loads(v), p + " (embedded list)", depth + 1)
        except Exception as e:
            notes.append(f"{p}: plistlib cannot read the embedded list ({e!r:.80})")


with open(path, "rb") as f:
    raw = f.read()
try:
    root = plistlib.loads(raw)
except Exception as first:
    # plistlib refuses XML with blank lines before the declaration, and
    # anything after </plist> (a signature); Atropos reads both. Try again
    # without them, and say so.
    cut = raw.lstrip()
    end = cut.find(b"</plist>")
    if end >= 0:
        cut = cut[:end + len(b"</plist>")]
    try:
        root = plistlib.loads(cut)
        notes.append(f"plistlib refuses the file as it is ({first!r:.80}); compared with leading blanks and anything after </plist> removed")
    except Exception as e:
        print(f"## Property list dates\nplistlib cannot read {path}: {first!r:.120}")
        sys.exit(2)
archive = isinstance(root, dict) and "$objects" in root and "$top" in root
if archive:
    notes.append("an NSKeyedArchiver archive: plistlib does not unarchive it, so its dates are not compared")
else:
    walk(root, "")
    # Safari's History.plist keeps each last visit as text.
    if isinstance(root, dict) and isinstance(root.get("WebHistoryDates"), list):
        for i, it in enumerate(root["WebHistoryDates"]):
            try:
                d = MAC + datetime.timedelta(seconds=float(it["lastVisitedDate"]))
            except Exception:
                continue
            if it.get("") and LO <= d < HI:
                theirs[f"/WebHistoryDates[{i}]/lastVisitedDate"] = ns(d)

ours = {}
diffs = []
for e in load(export, None, evid):
    kp = (e.get("fields") or {}).get("key_path")
    if kp is None or " (bookmark)/" in kp:
        continue  # dates inside bookmark data: bookmark.py compares them
    if kp in ours:
        diffs.append(f"{kp}: two events in Atropos")
    ours[kp] = int(e["ts_utc_ns"])

if not archive:
    for kp in sorted(set(ours) | set(theirs)):
        a, b = ours.get(kp), theirs.get(kp)
        if a is None:
            diffs.append(f"{kp}: a date in plistlib, not on the Atropos timeline")
        elif b is None:
            diffs.append(f"{kp}: on the Atropos timeline, not a date in plistlib")
        elif not same_us(a, b):
            diffs.append(f"{kp}: {a} here, {b} in plistlib")
n = report("Property list dates", "Python plistlib", path, f"{len(ours)} dates", f"{len(theirs)} dates", diffs, notes)
sys.exit(1 if n else 0)
