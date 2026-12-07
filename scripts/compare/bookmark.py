"""Bookmark data in property lists: Atropos against mac_alias.

    python bookmark.py EXPORT.jsonl PLIST EVIDENCE_ID

mac_alias (Alastair Houghton, MIT; pip install mac_alias) decodes every
bookmark ("book" data) the list holds, found with plistlib. Compared, by
the key path Atropos gives the bookmark's events: the path, volume name,
UUID and path, the user name and id, the target's inode, and the target's
and volume's creation dates to the microsecond. Archives (.sfl2 and the
like) are NSKeyedArchiver lists, whose key paths plistlib does not give:
they are not compared. Differences name paths and users from the
evidence: keep the output out of the repository unless the input is a
public sample.
"""
import datetime
import plistlib
import sys

from mac_alias import Bookmark

from common import load, ns, report, same_us

if len(sys.argv) < 4:
    sys.exit(__doc__)
export, path, evid = sys.argv[1], sys.argv[2], int(sys.argv[3])
LO, HI = datetime.datetime(1980, 1, 1), datetime.datetime(2101, 1, 1)

theirs, notes = {}, []


def walk(v, p):
    if isinstance(v, dict):
        for k, x in v.items():
            walk(x, p + "/" + str(k))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            walk(x, f"{p}[{i}]")
    elif isinstance(v, bytes) and v[:4] == b"book":
        try:
            b = Bookmark.from_bytes(v)
        except Exception as e:
            notes.append(f"{p}: mac_alias cannot read the bookmark ({e!r:.80})")
            return
        get = lambda k: b.get(k)
        f = {
            "bookmark_path": "/" + "/".join(get(0x1004) or []),
            "volume_name": get(0x2010),
            "volume_uuid": get(0x2011),
            "volume_path": get(0x2002),
            "bookmark_user": get(0xC011),
            "bookmark_uid": get(0xC012),
            "inode": (get(0x1005) or [None])[-1],
        }
        for key, k in (("target_created", 0x1040), ("volume_created", 0x2013)):
            d = get(k)
            if isinstance(d, datetime.datetime):
                d = d.replace(tzinfo=None)
                if LO <= d < HI:
                    theirs[f"{p} (bookmark)/{key}"] = (ns(d), f)


with open(path, "rb") as fh:
    root = plistlib.load(fh)
if isinstance(root, dict) and "$objects" in root:
    print(f"## Bookmarks\n{path}: an NSKeyedArchiver archive, not compared")
    sys.exit(2)
walk(root, "")

ours, diffs = {}, []
for e in load(export, None, evid):
    kp = (e.get("fields") or {}).get("key_path") or ""
    if " (bookmark)/" in kp:
        ours[kp] = e
for kp in sorted(set(ours) | set(theirs)):
    a, b = ours.get(kp), theirs.get(kp)
    if a is None:
        diffs.append(f"{kp}: a date in mac_alias, not on the Atropos timeline")
        continue
    if b is None:
        diffs.append(f"{kp}: on the Atropos timeline, not a date in mac_alias")
        continue
    t, f = b
    if not same_us(int(a["ts_utc_ns"]), t):
        diffs.append(f"{kp}: {a['ts_utc_ns']} here, {t} in mac_alias")
    for k, want in f.items():
        got = a["fields"].get(k)
        if want in (None, "") and got is None:
            continue
        if got != want:
            diffs.append(f"{kp}: {k} {got!r} here, {want!r} in mac_alias")
n = report("Bookmarks", "mac_alias", path, f"{len(ours)} bookmark dates", f"{len(theirs)} bookmark dates", diffs, notes)
sys.exit(1 if n else 0)
