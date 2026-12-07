"""Btrfs volumes: Atropos against dissect.btrfs (Fox-IT).

    pip install dissect.btrfs
    python btrfs.py EXPORT.jsonl IMAGE [EVIDENCE_ID] [PARTITION OFFSET_BYTES]

IMAGE is the volume, or a disk holding it: then give PARTITION, the name
Atropos gives the volume ("p2"), and OFFSET_BYTES, where the volume starts.
The Sleuth Kit 4.12 does not read Btrfs, so this is the independent reading.

Compared, path by path, for every name in use in every subvolume and
snapshot: inode number, type, size (files), link target, and the four
times to the nanosecond. Atropos leaves off the timeline a snapshot's
entries that are the same as in the subvolume the snapshot was taken from
(but for their access time); each of those must be listed by Atropos at
the same place in a subvolume that is not a snapshot, with the inode
number, modified, changed and creation times and size dissect.btrfs gives
the snapshot's copy. dissect.btrfs lists names in use only, so deleted names from old
copies of the tree and inodes no name leads to are not compared here.
Differences name files from the evidence: keep the output out of the
repository unless the input is a public sample.
"""
import sys

from dissect.btrfs import Btrfs

from common import load, report

if len(sys.argv) < 3:
    sys.exit(__doc__)
export, image = sys.argv[1], sys.argv[2]
evid = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else None
part = "/" + sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else ""
offset = int(sys.argv[5]) if len(sys.argv) > 5 else 0


class Shifted:
    """The volume inside a disk image, as a file object starting at zero."""

    def __init__(self, f, off):
        self.f, self.off, self.pos = f, off, 0

    def seek(self, pos, whence=0):
        if whence == 0:
            self.pos = pos
        elif whence == 1:
            self.pos += pos
        else:
            self.f.seek(0, 2)
            self.pos = self.f.tell() - self.off + pos
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        self.f.seek(self.off + self.pos)
        b = self.f.read(n)
        self.pos += len(b)
        return b


LETTERS = (("M", 0), ("A", 1), ("C", 2), ("B", 3))
TYPES = {0o100000: "file", 0o040000: "directory", 0o120000: "symbolic link", 0o010000: "fifo",
         0o020000: "character device", 0o060000: "block device", 0o140000: "socket"}

# Atropos: names in use, by path, with their subvolume, inode and times.
ours = {}
for e in load(export, "btrfs", evid):
    f = e["fields"]
    if f.get("deleted") or f.get("orphan") or not e["macb"]:
        continue
    p = e["path"]
    if part:
        if not p.startswith(part + "/"):
            continue
        p = p[len(part):]
    o = ours.setdefault(p, {"times": {}})
    o.update(inode=f["inode"], type=f["type"], size=f["size"], target=f.get("link_target"), snapshot=f.get("snapshot", False),
             root=f.get("subvolume_root", False))
    for letter, i in LETTERS:
        if e["macb"][i] == letter:
            o["times"][letter] = e["ts_utc_ns"]

# dissect.btrfs: each subvolume walked from its root, at the path its
# name gives from the top level.
theirs = {}
with open(image, "rb") as fh:
    fs = Btrfs(Shifted(fh, offset) if offset else fh)
    for sv in fs.subvolumes():
        base = "/" + (sv.path or "").strip("/")

        def walk(node, path, depth=0):
            if depth > 64:
                return
            for name, child in node.listdir().items():
                if name in (".", ".."):
                    continue
                p = path.rstrip("/") + "/" + name
                try:
                    mode = child.mode
                except Exception:
                    continue  # a subvolume named here: walked as its own
                kind = TYPES.get(mode & 0o170000, "other")
                theirs[p] = {"inode": child.inum if hasattr(child, "inum") else child.inode,
                             "type": kind, "size": child.size if kind == "file" else 0,
                             "target": child.link if kind == "symbolic link" else None,
                             "times": {"M": child.mtime_ns, "A": child.atime_ns, "C": child.ctime_ns, "B": child.otime_ns}}
                if kind == "directory":
                    walk(child, p, depth + 1)

        walk(sv.get("/"), base)

snapshot_roots = [p for p, o in ours.items() if o.get("snapshot") and o.get("root")]
source_roots = ["/"] + [p for p, o in ours.items() if o.get("root") and not o.get("snapshot")]
skipped = 0
followed = []
diffs = []
for p in sorted(set(ours) | set(theirs)):
    a, b = ours.get(p), theirs.get(p)
    if a is None:
        if any(p.startswith(f + "/") for f in followed):
            continue  # inside a subvolume dissect.btrfs followed into (counted below)
        r = next((r for r in snapshot_roots if p.startswith(r + "/")), None)
        if r is not None:
            # A snapshot's entry Atropos leaves off as unchanged: the same
            # inode, times and size must be listed at the same place in a
            # subvolume that is not a snapshot.
            rest = p[len(r):]
            same = [q for q in source_roots if (q.rstrip("/") + rest) in ours and
                    ours[q.rstrip("/") + rest]["inode"] == b["inode"] and
                    all(ours[q.rstrip("/") + rest]["times"].get(k) == b["times"][k] for k in "MCB") and
                    (b["type"] != "file" or ours[q.rstrip("/") + rest]["size"] == b["size"])]
            if any(ours[q.rstrip("/") + rest].get("root") for q in same):
                # A subvolume the snapshot only names: the kernel shows an
                # empty folder (inode 2), and so does Atropos; dissect.btrfs
                # 1.10 follows the name into the subvolume itself.
                followed.append(p)
                continue
            if same:
                skipped += 1
                continue
            diffs.append(f"{p}: left off by Atropos as unchanged, but no subvolume has it the same")
            continue
        diffs.append(f"{p}: listed by dissect.btrfs, not by Atropos")
        continue
    if b is None:
        diffs.append(f"{p}: listed by Atropos, not by dissect.btrfs")
        continue
    if b["type"] != "other" and a["type"] != b["type"]:
        diffs.append(f"{p}: type {a['type']} here, {b['type']} in dissect")
    if a["inode"] != b["inode"]:
        diffs.append(f"{p}: inode {a['inode']} here, {b['inode']} in dissect")
    if b["type"] == "file" and a["size"] != b["size"]:
        diffs.append(f"{p}: size {a['size']} here, {b['size']} in dissect")
    if b["target"] is not None and a["target"] != b["target"]:
        diffs.append(f"{p}: link target {a['target']!r} here, {b['target']!r} in dissect")
    for letter, _ in LETTERS:
        if a["times"].get(letter) != b["times"].get(letter):
            diffs.append(f"{p}: {letter} {a['times'].get(letter)} here, {b['times'].get(letter)} in dissect")

print(f"snapshot entries left off by Atropos as unchanged, each checked: {skipped}")
for f in followed:
    n = sum(1 for p in theirs if p.startswith(f + "/"))
    print(f"{f}: a subvolume the snapshot only names (an empty folder to the kernel and Atropos); dissect.btrfs follows it into the subvolume and lists {n} names inside")
n = report("Btrfs names, inodes and times", "dissect.btrfs", image, f"{len(ours)} names", f"{len(theirs)} names", diffs)
sys.exit(1 if n else 0)
