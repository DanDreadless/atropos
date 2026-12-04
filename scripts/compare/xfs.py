"""XFS volumes: Atropos against dissect.xfs (Fox-IT).

    pip install dissect.xfs
    python xfs.py EXPORT.jsonl IMAGE [EVIDENCE_ID] [PARTITION OFFSET_BYTES]

IMAGE is the volume, or a disk holding it: then give PARTITION, the name
Atropos gives the volume ("p1"), and OFFSET_BYTES, where the volume starts
(for a logical volume, where its data starts on the disk; it must be in one
piece). The Sleuth Kit 4.12 does not read XFS, so this is the independent
reading.

Compared, path by path, for every name in use: inode number, type, size
(files), link target, and the four times to the nanosecond. dissect.xfs
lists names in use only, so deleted names and inodes no name leads to are
not compared here. dissect.xfs 3.13 gives version 4 inodes a creation time,
which they do not have (it reads bytes of the inode's data map): the
comparison leaves out creation times on version 4 volumes. Differences name
files from the evidence: keep the output out of the repository unless the
input is a public sample.
"""
import sys

from dissect.xfs import XFS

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
TYPES = {"file": "file", "directory": "directory", "symlink": "symbolic link"}

# Atropos: names in use, their inode and times by MACB letter.
ours = {}
for e in load(export, "xfs", evid):
    f = e["fields"]
    if f.get("deleted") or f.get("orphan") or not e["macb"]:
        continue
    p = e["path"]
    if part:
        if not p.startswith(part + "/"):
            continue
        p = p[len(part):]
    o = ours.setdefault(p, {"times": {}})
    o.update(inode=f["inode"], type=f["type"], size=f["size"], target=f.get("link_target"))
    for letter, i in LETTERS:
        if e["macb"][i] == letter:
            o["times"][letter] = e["ts_utc_ns"]

# dissect.xfs
theirs = {}
with open(image, "rb") as fh:
    fs = XFS(Shifted(fh, offset) if offset else fh)
    v4 = fs.sb.sb_versionnum & 0xF < 5

    def walk(node, path, depth=0):
        if depth > 64:
            return
        for name, child in node.listdir().items():
            if name in (".", ".."):
                continue
            p = path.rstrip("/") + "/" + name
            kind = {0o100000: "file", 0o040000: "directory", 0o120000: "symlink"}.get(child.inode.di_mode & 0o170000, "other")
            t = {"inode": child.inum, "type": TYPES.get(kind, "other"),
                 "size": child.size if kind == "file" else 0,
                 "target": child.link if kind == "symlink" else None,
                 "times": {"M": child.mtime_ns, "A": child.atime_ns, "C": child.ctime_ns}}
            if not v4 and child.crtime_ns:
                t["times"]["B"] = child.crtime_ns
            theirs[p] = t
            if kind == "directory":
                walk(child, p, depth + 1)

    walk(fs.root, "/")

diffs = []
for p in sorted(set(ours) | set(theirs)):
    a, b = ours.get(p), theirs.get(p)
    if a is None:
        diffs.append(f"{p}: listed by dissect.xfs, not by Atropos")
        continue
    if b is None:
        diffs.append(f"{p}: listed by Atropos, not by dissect.xfs")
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

n = report("XFS names, inodes and times", "dissect.xfs", image, f"{len(ours)} names", f"{len(theirs)} names", diffs)
sys.exit(1 if n else 0)
