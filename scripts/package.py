"""Packs one release binary with the licence texts, reproducibly.

    python scripts/package.py STAGE BINARY ARCHIVE MTIME

STAGE is a folder holding what goes beside the binary (LICENSE, README.md,
THIRD_PARTY_NOTICES.md and licenses/). ARCHIVE ends in .zip (Windows) or
.tar.gz. Entries are sorted, owned by nobody and dated MTIME (seconds since
1970, the commit's time), so the same inputs give the same bytes.
"""
import gzip
import io
import os
import sys
import tarfile
import time
import zipfile

stage, binary, archive, mtime = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
top = os.path.basename(archive).rsplit('.zip', 1)[0].rsplit('.tar.gz', 1)[0]

entries = []  # (name inside the archive, path on disk, executable)
for root, dirs, files in os.walk(stage):
    dirs.sort()
    for f in sorted(files):
        p = os.path.join(root, f)
        entries.append((top + '/' + os.path.relpath(p, stage).replace(os.sep, '/'), p, False))
name = 'atropos.exe' if binary.endswith('.exe') else 'atropos'
entries.append((top + '/' + name, binary, True))
entries.sort()

if archive.endswith('.zip'):
    stamp = time.gmtime(max(mtime, 315532800))[:6]  # zip dates start in 1980
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
        for arc, p, exe in entries:
            info = zipfile.ZipInfo(arc, stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = ((0o755 if exe else 0o644) | 0o100000) << 16
            info.create_system = 3
            with open(p, 'rb') as f:
                z.writestr(info, f.read())
else:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as t:
        for arc, p, exe in entries:
            info = tarfile.TarInfo(arc)
            info.size = os.path.getsize(p)
            info.mtime = mtime
            info.mode = 0o755 if exe else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            with open(p, 'rb') as f:
                t.addfile(info, f)
    with open(archive, 'wb') as out:
        with gzip.GzipFile(filename='', mode='wb', fileobj=out, mtime=mtime) as g:
            g.write(buf.getvalue())
