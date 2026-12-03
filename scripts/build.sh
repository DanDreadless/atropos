#!/usr/bin/env bash
# Builds release binaries into dist/ for Windows, Linux and macOS, each also
# packed (zip for Windows, tar.gz otherwise) with LICENSE, README.md,
# THIRD_PARTY_NOTICES.md and licenses/: the licence texts of every module
# compiled in and of Go itself, which their licences require a binary to
# carry. SHA256SUMS lists the archives and the bare binaries.
#
# The build is pure Go (no C compiler needed) and reproducible: the same
# source and Go version give byte-identical binaries and archives (entries
# sorted and dated at the commit's time), so a published hash can be checked
# by rebuilding. Needs Go, git and Python 3.
#
#   bash scripts/build.sh           all platforms
#   bash scripts/build.sh linux     only targets whose name contains "linux"
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="$(sed -n 's/^const ToolVersion = "\(.*\)"/\1/p' internal/store/store.go)"
[ -n "$VERSION" ] || { echo "could not read ToolVersion"; exit 1; }
# The first Python 3 that runs (on Windows, "python3" may be only the
# Microsoft Store's placeholder).
PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null && "$c" -c 'import sys; sys.exit(sys.version_info[0] != 3)' 2>/dev/null; then PY="$c"; break; fi
done
[ -n "$PY" ] || { echo "Python 3 is needed to pack the archives"; exit 1; }
# The commit's author time: the public copy of a commit keeps it (its
# committer time differs), so a rebuild from either gives the same bytes.
MTIME="$(git log -1 --format=%at 2>/dev/null || echo 0)"
unix() { if command -v cygpath >/dev/null; then cygpath -u "$1"; else printf '%s\n' "$1"; fi; }

rm -rf dist && mkdir -p dist/stage/licenses

# The licence texts: each module's own files, and Go's (its standard
# library and time zone data are compiled in).
go list -deps -f '{{with .Module}}{{.Path}}|{{.Dir}}{{end}}' . | sort -u | while IFS='|' read -r mod dir; do
  [ -n "$dir" ] || continue
  [ "$mod" = github.com/DanDreadless/atropos ] && continue
  dir="$(unix "$dir")"
  dest="dist/stage/licenses/$mod"
  mkdir -p "$dest"
  found=0
  for f in "$dir"/*; do
    case "$(basename "$f" | tr '[:upper:]' '[:lower:]')" in
      licen[cs]e*|copying*|notice*|patents*|unlicense*) cp "$f" "$dest/"; found=1 ;;
    esac
  done
  [ "$found" = 1 ] || { echo "no licence file found for $mod in $dir"; exit 1; }
done
# A package compiled in may carry a licence of its own below its module's
# root (klauspost/compress's zstd/internal/xxhash is MIT): copy those too,
# under the package's path.
go list -deps -f '{{with .Module}}{{.Path}}|{{.Dir}}{{end}}|{{.Dir}}' . | sort -u | while IFS='|' read -r mod mdir pdir; do
  [ -n "$mdir" ] && [ -n "$pdir" ] || continue
  [ "$mod" = github.com/DanDreadless/atropos ] && continue
  mdir="$(unix "$mdir")"; pdir="$(unix "$pdir")"
  [ "$pdir" = "$mdir" ] && continue
  rel="${pdir#"$mdir"/}"
  for f in "$pdir"/*; do
    case "$(basename "$f" | tr '[:upper:]' '[:lower:]')" in
      licen[cs]e*|copying*|notice*|patents*|unlicense*) mkdir -p "dist/stage/licenses/$mod/$rel"; cp "$f" "dist/stage/licenses/$mod/$rel/" ;;
    esac
  done
done
[ -f third_party/evtx/PATCHES.md ] && cp third_party/evtx/PATCHES.md dist/stage/licenses/www.velocidex.com/golang/evtx/
GOROOT_DIR="$(unix "$(go env GOROOT)")"
mkdir -p dist/stage/licenses/go
cp "$GOROOT_DIR/LICENSE" "$GOROOT_DIR/PATENTS" dist/stage/licenses/go/
cp LICENSE README.md THIRD_PARTY_NOTICES.md dist/stage/

for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  case "$target" in *"${1:-}"*) ;; *) continue ;; esac
  os="${target%/*}"; arch="${target#*/}"
  name="atropos-$VERSION-$os-$arch"
  out="dist/$name"
  [ "$os" = windows ] && out="$out.exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$out" .
  archive="dist/$name.tar.gz"
  [ "$os" = windows ] && archive="dist/$name.zip"
  "$PY" scripts/package.py dist/stage "$out" "$archive" "$MTIME"
  echo "built $out and $archive"
done
rm -rf dist/stage
(cd dist && sha256sum atropos-* > SHA256SUMS && cat SHA256SUMS)
