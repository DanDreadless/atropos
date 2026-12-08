#!/usr/bin/env bash
# Fetches public sample artefacts with known answers into testdata/ (gitignored).
# Samples come from the dependency module cache and three public repositories;
# check each source's licence before committing any of them.
#
#   testdata/prefetch/<os>/*.pf     EricZimmerman/Prefetch test files (incl. Bad/)
#   testdata/prefetch-golden/       Velocidex/go-prefetch expected output for four of them
#   testdata/ewf/, testdata/vss/    log2timeline/dfvfs test images
#   testdata/hivelog/               dirty hives and their logs from msuhanov/yarp and mkorman90/regipy
#   testdata/evtx-attack/           sbousseaden/EVTX-ATTACK-SAMPLES
#   testdata/macos/plist/           property lists from log2timeline/plaso
#   testdata/macos/fsevents/, sqlite/  file system event log pages and macOS databases, also plaso's
set -euo pipefail
cd "$(dirname "$0")/.."
go mod download
M="$(go env GOMODCACHE)/www.velocidex.com/golang"
mkdir -p testdata/shimcache testdata/prefetch testdata/prefetch-golden
cp "$M"/evtx@v0.2.0/testdata/Security.evtx testdata/
cp "$M"/regparser@*/testdata/NTUSER.DAT testdata/
cp "$M"/regparser@*/appcompatcache/test_data/*.bin testdata/shimcache/
cp "$M"/go-ntfs@v0.2.1/parser/test_data/test.ntfs.dd testdata/
cp "$M"/go-ese@v0.2.0/testdata/SRUM/SRUDB.dat testdata/
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
git clone -q --depth 1 https://github.com/Velocidex/go-prefetch "$T/go-prefetch"
cp "$T"/go-prefetch/fixtures/*.golden testdata/prefetch-golden/
git clone -q --depth 1 https://github.com/EricZimmerman/Prefetch "$T/ez"
cp -r "$T"/ez/Prefetch.Test/TestFiles/. testdata/prefetch/
# E01 images made by ewfacquire (one whole, one split in two) and a volume
# with two shadow copies, from the dfVFS project's test data (Apache-2.0).
mkdir -p testdata/ewf testdata/vss
D=https://raw.githubusercontent.com/log2timeline/dfvfs/main/test_data
for f in ext2.E01 ext2.split.E01 ext2.split.E02; do curl -fsSL -o "testdata/ewf/$f" "$D/$f"; done
curl -fsSL -o testdata/vss/vss.raw "$D/vss.raw"
# Registry hives left dirty, with their transaction logs: yarp's test hives
# (GPL-3.0; among them two hives as Windows itself recovered them) and real
# Windows 10 hives from regipy's tests (MIT, xz-compressed).
Y=https://raw.githubusercontent.com/msuhanov/yarp/master/hives_for_tests
for f in NewDirtyHive1/NewDirtyHive NewDirtyHive1/NewDirtyHive.LOG1 NewDirtyHive1/NewDirtyHive.LOG2 NewDirtyHive1/RecoveredHive_Windows10 \
         OldDirtyHive/OldDirtyHive OldDirtyHive/OldDirtyHive.LOG1 OldDirtyHive/RecoveredHive_Windows7 \
         BadLogHive3/BadLogHive BadLogHive3/BadLogHive.LOG1 BadLogHive3/BadLogHive.LOG2 TruncatedDirtyHive          deleted/DeletedDataHive deleted/DeletedTreeHive deleted/DeletedTreeNoRootFlagHive deleted/DeletedTreePartialPathHive deleted/RemnantsHive; do
  mkdir -p "testdata/hivelog/yarp/$(dirname "$f")"; curl -fsSL -o "testdata/hivelog/yarp/$f" "$Y/${f#deleted/}"
done
R=https://raw.githubusercontent.com/mkorman90/regipy/master/regipy_tests/data
mkdir -p testdata/hivelog/regipy
for f in SYSTEM_B SYSTEM_B.LOG1 SYSTEM_B.LOG2 UsrClass.dat UsrClass.dat.LOG1 UsrClass.dat.LOG2 \
         transactions_NTUSER.DAT transactions_ntuser.dat.log1 transactions_ntuser.dat.log2; do
  curl -fsSL "$R/$f.xz" | xz -dc > "testdata/hivelog/regipy/$f"
done
# The EVTX-ATTACK-SAMPLES set (GPL-3.0): 278 event logs from many channels,
# most saved from larger logs, which rewrites their record headers.
mkdir -p testdata/vdisk
for f in ntfs-fixed.vhd ntfs-dynamic.vhd ntfs-differential.vhd ntfs-parent.vhd ntfs-fixed.vhdx ntfs-dynamic.vhdx          ntfs-differential.vhdx ntfs-parent.vhdx ext2.vmdk; do
  curl -fsSL -o "testdata/vdisk/$f" "$D/$f"
done
# FAT: a FAT12 volume, and a FAT disk as differencing VHD and VHDX with
# their parents, from dfVFS (Apache-2.0).
mkdir -p testdata/fat
for f in fat12.raw fat-parent.vhd fat-differential.vhd fat-parent.vhdx fat-differential.vhdx; do
  curl -fsSL -o "testdata/fat/$f" "$D/$f"
done
# ext2 and ext4 volumes from dfVFS (Apache-2.0).
mkdir -p testdata/ext
for f in ext2.raw ext4.raw; do curl -fsSL -o "testdata/ext/$f" "$D/$f"; done
# An XFS volume from dfVFS (Apache-2.0).
mkdir -p testdata/xfs
curl -fsSL -o testdata/xfs/xfs.raw "$D/xfs.raw"
# HFS+ volumes from dfVFS (Apache-2.0): one on its own, one in an Apple
# Partition Map disk, and a plain HFS (Mac OS Standard) volume, which is
# named and not read.
mkdir -p testdata/macos/hfs
for f in hfsplus.raw apm.dmg hfs.raw; do curl -fsSL -o "testdata/macos/hfs/$f" "$D/$f"; done
# APFS from dfVFS (Apache-2.0): a container with one volume, and a GPT
# disk whose container holds one encrypted volume, which is named and not
# opened.
mkdir -p testdata/macos/apfs
for f in apfs.raw apfs_encrypted.dmg; do curl -fsSL -o "testdata/macos/apfs/$f" "$D/$f"; done
# Apple disk images from dfVFS (Apache-2.0), made by hdiutil: a zlib
# UDIF image and a sparse image, each a GPT disk with an HFS+ volume.
mkdir -p testdata/macos/dmg
for f in hfsplus_zlib.dmg hfsplus.sparseimage; do curl -fsSL -o "testdata/macos/dmg/$f" "$D/$f"; done
# Sparse bundles made by hdiutil, as folders: Beacon's installer bundle
# (an HFS+ disk; GPL-3.0, test data only), sparsebundle-utils' test bundles
# (FAT with no partition table and with a "mapped" folder, exFAT on GPT, and
# one encrypted), and the tokens of two encrypted bundles from openwall's
# john-samples. Pinned to commits.
bundle() { # repo commit path files...
  local repo=$1 commit=$2 path=$3; shift 3
  local to="testdata/macos/sparsebundle/$(basename "$path")"
  for f in "$@"; do
    mkdir -p "$(dirname "$to/$f")"
    curl -fsSL -o "$to/$f" "https://raw.githubusercontent.com/$repo/$commit/$(echo "$path/$f" | sed 's/ /%20/g')"
  done
}
bundle thommcgrath/Beacon 3b8a18147970cfd07e6740f22d471e4ae0321b18 "Installers/Mac/Beacon.sparsebundle"   Info.plist Info.bckup token bands/0 bands/17 bands/1e bands/3e bands/80
SU=8f0f8f2ef2a7bc94b7ed9b50a97e0443a41226b6
bundle fmckeogh/sparsebundle-utils $SU data/none-fat.sparsebundle Info.plist Info.bckup token bands/0 bands/5 bands/b mapped/0 mapped/5 mapped/b
bundle fmckeogh/sparsebundle-utils $SU data/gpt-exfat.sparsebundle Info.plist Info.bckup token bands/0 bands/5 bands/6 bands/b mapped/0 mapped/5 mapped/6 mapped/b
bundle fmckeogh/sparsebundle-utils $SU data/none-fat-aes128.sparsebundle Info.plist Info.bckup token bands/0
for v in 1 2; do bundle openwall/john-samples a2f3a3ed7819ce94f8280b0bbfc23ba576817cce "Apple_DMG/testimage.AES-128.64k.header_v$v.sparsebundle" Info.plist token bands/0; done
# An LZVN stream, an LZFSE block and an ADC stream, from libfmos's tests (libyal, LGPL;
# commit c229232).
mkdir -p testdata/lzfse
for f in lzvn.1 lzfse.1 adc.1; do
  curl -fsSL -o "testdata/lzfse/$f" "https://raw.githubusercontent.com/libyal/libfmos/c229232/tests/data/$f"
done
# Windows Search indexes (Windows.db and Windows.edb) and the reports SIDR
# makes of them, from Stroz Friedberg's SIDR project (Apache-2.0).
mkdir -p testdata/winsearch
S=https://raw.githubusercontent.com/strozfriedberg/sidr/main/tests
curl -fsSL -o testdata/winsearch/Windows.db "$S/testdata/Windows.db"
curl -fsSL -o testdata/winsearch/Windows.edb "$S/testdata/Windows.edb"
for h in DESKTOP-O47KVAD DESKTOP-80RDGLC; do for k in File Activity_History Internet_History; do
  curl -fsSL -o "testdata/winsearch/${h}_${k}_Report.json" "$S/goldenfiles/${h}_${k}_Report.json"
done; done
# Apple property lists, binary and XML, from plaso's test data (Apache-2.0):
# Safari's downloads and history, install history, launchd jobs, login
# items, an NSKeyedArchiver archive, and signed, truncated and odd ones.
mkdir -p testdata/macos/plist
P=https://raw.githubusercontent.com/log2timeline/plaso/main/test_data/plist
for f in Downloads.plist History.plist InstallHistory.plist NSKeyedArchiver.plist StartupParameters.plist VolumeConfiguration.plist \
         com.apple.HIToolbox.plist com.apple.SoftwareUpdate.plist com.apple.TimeMachine.plist com.apple.airport.preferences.plist \
         com.apple.bluetooth.plist com.apple.coreservices.appleidauthenticationinfo.ABC0ABC1-ABC0-ABC0-ABC0-ABC0ABC1ABC2.plist \
         com.apple.iPod.plist com.apple.loginitems.plist com.apple.networkextension.uuidcache.plist com.apple.security.KCN.plist \
         com.apple.spotlight.plist embedded_plist.xml empty.plist launchd.minimal.plist launchd.noprogram.plist launchd.plist \
         leading_whitespace.plist loginwindow.plist nobody.plist org.cups.printers.plist signed.plist signed_truncated.plist \
         truncated.plist user.plist; do
  curl -fsSL -o "testdata/macos/plist/$f" "$P/$f"
done
# Two pages of the file system event log (versions 1 and 2, gzip as on
# disk) and macOS SQLite databases, from plaso's test data (Apache-2.0).
mkdir -p testdata/macos/fsevents testdata/macos/sqlite
P=https://raw.githubusercontent.com/log2timeline/plaso/main/test_data
for f in fsevents-00000000001a0b79 fsevents-0000000002d89b58; do curl -fsSL -o "testdata/macos/fsevents/$f" "$P/fsevents/$f"; done
for f in macos/TCC-test.db macos/knowledgec-10.13.db macos/knowledgec-10.14.db macos/application_usage.sqlite \
         safari/History.db sqlite/quarantine.db mac_notificationcenter.db; do
  curl -fsSL -o "testdata/macos/sqlite/$(basename "$f")" "$P/$f"
done
python3 scripts/fetch_evtx_attack.py 2>/dev/null || python scripts/fetch_evtx_attack.py
chmod -R u+w testdata
echo "testdata: $(find testdata -type f | wc -l) files"
