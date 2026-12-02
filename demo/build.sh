#!/usr/bin/env bash
# Builds the demo case from demo/evidence (see demo/README.md).
#
#   bash demo/build.sh [CASE_DIR]          default ./demo-case
#   ATROPOS=./atropos bash demo/build.sh   use a built binary instead of go run
#
# Then: atropos serve --case demo-case, and open the address it prints.
set -euo pipefail
cd "$(dirname "$0")/.."
case_dir=${1:-demo-case}
atropos=${ATROPOS:-go run .}
if [ -e "$case_dir" ]; then
  echo "$case_dir exists; give another folder or remove it first" >&2
  exit 1
fi
ingest() { $atropos ingest --case "$case_dir" --examiner demo "$@"; }
ingest --host WS-ICARUS --detail time_zone=UTC --detail "clock_offset=3 minutes ahead" \
  --detail ip_addresses=10.1.1.20 --detail other_names=WS-ICARUS.olympus.example demo/evidence/WS-ICARUS
ingest --host SRV-DELPHI --detail time_zone=UTC --detail ip_addresses=10.1.1.50 \
  --detail other_names=SRV-DELPHI.olympus.example demo/evidence/SRV-DELPHI
ingest --host DC-OLYMPUS --detail time_zone=UTC --detail ip_addresses=10.1.1.10 \
  --detail other_names=DC-OLYMPUS.olympus.example demo/evidence/DC-OLYMPUS
# The stick belongs to no computer. FAT records local time with no zone, and
# both computers that wrote to it ran on UTC.
ingest --not-from-host "Kingston DataTraveler 3.0 USB stick, found at WS-ICARUS and imaged" \
  --local-zone UTC demo/evidence/USB-stick
echo
echo "Built $case_dir. Open it with: ${atropos} serve --case $case_dir"
