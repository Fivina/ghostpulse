#!/bin/bash
# Export the unified log of a sysdiagnose, which only Apple's Mac tools can read, and decode the CPU samples a second way.
# usage: decode_mac.sh <unpacked sysdiagnose folder> <decoded output root>
# Reads the sysdiagnose, writes only to <decoded output root>/<sysdiagnose folder name>/. Needs no network.
set -euo pipefail
[ "$(uname)" = Darwin ] || { echo "This step needs a Mac (spindump, log)." >&2; exit 1; }
[ $# -eq 2 ] || { sed -n 2,4p "$0" >&2; exit 1; }
snap=$(cd "$1" && pwd)
out="$2/$(basename "$snap")"
mkdir -p "$out"

if [ -f "$snap/microstackshots" ]; then
  gunzip -c "$snap/microstackshots" > "$out/ms"
  spindump -microstackshots -microstackshots_datastore "$out/ms" -o "$out/cpu_all.txt"
  spindump -microstackshots -microstackshots_io -microstackshots_datastore "$out/ms" -o "$out/io_all.txt"
  # Same decode again from the last boot on: tells "still there" apart from "only in the history".
  dump="$snap/spindump-nosymbols.txt"
  captured=$(awk '/^Date\/Time:/ {split($3, t, "."); print $2 " " t[1] " " $4; exit}' "$dump")
  uptime=$(awk '/^Time Since Boot:/ {sub("s", "", $4); print $4; exit}' "$dump")
  end=$(date -j -f "%Y-%m-%d %H:%M:%S %z" "$captured" +%s)
  boot=$((end - uptime))
  spindump -microstackshots -microstackshots_datastore "$out/ms" \
    -microstackshots_starttime "$boot" -microstackshots_endtime "$((end + 60))" -o "$out/cpu_since_boot.txt"
  spindump -microstackshots -microstackshots_io -microstackshots_datastore "$out/ms" \
    -microstackshots_starttime "$boot" -microstackshots_endtime "$((end + 60))" -o "$out/io_since_boot.txt"
else
  echo "no microstackshots file: the CPU and disk-write checks will say NOT RUN" >&2
fi

if [ -d "$snap/system_logs.logarchive" ]; then
  # /usr/bin/log, because zsh has a builtin with the same name
  /usr/bin/log show --archive "$snap/system_logs.logarchive" --info --debug --style compact \
    --predicate 'subsystem == "com.apple.network" AND eventMessage CONTAINS "attribution:" AND eventMessage CONTAINS "context:"' \
    > "$out/nw_conn_starts.txt"
  # Failed attempts as well: they show an implant that keeps trying while the phone is offline.
  /usr/bin/log show --archive "$snap/system_logs.logarchive" --info --debug --style compact \
    --predicate 'subsystem == "com.apple.network" AND (eventMessage CONTAINS "No network route" OR eventMessage CONTAINS "Network is down")' \
    > "$out/nw_failures.txt"
  # The log prints this Mac's local time without an offset, so record it for the detector.
  date -j -f "%Y-%m-%d %H:%M:%S %z" "$(awk '/^Date\/Time:/ {split($3, t, "."); print $2 " " t[1] " " $4; exit}' "$snap/spindump-nosymbols.txt")" +%z > "$out/nw_timezone.txt"
fi
ls -l "$out"
