---
name: implantrace
description: Check an iPhone or iPad sysdiagnose for in-memory spyware or malware by running every forensic method side by side (live JavaScript threads, CPU and disk-write samples, PowerLog uploads, browser crashes, fixed-interval connections, shutdown history, crash reports, packet captures), then combine them with a bundled detector and write a cited report. Use this whenever someone asks whether an iPhone is hacked, infected or clean, mentions a sysdiagnose, microstackshots, PowerLog, DarkSword, Coruna or Pegasus-type spyware, wants to compare snapshots before and after a restart or iOS update, or wants an earlier iPhone finding re-checked, even if they never say "forensics".
---

# Implantrace: iOS implant check

The method lives in one place, the playbook in this repo. This skill only points to it.

The repo root is two folders above this file. Call it `<repo>` and use its full path. On Windows use `py -3` instead of `python3`.

1. Read the playbook in full: `python3 -I <repo>/check.py playbook`
2. Follow it: protect the evidence, then run
   `python3 -I <repo>/check.py check <sysdiagnose> [more ...] --out <new report folder>`
3. Verify the cited lines and write the report as the playbook says. Before explaining a SUPPORTING signal, read
   `python3 -I <repo>/check.py methods`

If `<repo>/check.py` does not exist, this file was copied without its repo. Say so and ask for the repo; do not improvise the check.
