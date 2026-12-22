#!/usr/bin/env python3
"""Compare results.json with an answer key kept outside the repo.

usage: validate_case.py results.json expected.json

expected.json: {"<text in the snapshot name>": {"verdict": "...", "status": {"live_js": "FINDING"},
                "cpu": [["process", "uuid start", js, samples]], "text": {"net_upload": ["must appear in the row or its evidence"]}}}
"""
import json
import sys

got = json.load(open(sys.argv[1], encoding="utf-8"))["snapshots"]
want = json.load(open(sys.argv[2], encoding="utf-8"))
bad = total = 0


def check(ok, what):
    global bad, total
    total += 1
    bad += not ok
    print(("ok    " if ok else "WRONG ") + what)


for key, exp in want.items():
    snap = next((s for s in got if key in s["snapshot"]), None)
    check(snap is not None, f"{key}: snapshot present")
    if not snap:
        continue
    if "verdict" in exp:
        check(snap["verdict"] == exp["verdict"], f"{key}: verdict {snap['verdict']} (expected {exp['verdict']})")
    for name, status in exp.get("status", {}).items():
        check(snap["checks"][name]["status"] == status, f"{key}: {name} {snap['checks'][name]['status']} (expected {status})")
    table = snap["checks"]["cpu_js"]["data"].get("table", [])
    for proc, uuid, js, n in exp.get("cpu", []):
        row = next((r for r in table if r["process"] == proc and r["uuid"].startswith(uuid)), None)
        check(bool(row) and (row["js"], row["samples"]) == (js, n), f"{key}: {proc} {uuid} {row and (row['js'], row['samples'])} (expected {js}/{n})")
    for name, texts in exp.get("text", {}).items():
        hay = json.dumps(snap["checks"][name], ensure_ascii=False)
        for t in texts:
            check(t in hay, f"{key}: {name} mentions {t}")
print(f"{total - bad} of {total} match")
sys.exit(bool(bad))
