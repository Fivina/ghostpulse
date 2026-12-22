"""Run every sysdiagnose implant check side by side and write one report.

usage: implantrace check SNAPSHOT [SNAPSHOT ...] --out DIR [--decoded DIR] [--pcap FILE ...]

SNAPSHOT   an unpacked sysdiagnose folder, or the .tar.gz (only needed files are unpacked into --out)
--decoded  optional folder written by decode_mac.sh: <decoded>/<sysdiagnose folder name>/{nw_conn_starts,nw_failures,cpu_all,io_all}.txt
--pcap     optional .pcapng live captures (pymobiledevice3 / pcapd format with process names)

Standard library only. Reads evidence, never writes to it, never uses the network.
"""
import argparse
import collections
import datetime as dt
import gzip
import json
import os
import re
import socket
import sqlite3
import statistics
import struct
import sys
import tarfile
import uuid
import zlib
from pathlib import Path


class InputError(ValueError):
    """The input cannot be checked. Nothing was concluded about the phone."""


FINDING, SUPPORT, CLEAR, NOCOV, NOTRUN = \
    "FINDING", "SUPPORTING", "CLEAR", "NOT COVERED", "NOT RUN"

METHODS = [
    ("processes", "Running programs outside system locations"),
    ("shutdown", "Shutdown history / unclean restart"),
    ("live_js", "JavaScript threads live in system processes"),
    ("cpu_js", "JavaScript in CPU samples (history)"),
    ("write_js", "JavaScript in disk-write samples (history)"),
    ("net_upload", "Sudden uploads by system processes (PowerLog)"),
    ("disk_burst", "Disk bursts of the flagged processes (PowerLog)"),
    ("webkit_crash", "Browser-engine crashes (PowerLog)"),
    ("beacon", "Fixed-interval connections (unified log)"),
    ("crash_reports", "Crashes that left no crash report"),
]

# Apple processes seen running JavaScript legitimately. Basis: ONE device (iOS 18.4 beta and 27.3).
# Extend only with evidence from clean phones; every entry is also a place an implant could hide.
ALLOW_JS = {"amsengagementd", "HeuristicInterpreter", "reversetemplated", "maild"}
# Always judged as system processes, whatever an app list or a missing path says.
CORE = {"SpringBoard", "backboardd", "mediaplaybackd", "securityd", "configd", "wifid", "powerd", "imagent", "UserEventAgent",
        "locationd", "mDNSResponder", "identityservicesd", "CommCenter", "launchd", "kernel_task"}
BROWSER = re.compile(r"WebKit|MobileSafari|SafariViewService|SafariBookmarks|WebContent", re.I)
SYSTEM_ROOTS = ("/System/", "/usr/", "/sbin/", "/bin/", "/private/preboot/Cryptexes", "/kernel", "/Applications/")
APP_ROOTS = ("/var/containers/Bundle/Application", "/private/var/containers/Bundle/Application")
FRAME = re.compile(r"^(\s+)\*?(\d+)\s+(.*)$")
IMAGE = re.compile(r"\(([^()]+?) \+ (\d+)\)")
MB = 1_000_000


def fmt(t):
    return t.strftime("%Y-%m-%d %H:%M:%S") if t else "?"


def cite(path, line, text):
    return {"where": f"{path}:{line}", "text": text.strip()[:260]}


def numbered(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        yield from enumerate(fh, 1)


def result(status, summary, evidence=(), **data):
    return {"status": status, "summary": summary, "evidence": list(evidence), "data": data}


# ---------------------------------------------------------------- input

def unpack(tgz, out):
    """Extract only the files the checks read. filter='data' blocks path escapes and links."""
    want = re.compile(r"^[^/]+/(ps\.txt|microstackshots|spindump-nosymbols\.txt|logs/powerlogs/[^/]+\.PLSQL|"
                      r"system_logs\.logarchive/Extra/shutdown[^/]*\.log|crashes_and_spins/.*\.ips)$")
    dest = Path(out) / "unpacked"
    dest.mkdir(parents=True, exist_ok=True)
    top = None
    try:
        with tarfile.open(tgz, "r:gz") as tar:
            for m in tar:
                name = m.name[2:] if m.name.startswith("./") else m.name
                if m.isfile() and want.match(name) and not Path(name).name.startswith("._"):  # ._ files hold Mac metadata
                    top = name.split("/")[0]
                    tar.extract(m, dest, filter="data")
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error) as e:
        raise InputError(f"{tgz}: damaged or not a .tar.gz ({e})") from e
    if not top:
        raise InputError(f"{tgz}: no sysdiagnose files found inside")
    return dest / top


class Snapshot:
    def __init__(self, path, decoded_root):
        self.path = Path(path)
        self.name = self.path.name
        self.decoded = Path(decoded_root) / self.name if decoded_root else None
        self.capture = self.boot = None
        self.tz = dt.timezone.utc
        self.os = "?"
        self.procs = []
        self.kinds = {}
        self.app_names = set()  # installed apps and extensions from PowerLog; many are closed at capture time
        self.spindump = self.path / "spindump-nosymbols.txt"
        if self.spindump.is_file():
            self._parse_spindump()
        self._paths_from_shutdown_log()

    @property
    def label(self):
        return self.capture.strftime("%d %b %H:%M") if self.capture else self.name[:28]

    def full_name(self, name):
        """Raw samples cut process names to 16 characters. Give the full name back if exactly one known name fits."""
        if len(name) != 16:
            return name
        fits = {n for n in {*self.kinds, *ALLOW_JS, *CORE, *self.app_names} if n.startswith(name)}
        return fits.pop() if len(fits) == 1 else name

    def local(self, unix):
        return dt.datetime.fromtimestamp(unix, self.tz).replace(tzinfo=None)

    def decoded_file(self, name):
        f = self.decoded / name if self.decoded else None
        return f if f and f.is_file() and f.stat().st_size else None

    def _parse_spindump(self):
        cur = thread = None
        with open(self.spindump, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if n < 40:
                    m = re.match(r"Date/Time:\s+(\S+ \S+) ([+-]\d\d)(\d\d)", line)
                    if m:
                        self.capture = dt.datetime.fromisoformat(m[1])
                        sign = -1 if m[2][0] == "-" else 1
                        self.tz = dt.timezone(sign * dt.timedelta(hours=int(m[2][1:]), minutes=int(m[3])))
                    m = re.match(r"OS Version:\s+(.+)", line)
                    if m:
                        self.os = m[1].strip()
                    m = re.match(r"Time Since Boot:\s+(\d+)s", line)
                    if m and self.capture:
                        self.boot = self.capture - dt.timedelta(seconds=int(m[1]))
                m = re.match(r"Process:\s+(.*) \[(\d+)\]", line)
                if m:
                    cur = {"name": m[1], "pid": int(m[2]), "path": "", "js": []}
                    self.procs.append(cur)
                    thread = None
                elif cur is None:
                    continue
                elif line.startswith("Path:") and not cur["path"]:
                    cur["path"] = line[5:].strip()
                elif line.startswith("  Thread 0x"):
                    thread = (n, line.strip())
                elif line.startswith("  Binary Images:"):
                    thread = None
                elif thread and "(JavaScriptCore + " in line:
                    cur["js"].append({"thread_line": thread[0], "thread": thread[1], "line": n, "text": line.strip()})
                    thread = None  # one hit per thread is enough
        for p in self.procs:
            p["kind"] = classify(p["name"], p["path"])
            if self.kinds.get(p["name"]) != "foreign":  # one foreign copy is enough to distrust the name in the samples
                self.kinds[p["name"]] = p["kind"]

    def _paths_from_shutdown_log(self):
        """The shutdown log names programs with full paths, which identifies some that were closed at capture."""
        for f in (self.path / "system_logs.logarchive" / "Extra").glob("shutdown*.log"):
            for path in set(re.findall(r"remaining client pid: \d+ \((/.*)\)", f.read_text(encoding="utf-8", errors="replace"))):
                path = re.sub(r"/[0-9A-F-]{36}$", "", path)
                name = path.rsplit("/", 1)[-1]
                if self.kinds.get(name, "unknown") == "unknown" or classify(name, path) == "foreign":
                    self.kinds[name] = classify(name, path)

    def kind(self, name):
        """browser / app / allowed / system / unknown, using the path this snapshot recorded."""
        if self.kinds.get(name) == "foreign":
            return "system" if name in CORE else "unknown"
        if BROWSER.search(name):
            return "browser"
        if name in ALLOW_JS:
            return "allowed"
        if name in CORE:
            return "system"
        if self.kinds.get(name, "unknown") != "unknown":
            return self.kinds[name]
        low = name.lower().removeprefix("com.apple.")
        for known, k in self.kinds.items():
            if k not in ("unknown", "foreign") and known.lower().removeprefix("com.apple.") == low:
                return k
        if name in self.app_names:
            return "app"
        return "system" if name.startswith("com.apple.") else "unknown"


def classify(name, path):
    """A path outside the system and app folders is "foreign" whatever the name says: anyone can call a program maild."""
    if path.startswith("/") and not path.startswith(SYSTEM_ROOTS + APP_ROOTS):
        return "foreign"
    if BROWSER.search(name) or BROWSER.search(path):
        return "browser"
    if name in ALLOW_JS:
        return "allowed"
    if path.startswith(APP_ROOTS) or path.startswith("/Applications/"):
        return "app"
    return "system" if path.startswith(SYSTEM_ROOTS) or name == "kernel_task" else "unknown"


# ---------------------------------------------------------------- checks on plain files

def check_processes(s):
    f = s.path / "ps.txt"
    if not f.is_file():
        return result(NOCOV, "ps.txt is missing")
    odd, bare, total = [], 0, 0
    for n, line in numbered(f):
        m = re.search(r"\s\d+:\d\d\.\d\d\s+(\S.*)$", line)
        if not m:
            continue
        total += 1
        cmd = m[1]
        if not cmd.startswith("/"):
            bare += 1
        elif not cmd.startswith(SYSTEM_ROOTS + APP_ROOTS):
            odd.append(cite("ps.txt", n, cmd))
    if not total:
        return result(NOCOV, "ps.txt has no readable process lines")
    note = f"{total} processes, {bare} printed without a path"
    if odd:
        return result(SUPPORT, f"{len(odd)} outside system and app folders ({note})", odd[:20])
    return result(CLEAR, f"none ({note})")


def check_shutdown(s):
    logs = sorted((s.path / "system_logs.logarchive" / "Extra").glob("shutdown*.log"))
    if not logs or not s.boot:
        return result(NOCOV, "shutdown log or boot time is missing")
    terms, odd = [], []
    for f in logs:
        for n, line in numbered(f):
            m = re.match(r"SIGTERM: \[(\d+)\]", line)
            if m:
                terms.append((int(m[1]), f.name, n, line))
            m = re.search(r"remaining client pid: \d+ \((/.*)\)", line)
            if m and not m[1].startswith(SYSTEM_ROOTS + APP_ROOTS):
                odd.append(cite(f.name, n, line))
    if odd:
        return result(SUPPORT, f"{len(odd)} program(s) outside system folders delayed a shutdown", odd[:20])
    before = [t for t in terms if s.local(t[0]) <= s.boot + dt.timedelta(minutes=1)]
    if not before:
        return result(NOCOV, "no shutdown entry before the last boot")
    last = max(before)
    when = s.local(last[0])
    ev = [cite(last[1], last[2], f"{last[3].strip()}  = {fmt(when)} local")]
    # An iOS update can keep the phone off for several minutes; longer gaps are not a matching shutdown.
    gap = s.boot - when
    if gap > dt.timedelta(minutes=60):
        return result(SUPPORT, f"last boot {fmt(s.boot)} has no orderly shutdown within the hour before it "
                      f"(last one {fmt(when)}): forced restart, crash, or the phone was simply off", ev)
    return result(CLEAR, f"last boot {fmt(s.boot)} follows an orderly shutdown", ev)


def check_live_js(s):
    if not s.procs:
        return result(NOCOV, "spindump-nosymbols.txt is missing or empty")
    bad, odd, control, allowed = [], [], 0, set()
    for p in s.procs:
        if not p["js"]:
            continue
        k = p["kind"] if p["kind"] in ("browser", "allowed", "app") and p["name"] not in CORE else s.kind(p["name"])
        if p["kind"] == "foreign":
            k = "system" if p["name"] in CORE else "unknown"
        if k == "browser":
            control += 1
        elif k == "allowed":
            allowed.add(p["name"])
        elif k != "app":
            (bad if k == "system" else odd).append(p)
    where = lambda p: f" from {p['path']}" if p["kind"] == "foreign" else ""
    ev = [cite("spindump-nosymbols.txt", j["thread_line"], f"{p['name']} [{p['pid']}]{where(p)} {j['thread']}  ->  {j['text']}")
          for p in bad + odd for j in p["js"]]
    data = {"processes": sorted({p["name"] for p in bad}), "browser_controls": control, "allowed": sorted(allowed)}
    if bad:
        return result(FINDING, "running at capture time in " + ", ".join(data["processes"]), ev, **data)
    if odd:
        return result(SUPPORT, "in processes this tool cannot classify: " + ", ".join(sorted({p["name"] + where(p) for p in odd})), ev, **data)
    seen = f"control: {control} browser process(es) with JavaScript" if control else "no browser process was running as a control"
    return result(CLEAR, f"none in {len(s.procs)} processes ({seen})", **data)


# ---------------------------------------------------------------- CPU and disk-write samples: raw, or decoded on a Mac

def phone_time(text, tz):
    """'2030-01-10 12:00:00.000 +0100' as naive local time of the phone."""
    t = dt.datetime.fromisoformat(text[:23])
    m = re.search(r" ([+-])(\d\d)(\d\d)$", text)
    if not (m and tz):
        return t
    off = dt.timedelta(hours=int(m[2]), minutes=int(m[3])) * (-1 if m[1] == "-" else 1)
    return t.replace(tzinfo=dt.timezone(off)).astimezone(tz).replace(tzinfo=None)


def parse_samples(path, tz=None):
    """Sections of a `spindump -microstackshots` report. Keyed by name AND UUID: after an iOS update the
    old and the new binary are separate sections, and only one of them may contain the injected code.
    Times carry the decoding Mac's UTC offset; `tz` converts them to the phone's."""
    out, cur, stack = [], None, []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if line.startswith("Powerstats for:"):
                cur = {"name": re.sub(r" \[\d+\]$", "", line.split(":", 1)[1].strip()), "uuid": "", "line": n,
                       "samples": 0, "js": 0, "js_sql": 0, "js_line": None, "js_text": "", "start": None, "end": None}
                out.append(cur)
                stack = []
                continue
            if cur is None:
                continue
            m = re.match(r"(UUID|Num samples|Start time|End time):\s+(\S+(?: \S+)?(?: [+-]\d{4})?)", line)
            if m:
                if m[1] == "UUID":
                    cur["uuid"] = cur["uuid"] or m[2].split()[0]
                elif m[1] == "Num samples":
                    cur["samples"] = cur["samples"] or int(m[2].split()[0])
                else:
                    key = m[1].split()[0].lower()
                    cur[key] = cur[key] or phone_time(m[2], tz)
                continue
            m = FRAME.match(line)
            if not m or not (m[3].startswith(("???", "<")) or "(" in m[3]):
                continue
            indent, count = len(m[1]), int(m[2])
            img = IMAGE.search(m[3])
            img = img[1] if img else ""
            while stack and stack[-1][0] >= indent:
                stack.pop()
            in_js = stack[-1][1] if stack else False
            in_sql = stack[-1][2] if stack else False
            js = img == "JavaScriptCore"
            if js and not in_js:  # count a sample once, at its outermost JavaScript frame
                cur["js"] += count
                if cur["js_line"] is None:
                    cur["js_line"], cur["js_text"] = n, line.strip()
            sql = in_js and img == "libsqlite3.dylib"
            if sql and not in_sql:
                cur["js_sql"] += count
            stack.append((indent, in_js or js, in_sql or sql))
    return out


def library_ranges(spindump):
    """{shared cache UUID: {library: (start, end)}}, relative to the start of the cache. spindump prints both the slid
    start of the cache and the slid range of each library, so no Apple tool or symbol file is needed."""
    base, out = {}, {}
    if not spindump.is_file():
        return out
    for _, line in numbered(spindump):
        m = re.match(r"Shared Cache:\s+(\S{36}) slid base address 0x([0-9a-f]+)", line)
        if m:  # header first, then once per process; the image list that follows belongs to the process above it
            current = m[1]
            base[current] = int(m[2], 16)
            out.setdefault(current, {})
            continue
        m = re.match(r"\s+0x([0-9a-f]+) -\s+0x([0-9a-f]+)\s+(JavaScriptCore|libsqlite3\.dylib)\s", line)
        if m and base and "/usr/lib/" + m[3] in line or m and base and "/System/Library/Frameworks/JavaScriptCore" in line:
            out[current].setdefault(m[3], (int(m[1], 16) - base[current], int(m[2], 16) - base[current]))
    return out


REC, TASK, THREAD = (struct.pack("<I", x) for x in (0x31C54011, 0xDECAFBAD, 0xFEEDFACE))


def read_raw(path):
    """Single samples of the microstackshots file. The format is undocumented; the reader was checked against spindump
    decodes of iOS 18.4 beta and 27.3. Yields (offset, unix time, is_disk_write, pid, name, thread, cache UUID, cache base, frames)."""
    data = gzip.open(path).read()
    at = data.find(REC)
    while at >= 0:
        nxt = data.find(REC, at + 4)
        rec = data[at:nxt if nxt > 0 else len(data)]
        t = rec.find(TASK)
        h = rec.find(THREAD, t + 100) if 0 <= t <= 40 else -1
        if h > 0 and len(rec) >= h + 36:
            _, sec, usec, flags = struct.unpack_from("<IQQB", rec, 4)
            pid = struct.unpack_from("<i", rec, t + 4)[0]
            cache = str(uuid.UUID(bytes=rec[t + 32:t + 48])).upper()
            slide = struct.unpack_from("<Q", rec, t + 48)[0]
            name = rec[t + 100:t + 133].split(b"\0")[0].decode("latin1")
            users = struct.unpack_from("<I", rec, h + 8)[0]
            thread = struct.unpack_from("<Q", rec, h + 28)[0]
            frames = struct.unpack_from(f"<{users}Q", rec, len(rec) - 8 * users) if users and 8 * users < len(rec) - h else ()
            yield at, sec + usec / 1e6, bool(flags & 8), pid, name, thread, cache, 0x180000000 + slide, frames
        at = nxt


def load_raw(s, maps):
    """Raw samples as the same kind of sections parse_samples gives, plus the exact JavaScript times per process."""
    s.raw, s.js_times, s.unmapped = {}, {}, 0
    s.since_boot = None  # readable samples per process since the last boot
    f = s.path / "microstackshots"
    if not f.is_file():
        return
    try:
        samples = sorted(read_raw(f), key=lambda x: x[1])
    except (OSError, EOFError, struct.error, ValueError):
        return
    secs = {False: {}, True: {}}
    s.since_boot = collections.Counter()
    for off, t, io, pid, name, thread, cache, base, frames in samples:
        name = s.full_name(name)
        when = s.local(t)
        libs = maps.get(cache)
        if libs is None and cache != str(uuid.UUID(int=0)) and s.kind(name) == "system":
            s.unmapped += 1
        x = secs[io].setdefault((name, cache), {"name": name, "uuid": cache, "line": off, "samples": 0, "js": 0, "js_sql": 0,
                                                "js_line": None, "js_text": "", "start": when, "end": when})
        x["samples"] += 1
        x["end"] = when
        if s.boot and when >= s.boot and libs and "JavaScriptCore" in libs:
            s.since_boot[name] += 1
        inside = lambda lib: [i for i, a in enumerate(frames) if libs and lib in libs and libs[lib][0] <= a - base <= libs[lib][1]]
        js = inside("JavaScriptCore")
        times = s.js_times.setdefault(name, {"before": 0, "last_without": None, "first": None, "last": None})
        if not js:
            if times["first"] is None:
                times["before"] += 1
                times["last_without"] = when
            continue
        x["js"] += 1
        x["js_sql"] += any(i < js[-1] for i in inside("libsqlite3.dylib"))  # frames run from the innermost outwards
        hit = {"time": when, "unix": t, "offset": off, "pid": pid, "thread": f"0x{thread:x}", "kind": "disk write" if io else "CPU"}
        times["first"] = times["first"] or hit
        times["last"] = hit
        if x["js_line"] is None:
            x["js_line"] = off
            x["js_text"] = f"first at {when:%Y-%m-%d %H:%M:%S.%f}"[:-3] + f", pid {pid}, thread 0x{thread:x}, {len(js)} JavaScriptCore frames"
    s.raw = {io: list(v.values()) for io, v in secs.items()}


def check_samples(s, filename, what):
    f = s.decoded_file(filename)
    raw = not f
    if raw:
        secs = s.raw.get(filename.startswith("io"), [])
        if not secs:
            return result(NOTRUN, f"no readable microstackshots file, and no {filename} from decode_mac.sh")
        filename = "microstackshots (decompressed) offset"
    else:
        secs = parse_samples(f, s.tz)
        if not secs:
            return result(NOCOV, f"{filename} contains no samples")
    bad, odd, control, total = [], [], [0, 0], 0
    table = []
    for x in secs:
        k = s.kind(x["name"])
        total += x["samples"]
        if k == "browser":
            control[0] += x["js"]
            control[1] += x["samples"]
        when = "before the last boot" if x["end"] and s.boot and x["end"] < s.boot else \
               "since the last boot" if x["start"] and s.boot and x["start"] >= s.boot else "spans the last boot"
        row = {"process": x["name"], "uuid": x["uuid"], "kind": k, "js": x["js"], "samples": x["samples"],
               "js_sqlite": x["js_sql"], "first": fmt(x["start"]), "last": fmt(x["end"]), "timing": when, "line": x["line"]}
        table.append(row)
        if x["js"] and k in ("system", "unknown"):
            (bad if k == "system" else odd).append((x, row))
    starts = [x["start"] for x in secs if x["start"]]
    ends = [x["end"] for x in secs if x["end"]]
    window = f"{fmt(min(starts))} to {fmt(max(ends))}" if starts and ends else "unknown window"
    for x, r in bad + odd:
        last = (s.js_times.get(x["name"]) or {}).get("last")
        if r["timing"] == "spans the last boot" and last and s.boot:  # single samples settle it exactly
            r["timing"] = "since the last boot" if last["time"] >= s.boot else "before the last boot"
    if not raw and any(r["timing"] == "spans the last boot" for _, r in bad + odd):
        recent_file = filename.replace("_all", "_since_boot")
        recent = s.decoded_file(recent_file)
        rs = parse_samples(recent, s.tz) if recent else []
        if rs:  # an empty decode settles nothing
            js_now = {(x["name"], x["uuid"]) for x in rs if x["js"]}
            for x, r in bad + odd:
                if r["timing"] == "spans the last boot":
                    r["timing"] = "since the last boot" if (x["name"], x["uuid"]) in js_now else "before the last boot"
    ev = [cite(filename, x["js_line"], f"{x['name']} {x['uuid'][:8]}: {x['js']} of {x['samples']} {what}, {x['js_sql']} via SQLite, "
               f"section {r['first']} to {r['last']} ({r['timing']}): {x['js_text']}") for x, r in bad or odd]
    unnamed = sorted({x["name"] for x, _ in odd})
    data = {"processes": sorted({x["name"] for x, _ in bad}), "unidentified": unnamed, "table": table, "window": window,
            "timing": sorted({r["timing"] for _, r in bad}), "control": control}
    ctl = f"control: browsers {control[0]} of {control[1]}"
    if bad:
        return result(FINDING, "; ".join(f"{x['name']} {x['js']}/{x['samples']} ({r['timing']})" for x, r in bad) + f". {ctl}"
                      + (f". Not part of the finding, could not be identified: {', '.join(unnamed)}" if unnamed else ""), ev, **data)
    if raw and s.unmapped:
        return result(NOCOV, f"0 found, but {s.unmapped} samples of system processes come from another iOS version and cannot be read. "
                      f"Add a sysdiagnose from before the update, or a Mac decode. {ctl}", **data)
    if odd:
        return result(SUPPORT, "in unclassified: " + ", ".join(sorted({x["name"] for x, _ in odd})) + f". {ctl}", ev, **data)
    if what.startswith("CPU") and not control[0]:
        return result(NOCOV, f"none found, but no browser JavaScript either, so the method is unproven here ({window})", **data)
    return result(CLEAR, f"0 in system processes, {total} samples, {window}. {ctl}", **data)


# ---------------------------------------------------------------- PowerLog

def amount(n):
    return "unknown" if n is None else f"{n:,}"


class PowerLog:
    # An empty value makes a sum empty in SQL, so use whichever half is there. Rows without a time cannot be placed.
    OUT, IN = (f"coalesce(Wifi{x}+Cell{x}, Wifi{x}, Cell{x})" for x in ("Out", "In"))
    END = "coalesce(timestampEnd, timestamp)"
    NET = "PLProcessNetworkAgent_EventInterval_UsageDiff"
    DISK = "PLCoalitionAgent_EventInterval_CoalitionInterval"
    EXIT = "PLProcessMonitorAgent_EventPoint_ProcessExit"

    def __init__(self, s):
        self.s, self.db, self.offset, self.how = s, None, 0.0, ""
        files = sorted((s.path / "logs" / "powerlogs").glob("*.PLSQL"))
        if not files:
            return
        self.file = files[-1].name
        # immutable=1: SQLite creates no journal files next to the evidence
        self.db = sqlite3.connect(files[-1].resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        self._calibrate()
        for sql in ("select distinct AppExecutable from PLApplicationAgent_EventNone_AllApps",
                    "select distinct PluginExecutableName from PLApplicationAgent_EventNone_AllPlugins"):
            s.app_names |= {r[0] for r in self.rows(sql) or [] if r[0]}

    def rows(self, sql, *args):
        try:
            return self.db.execute(sql, args).fetchall()
        except sqlite3.Error:
            return None  # table or column missing in this iOS version

    def _calibrate(self):
        """PowerLog's clock can run minutes away from real time; the size differs per device and over time."""
        event = self.rows("select timestamp from ConfigMetrics_SysdiagnoseEvent_1_2 where Start=1 and timestamp is not null order by timestamp desc limit 1")
        m = re.search(r"(\d{4})\.(\d\d)\.(\d\d)_(\d\d)-(\d\d)-(\d\d)([+-]\d{4})", self.s.name)
        by_event = None
        if event and m:
            real = dt.datetime.strptime("".join(m.groups()), "%Y%m%d%H%M%S%z").timestamp()
            by_event = real - event[0][0]
        table = self.rows("select system from PLStorageOperator_EventForward_TimeOffset order by timestamp desc limit 1")
        if table and table[0][0] is not None:
            self.offset, self.how = table[0][0], "its own offset table"
            if by_event is not None:
                if abs(by_event - self.offset) < 30:
                    self.how += f", confirmed by the sysdiagnose start event ({by_event:.0f} s)"
                elif by_event > self.offset:
                    self.how += "; not cross-checked, because the newest start event belongs to an earlier sysdiagnose"
                else:
                    self.how += f"; the sysdiagnose start event gives {by_event:.0f} s. THEY DISAGREE, check by hand"
        elif by_event is not None:
            self.offset, self.how = by_event, "the sysdiagnose start event only (could belong to an earlier sysdiagnose)"
        else:
            self.how = "NOT CALIBRATED: times may be wrong"

    def t(self, ts):
        return self.s.local(ts + self.offset)

    def coverage(self, table):
        r = self.rows(f"select min(timestamp), max(timestamp) from {table}")
        return r[0] if r and r[0][0] is not None else None


def check_upload(s, pl):
    cov = pl.db and pl.coverage(pl.NET)
    if not cov:
        return result(NOCOV, "no PowerLog network table")
    rows = pl.rows(f"select ID, timestamp, {pl.END}, ProcessName, {pl.OUT}, {pl.IN} from {pl.NET} where timestamp is not null order by timestamp")
    if rows is None:
        return result(NOCOV, "PowerLog network table has an unknown layout")
    by = collections.defaultdict(list)
    for r in rows:
        if r[3] and s.kind(r[3]) == "system":
            by[r[3]].append(r)
    window = f"{fmt(pl.t(cov[0]))} to {fmt(pl.t(cov[1]))}"
    sudden, burst = [], []
    for name, rs in by.items():
        first = rs[0][1]
        early = [r for r in rs if r[1] < first + 3600]
        up, down = sum(r[4] or 0 for r in early), sum(r[5] or 0 for r in early)
        if first - cov[0] > 86400 and up >= MB and up > 2 * down:
            sudden.append((name, up, down, early, first))
        else:
            big = max(rs, key=lambda r: r[4] or 0)
            med = statistics.median(r[4] or 0 for r in rs)
            if (big[4] or 0) >= 2 * MB and big[4] > 4 * (big[5] or 0) and big[4] > 50 * max(med, 1):
                burst.append((name, big))
    line = lambda r: cite(f"{pl.file} {pl.NET} ID", r[0], f"{r[3]} {fmt(pl.t(r[1]))} to {fmt(pl.t(r[2]))}: out {amount(r[4])} B, in {amount(r[5])} B")
    ev = [line(r) for x in sudden for r in sorted(x[3], key=lambda r: -(r[4] or 0))[:4]] + [line(b[1]) for b in burst]
    parts = [f"{n} was silent for {(f - cov[0]) / 3600:.0f} h, then uploaded {u:,} B within an hour (from {fmt(pl.t(f))})" for n, u, _, _, f in sudden]
    parts += [f"{n} one-off upload of {b[4]:,} B at {fmt(pl.t(b[1]))}" for n, b in burst]
    data = {"processes": sorted(x[0] for x in sudden), "sudden": {x[0]: x[1] for x in sudden}, "burst": {b[0]: b[1][4] for b in burst},
            "anchors": [x[4] for x in sudden]}
    if parts:
        return result(SUPPORT, "; ".join(parts) + f". Window {window}", ev, **data)
    return result(CLEAR, f"none, {len(by)} system processes, {window}", **data)


def network_of(s, pl, flagged):
    """Totals of the flagged processes. PowerLog calls SpringBoard com.apple.springboard, so match loosely."""
    norm = lambda n: (n or "").lower().removeprefix("com.apple.")
    out = []
    for name in sorted({norm(f) for f in flagged}):
        rows = [r for r in (pl.rows(f"select timestamp, {pl.END}, ProcessName, {pl.OUT}, {pl.IN} from {pl.NET} where timestamp is not null") or []) if norm(r[2]) == name]
        if rows:
            out.append(f"{rows[0][2]}: {len(rows)} rows, out {sum(r[3] or 0 for r in rows):,} B, in {sum(r[4] or 0 for r in rows):,} B, "
                       f"{fmt(pl.t(min(r[0] for r in rows)))} to {fmt(pl.t(max(r[1] for r in rows)))}")
        else:
            out.append(f"{name}: no network rows")
    return out


def screen_near(s, pl, starts):
    """Apps on screen from 2 minutes before the first to 1 minute after the last start of injected code."""
    a, b = min(starts) - pl.offset - 120, max(starts) - pl.offset + 60
    rows = pl.rows("select ID, timestamp, bundleID from PLScreenStateAgent_EventForward_ScreenState where timestamp between ? and ? "
                   "and bundleID is not null order by timestamp", a, b) or []
    out = []
    for i, t, app in rows:
        if not out or out[-1]["app"] != app:
            out.append({"time": f"{pl.t(t):%H:%M:%S.%f}"[:-4], "app": app, "row": i})
    return out


def history(s, pl):
    """iOS builds and restarts inside the data. An update or restart is where 'before' and 'after' really divide."""
    builds, boots = [], set()
    for build, a, b in (pl.rows("select Build, min(timestamp), max(timestamp) from ConfigMetrics_DeviceConfig_14_2 "
                                "where Build is not null and timestamp is not null group by Build order by 2") or []) if pl.db else []:
        builds.append({"build": build, "first_seen": fmt(pl.t(a)), "last_seen": fmt(pl.t(b))})
    for f in (s.path / "system_logs.logarchive" / "Extra").glob("shutdown*.log"):
        boots |= {s.local(int(t)) for t in re.findall(r"SIGTERM: \[(\d+)\]", f.read_text(encoding="utf-8", errors="replace"))}
    # The shutdown and the boot after it are one restart. Earlier forced restarts leave no entry, so this is a minimum.
    if s.boot and not any(dt.timedelta(0) <= s.boot - t <= dt.timedelta(hours=1) for t in boots):
        boots.add(s.boot)
    return builds, sorted(boots)


def check_disk(s, pl, flagged, anchors):
    """Every busy process has a largest interval, so size alone says nothing. Only bursts next to a crash,
    a sudden upload or the first JavaScript sample (15 minutes before to 1 hour after) count."""
    cov = pl.db and pl.coverage(pl.DISK)
    if not cov:
        return result(NOCOV, "no PowerLog disk table")
    if not flagged:
        return result(CLEAR, "not applicable: no process was flagged by the other checks")
    anchors = [a for a in anchors if cov[0] <= a <= cov[1]]
    if not anchors:
        return result(NOCOV, "this PowerLog window holds no browser crash, sudden upload or first JavaScript sample to compare disk activity with")
    rows = pl.rows(f"select ID, timestamp, {pl.END}, LaunchdName, byteswritten, bytesread from {pl.DISK} where timestamp is not null")
    if rows is None:
        return result(NOCOV, "PowerLog disk table has an unknown layout")
    norm = lambda n: (n or "").lower().removeprefix("com.apple.")
    parts, ev = [], []
    for name in sorted({norm(f) for f in flagged}):
        rs = [r for r in rows if norm(r[3]) == name]
        if not rs:
            continue
        for col, word in ((4, "wrote"), (5, "read")):
            near = [r for r in rs if any(r[2] >= a - 900 and r[1] <= a + 3600 for a in anchors)]
            if not near:
                continue
            r = max(near, key=lambda r: r[col] or 0)
            med = statistics.median(x[col] or 0 for x in rs)
            if (r[col] or 0) >= 10 * MB and r[col] > 10 * max(med, 1):
                parts.append(f"{r[3]} {word} {r[col] / MB:.1f} MB at {fmt(pl.t(r[1]))}")
                ev.append(cite(f"{pl.file} {pl.DISK} ID", r[0], f"{r[3]} {fmt(pl.t(r[1]))} to {fmt(pl.t(r[2]))}: wrote {amount(r[4])} B, read {amount(r[5])} B"))
    if parts:
        return result(SUPPORT, "next to the start, crash or upload: " + "; ".join(parts), ev)
    return result(CLEAR, "no burst next to the crash or upload")


def crash_exits(pl):
    """Signal exits other than SIGKILL (9) and SIGTERM (15), which are normal ways to stop a process."""
    return pl.rows(f"select ID, timestamp, ProcessName, PID, ReasonCode from {pl.EXIT} "
                   "where timestamp is not null and ReasonNamespace=2 and ReasonCode not in (9,15) order by timestamp") if pl.db else None


def check_webkit(s, pl):
    cov = pl.db and pl.coverage(pl.EXIT)
    rows = crash_exits(pl)
    if not cov or rows is None:
        return result(NOCOV, "no PowerLog process-exit table")
    window = f"{fmt(pl.t(cov[0]))} to {fmt(pl.t(cov[1]))}"
    hits = [r for r in rows if BROWSER.search(r[2] or "")]
    ev = [cite(f"{pl.file} {pl.EXIT} ID", r[0], f"{r[2]} pid {r[3]} ended by signal {r[4]} at {fmt(pl.t(r[1]))}") for r in hits]
    if hits:
        return result(SUPPORT, "; ".join(f"{r[2]} signal {r[4]} at {fmt(pl.t(r[1]))}" for r in hits[:5]) + f" ({len(hits)} in {window})", ev,
                      anchors=[r[1] for r in hits], hits=[[r[2], r[3], r[4], fmt(pl.t(r[1]))] for r in hits])
    return result(CLEAR, f"none, {window}")


def check_crash_reports(s, pl):
    folder = s.path / "crashes_and_spins"
    if not folder.is_dir():
        return result(NOCOV, "crashes_and_spins folder is missing")
    reports = []
    for f in folder.rglob("*.ips"):
        m = re.search(r"-(\d{4}-\d\d-\d\d-\d{6})", f.name)
        if m and not f.name.startswith("._"):
            reports.append((dt.datetime.strptime(m[1], "%Y-%m-%d-%H%M%S"), f.name))
    oldest = f"oldest of {len(reports)} reports: {fmt(min(reports)[0])}" if reports else "no reports at all"
    rows = crash_exits(pl)
    if rows is None:
        return result(NOCOV, f"cannot compare, no process-exit table ({oldest})")
    missing = []
    for r in rows:
        when = pl.t(r[1])
        key = (r[2] or "").lower()
        if not any(abs(t - when) < dt.timedelta(minutes=5) and key in n.lower() for t, n in reports):
            missing.append(cite(f"{pl.file} {pl.EXIT} ID", r[0], f"{r[2]} signal {r[4]} at {fmt(when)}, no matching .ips"))
    if missing:
        return result(SUPPORT, f"{len(missing)} crash(es) without a report ({oldest}). Deleted or expired: this check cannot tell which", missing[:10])
    return result(CLEAR, ("every recorded crash has its report" if rows else "no crash recorded, so nothing to compare") + f" ({oldest})")


# ---------------------------------------------------------------- fixed-interval connections

def cadence(times, least, lasting=0):
    """Median gap in seconds if the connections are regular, else None. 20 % tolerance, because retries while
    offline are jittered. `lasting` (seconds) rejects short bursts, which ordinary services produce."""
    times = sorted(times)
    if not times or (times[-1] - times[0]).total_seconds() < lasting:
        return None
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    gaps = [g for g in gaps if g > 1]
    if len(gaps) < least:
        return None
    med = statistics.median(gaps)
    near = sum(abs(g - med) <= 0.2 * med for g in gaps)
    return med if 10 <= med <= 7200 and near / len(gaps) >= 0.7 else None


def check_beacon(s):
    f = s.decoded_file("nw_conn_starts.txt")
    if not f:
        return result(NOTRUN, "needs nw_conn_starts.txt from decode_mac.sh (Apple's log tool exists only on a Mac)")
    seen = collections.defaultdict(dict)
    first = last = None
    zone = s.decoded_file("nw_timezone.txt")  # the log prints the Mac's local time without an offset
    zone = zone.read_text().strip() if zone else ""
    for n, line in numbered(f):
        m = re.match(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+\S+\s+(.+?)\[\d+:", line)
        if not m:
            continue
        t = phone_time(f"{m[1][:23]} {zone}", s.tz) if zone else dt.datetime.fromisoformat(m[1])
        first, last = first or t, t
        d = re.search(r" (\S+:\d+) (?:tcp|udp|quic)", line)
        if d:
            seen[(m[2], d[1])].setdefault(t, (n, line))
    if not first:
        return result(NOCOV, "no connection lines in the extract")
    hits, ev = [], []
    for (proc, dest), ts in seen.items():
        if s.kind(proc) not in ("system", "allowed", "unknown"):
            continue
        # Judge each boot session alone; an old beacon must not be reported as a current one.
        for part, sel in (("since the last boot", lambda t: s.boot and t >= s.boot), ("before the last boot", lambda t: not s.boot or t < s.boot)):
            times = [t for t in ts if sel(t)]
            med = cadence(times, 9, lasting=600)
            if med:
                hits.append({"process": proc, "dest": dest, "count": len(times), "every_s": round(med), "timing": part,
                             "first": fmt(min(times)), "last": fmt(max(times))})
                ev += [cite("nw_conn_starts.txt", *ts[t]) for t in sorted(times)[:3]]
    window = f"{fmt(first)} to {fmt(last)}" + ("" if zone else " (assumes the decoding Mac was in the phone's time zone)")
    data = {"processes": sorted({h["process"] for h in hits}), "hits": hits}
    fails = s.decoded_file("nw_failures.txt")
    offline = collections.defaultdict(list)
    for _, line in numbered(fails) if fails else ():
        m = re.match(r"(\S+ \S{8}\.\d{3})\S*\s+\S+\s+(.+?)\[\d+:.*?\[(C\d+)\b.*(?:No network route|Network is down)", line)
        if m:
            offline[m[2]].append((phone_time(f"{m[1]} {zone}", s.tz) if zone else dt.datetime.fromisoformat(m[1]), m[3]))
    note = ""
    for name in data["processes"]:
        if offline[name]:
            ts = [t for t, _ in offline[name]]
            note += f". {name} also retried while offline: {len({c for _, c in offline[name]})} connections failed with no network, {fmt(min(ts))} to {fmt(max(ts))}"
    if hits and not fails:
        note = ". Offline retries not checked (nw_failures.txt missing)"
    data["offline"] = note.strip(". ")
    if hits:
        window += note
        return result(SUPPORT, "; ".join(f"{h['process']} to {h['dest']} every {h['every_s']} s, {h['count']} times, {h['timing']}" for h in hits) + f". Window {window}", ev, **data)
    return result(CLEAR, f"none, {window}", **data)


def pcap_packets(path, damage=None):
    """Packets of a .pcapng file. Stops at the first block that is not whole and adds (is a gap, note) to the list `damage`.
    Stopping a capture usually cuts its last packet, which loses nothing before it. Anything else is damage: a gap."""
    data = Path(path).read_bytes()
    off, links = 0, []
    while off < len(data):
        kind, size = struct.unpack_from("<II", data, off) if off + 12 <= len(data) else (0, 0)
        body = data[off + 8:off + size - 4]
        short = {1: 2, 6: 20}.get(kind, 0)
        if size < 12 or off + size > len(data) or len(body) < short:
            cut = len(data) - off < 12 or 12 <= size <= 300_000 and off + size > len(data)
            if damage is not None:
                damage.append((not cut, "The file ends in the middle of a packet, as when a capture is stopped" if cut else
                               f"The file is damaged at byte {off:,} of {len(data):,}, later packets were not read"))
            break
        if kind == 1:
            links.append(struct.unpack_from("<H", body)[0])
        elif kind == 6:
            iface, hi, lo, cap, _ = struct.unpack_from("<IIIII", body)
            opts, comment, o = body[20 + ((cap + 3) & ~3):], "", 0
            while o + 4 <= len(opts):
                code, ln = struct.unpack_from("<HH", opts, o)
                if code == 0:
                    break
                if code == 1:
                    comment = opts[o + 4:o + 4 + ln].decode("utf-8", "replace")
                o += 4 + ((ln + 3) & ~3)
            yield ((hi << 32) | lo) / 1e6, links[iface] if iface < len(links) else 1, body[20:20 + cap], comment
        off += size


def tcp_of(link, p):
    if link == 1:
        if len(p) < 14 or p[12:14] not in (b"\x08\x00", b"\x86\xdd"):
            return None
        p = p[14:]
    if len(p) >= 20 and p[0] >> 4 == 4 and p[9] == 6:
        src, dst, seg = socket.inet_ntop(socket.AF_INET, p[12:16]), socket.inet_ntop(socket.AF_INET, p[16:20]), p[(p[0] & 15) * 4:]
    elif len(p) >= 40 and p[0] >> 4 == 6 and p[6] == 6:
        src, dst, seg = socket.inet_ntop(socket.AF_INET6, p[8:24]), socket.inet_ntop(socket.AF_INET6, p[24:40]), p[40:]
    else:
        return None
    if len(seg) < 20:
        return None
    sp, dp = struct.unpack_from(">HH", seg)
    return (src, sp), (dst, dp), seg[(seg[12] >> 4) * 4:]


def dns_answers(link, p):
    """(name asked for, [addresses]) of a plain DNS reply, else None."""
    if link == 1:
        p = p[14:] if p[12:14] in (b"\x08\x00", b"\x86\xdd") else b""
    if len(p) >= 28 and p[0] >> 4 == 4 and p[9] == 17:
        u = p[(p[0] & 15) * 4:]
    elif len(p) >= 48 and p[0] >> 4 == 6 and p[6] == 17:
        u = p[40:]
    else:
        return None
    if u[:2] != b"\0\x35":
        return None
    d = u[8:]

    def skip(i):
        while d[i]:
            if d[i] >= 0xC0:
                return i + 2
            i += d[i] + 1
        return i + 1
    try:
        labels, i = [], 12
        while d[i]:
            labels.append(d[i + 1:i + 1 + d[i]].decode("ascii", "replace"))
            i += d[i] + 1
        i, found = i + 5, []
        for _ in range(struct.unpack_from(">H", d, 6)[0]):
            i = skip(i)
            kind, _, _, n = struct.unpack_from(">HHIH", d, i)
            i += 10
            if (kind, n) in ((1, 4), (28, 16)):
                found.append(socket.inet_ntop(socket.AF_INET if n == 4 else socket.AF_INET6, d[i:i + n]))
            i += n
        return ".".join(labels), found
    except (IndexError, struct.error):
        return None


def server_name(p):
    try:
        if p[0] != 0x16 or p[5] != 1:
            return None
        i = 43
        i += 1 + p[i]
        i += 2 + struct.unpack_from(">H", p, i)[0]
        i += 1 + p[i]
        end = i + 2 + struct.unpack_from(">H", p, i)[0]
        i += 2
        while i + 4 <= min(end, len(p)):
            kind, ln = struct.unpack_from(">HH", p, i)
            if kind == 0:
                n = struct.unpack_from(">H", p, i + 7)[0]
                return p[i + 9:i + 9 + n].decode("ascii", "replace")
            i += 4 + ln
    except (IndexError, struct.error):
        pass
    return None


def check_pcap(path, kind_of, tz):
    owner, hello, count, first, last = {}, [], 0, None, None
    dns, damage = collections.defaultdict(set), []
    for ts, link, raw, comment in pcap_packets(path, damage):
        if ts > 4e9:  # after the year 2096: not a real time
            damage.append((True, "The file is damaged: impossible packet time, later packets were not read"))
            break
        count += 1
        first, last = first or ts, ts
        reply = dns_answers(link, raw)
        if reply:
            dns[reply[0]].update(reply[1])
        seg = tcp_of(link, raw)
        if not seg:
            continue
        src, dst, payload = seg
        flow = frozenset((src, dst))
        names = [n for n in re.findall(r"\bE?ProcName: ([^,]*)", comment) if n.strip()]
        if names:
            owner.setdefault(flow, names[-1].strip())  # some packets carry no name; any packet of the flow will do
        name = server_name(payload) if payload else None
        if name:
            hello.append((ts, flow, name, f"{dst[0]}:{dst[1]}"))
    broken = f". {damage[0][1]}" if damage else ""
    if not count:
        return result(NOCOV, "no packets could be read" + broken)
    loc = lambda t: dt.datetime.fromtimestamp(t, tz).replace(tzinfo=None)
    window = f"{fmt(loc(first))} to {fmt(loc(last))}"
    if not owner:
        return result(NOCOV, f"{count} packets without process names, cannot tell who sent them{broken}")
    by = collections.defaultdict(list)
    for ts, flow, name, ip in hello:
        by[(owner.get(flow, "?"), name)].append((ts, ip))
    hits, ev = [], []
    for (proc, name), xs in sorted(by.items()):
        if kind_of(proc) in ("app", "browser"):
            continue
        med = cadence([loc(t) for t, _ in xs], 3)
        if med:
            hits.append({"process": proc, "server": name, "count": len(xs), "every_s": round(med),
                         "dns": sorted(dns.get(name, ()))})
            ev.append({"where": Path(path).name, "text": f"DNS replies for {name}: " + (", ".join(sorted(dns[name])) if dns.get(name) else "none in this capture (encrypted or cached)")})
            ev.append({"where": Path(path).name, "text": f"{proc} -> {name} ({', '.join(sorted({i for _, i in xs}))}) at " + ", ".join(str(loc(t).time())[:12] for t, _ in xs[:6])})
    data = {"hits": hits, "servers": sorted({f"{p}: {n}" for p, n in by})}
    if hits:
        return result(SUPPORT, "; ".join(f"{h['process']} to {h['server']} every {h['every_s']} s, {h['count']} times" for h in hits) + f". Window {window}{broken}", ev, **data)
    return result(NOCOV if damage and damage[0][0] else CLEAR, f"no fixed-interval TLS connections by system processes, {window}, {count} packets{broken}", **data)


# ---------------------------------------------------------------- detector: combine the methods

def coverage_since_boot(s, names):
    """Samples of each process since the last boot. Without any, "none since the last boot" would be a guess."""
    if s.since_boot is not None:
        return {n: s.since_boot[n] for n in names}
    seen = collections.Counter()
    for which in ("cpu", "io"):
        recent = s.decoded_file(f"{which}_since_boot.txt")
        whole = s.decoded_file(f"{which}_all.txt")
        rows = parse_samples(recent, s.tz) if recent else [x for x in (parse_samples(whole, s.tz) if whole else []) if x["start"] and s.boot and x["start"] >= s.boot]
        for x in rows:
            seen[x["name"]] += x["samples"]
    return {n: seen[n] for n in names}


def verdict(checks, since_boot):
    """Only injected-code evidence (JavaScript inside a system process) decides. Everything else has innocent
    explanations and can only support or raise a question."""
    st = {k: v["status"] for k, v in checks.items()}
    support = [k for k, v in st.items() if v == SUPPORT]
    core = ("live_js", "cpu_js", "write_js")
    if st["live_js"] == FINDING:
        return "ACTIVE", "Implant indicators active at capture time", support
    if FINDING in (st["cpu_js"], st["write_js"]):
        timing = set(checks["cpu_js"]["data"].get("timing", [])) | set(checks["write_js"]["data"].get("timing", []))
        if timing == {"before the last boot"}:
            seen = [f"{n} {c}" for n, c in sorted(since_boot.items()) if c]
            gaps = ", ".join(n for n, c in sorted(since_boot.items()) if not c)
            if not seen:
                return "HISTORICAL?", f"Implant indicators before the last boot. The time since then is not covered: no samples of {gaps}, so this does not show that the code is gone", support
            return "HISTORICAL", ("Implant indicators before the last boot, none in the samples since then (" + ", ".join(seen) + ")."
                                  + (f" Not covered since then: {gaps}." if gaps else "") + " This does not show which restart or update ended it"), support
        if "since the last boot" in timing:
            return "ACTIVE", "Implant indicators since the last boot", support
        return "HISTORICAL?", "Implant indicators in the sample history, none live at capture. The section spans the last boot, so supply the microstackshots file or the since-boot decodes to settle it", support
    if any(st[c] in (NOTRUN, NOCOV) for c in core):
        gaps = ", ".join(c for c in core if st[c] in (NOTRUN, NOCOV))
        return "INCOMPLETE", f"No implant indicators in what could be checked, but key checks are missing: {gaps}", support
    if support:
        return "REVIEW", "No injected code found, but supporting signals need an explanation", support
    return "NONE FOUND", "No implant indicators in the covered window", support


def analyse(s, maps):
    pl = PowerLog(s)
    s.kinds = {n: "app" if k == "unknown" and n in s.app_names and n not in CORE else k for n, k in s.kinds.items()}
    load_raw(s, maps)
    c = {"processes": check_processes(s), "shutdown": check_shutdown(s), "live_js": check_live_js(s),
         "cpu_js": check_samples(s, "cpu_all.txt", "CPU samples"), "write_js": check_samples(s, "io_all.txt", "disk-write samples"),
         "net_upload": check_upload(s, pl), "webkit_crash": check_webkit(s, pl), "beacon": check_beacon(s),
         "crash_reports": check_crash_reports(s, pl)}
    flagged = {p for k in ("live_js", "cpu_js", "write_js", "net_upload", "beacon") for p in c[k]["data"].get("processes", [])}
    c["disk_burst"] = check_disk(s, pl, flagged, [a for k in ("net_upload", "webkit_crash") for a in c[k]["data"].get("anchors", [])]
                                 + [o["first"]["unix"] - pl.offset for n, o in s.js_times.items() if o["first"] and n in flagged])
    after = coverage_since_boot(s, {p for k in ("cpu_js", "write_js") for p in c[k]["data"].get("processes", [])})
    code, text, support = verdict(c, after)
    onset = [dict(process=n, thread=o["first"]["thread"], pid=o["first"]["pid"], kind=o["first"]["kind"], offset=o["first"]["offset"],
                  first=f"{o['first']['time']:%Y-%m-%d %H:%M:%S.%f}"[:-3], last=f"{o['last']['time']:%Y-%m-%d %H:%M:%S.%f}"[:-3],
                  clean_before=o["before"], last_without=fmt(o["last_without"]))
             for n, o in sorted(s.js_times.items(), key=lambda kv: kv[1]["first"]["unix"] if kv[1]["first"] else 0) if o["first"] and n in flagged]
    screen = screen_near(s, pl, [s.js_times[o["process"]]["first"]["unix"] for o in onset]) if pl.db and onset else []
    net = network_of(s, pl, flagged) if pl.db else []
    builds, stops = history(s, pl)
    compare = [dict(r, source=src) for k, src in (("cpu_js", "CPU"), ("write_js", "disk writes")) for r in c[k]["data"].get("table", [])
               if r["process"] in c["cpu_js"]["data"].get("processes", []) + c["write_js"]["data"].get("processes", [])]
    for r in compare:
        r["restarts_inside"] = sum(r["first"] < fmt(t) < r["last"] for t in stops)
    wanted = ("nw_conn_starts.txt", "nw_failures.txt", "nw_timezone.txt") + (() if s.raw else ("cpu_all.txt", "io_all.txt", "cpu_since_boot.txt", "io_since_boot.txt"))
    missing = [n for n in wanted if not s.decoded_file(n)]
    if pl.db:
        pl.db.close()
    return {"snapshot": s.name, "label": s.label, "os": s.os, "capture": fmt(s.capture), "boot": fmt(s.boot),
            "powerlog_offset_s": round(pl.offset, 1), "powerlog_calibration": pl.how, "flagged": sorted(flagged),
            "builds": builds, "network_of_flagged": net, "before_after": compare, "onset": onset, "screen": screen, "missing_decodes": missing,
            "verdict": code, "verdict_text": text, "samples_since_boot": after, "supporting": support, "checks": {k: c[k] for k, _ in METHODS}}


# ---------------------------------------------------------------- report

LIMITS = """- Samples are snapshots. Code that ran briefly or rarely can be missed, and "none found" is not proof of a clean phone.
- The JavaScript rule finds script-based implants. Implants written in native code need other methods.
- CPU samples reach back only a few days, and a restart removes an implant that lives only in memory.
- The list of Apple processes that use JavaScript legitimately comes from one device. The false-alarm rate is unmeasured.
- Supporting signals (crashes, forced restarts, uploads, regular connections) all have innocent explanations on their own."""


def cell(t):
    return t.replace("|", "\\|").replace("\n", " ")


def write_report(res, caps, out):
    L = ["# iPhone implant check", "", "## Verdict", "", "| Snapshot | iOS | Last boot | Result |", "|---|---|---|---|"]
    for r in res:
        L.append(f"| {r['capture']} | {cell(r['os'])} | {r['boot']} | **{r['verdict']}**: {cell(r['verdict_text'])} |")
    L += ["", "## All methods side by side", "", "| Method | " + " | ".join(r["label"] for r in res) + " |", "|---" * (len(res) + 1) + "|"]
    for k, title in METHODS:
        L.append(f"| {title} | " + " | ".join(r["checks"][k]["status"] for r in res) + " |")
    L += ["", "FINDING = injected code seen. SUPPORTING = unusual, but has innocent explanations. CLEAR = checked, nothing found in the covered window. "
          "NOT COVERED = the data does not contain it. NOT RUN = a needed file or Mac export is missing. The last two are gaps, not good news.", ""]
    if caps:
        L += ["## Live captures", "", "| Capture | Result | Detail |", "|---|---|---|"]
        L += [f"| {n} | {c['status']} | {cell(c['summary'])} |" for n, c in caps] + [""]
    L += ["## Details and evidence", ""]
    for r in res:
        L += [f"### {r['capture']}: {r['verdict']}", "", f"`{r['snapshot']}`", "",
              f"PowerLog clock corrected by {r['powerlog_offset_s']} s, from {r['powerlog_calibration'] or 'nothing (no PowerLog)'}.", ""]
        if len(r["builds"]) > 1:
            L += ["**The iOS version changed inside this data:** " + ", ".join(f"{b['build']} (seen {b['first_seen']} to {b['last_seen']})" for b in r["builds"])
                  + ". Compare the rows below across that change.", ""]
        if r["before_after"]:
            L += ["Every section of the affected processes, including those without JavaScript. A section is one program version, "
                  "so an update starts a new one. If restarts lie inside it, it cannot show what happened after each of them.", "",
                  "| Process | Program version | Samples | With JavaScript | From | To | Restarts inside (at least) | Line |", "|---|---|---|---|---|---|---|---|"]
            L += [f"| {x['process']} | {x['uuid'][:8]} | {x['source']} | {x['js']} of {x['samples']} | {x['first']} | {x['last']} | {x['restarts_inside']} | {x['line']} |"
                  for x in sorted(r["before_after"], key=lambda x: (x["process"].lower(), x["source"], x["first"]))] + [""]
        if r["onset"]:
            L += ["**Exact start and end of the JavaScript**, from single samples. Code may have run a little earlier or later than it was sampled.", "",
                  "| Process | First | Last | Thread | Samples without JavaScript before | Offset |", "|---|---|---|---|---|---|"]
            L += [f"| {o['process']} [{o['pid']}] | {o['first']} ({o['kind']}) | {o['last']} | {o['thread']} | {o['clean_before']}, last {o['last_without']} | {o['offset']} |" for o in r["onset"]] + [""]
        if r["screen"]:
            L += ["On screen from 2 minutes before to 1 minute after these starts: " + "; ".join(f"{x['time']} {x['app']}" for x in r["screen"]) + ".", ""]
        if r["network_of_flagged"]:
            L += ["Network use of the affected processes (PowerLog): " + "; ".join(r["network_of_flagged"]) + ".", ""]
        if r["missing_decodes"]:
            L += ["Decoded files not supplied: " + ", ".join(r["missing_decodes"]) + ".", ""]
        for k, title in METHODS:
            c = r["checks"][k]
            L.append(f"- **{title}: {c['status']}.** {c['summary']}")
            L += [f"  - `{e['where']}` `{e['text'].replace('`', chr(39))}`" for e in c["evidence"][:8]]
            if len(c["evidence"]) > 8:
                L.append(f"  - {len(c['evidence']) - 8} more in results.json")
        L.append("")
    for n, c in caps:
        if c["evidence"]:
            L += [f"### Capture {n}", ""] + [f"- `{e['text']}`" for e in c["evidence"]] + [""]
    L += ["## Limits", "", LIMITS, ""]
    (out / "report.md").write_text("\n".join(L), encoding="utf-8")
    (out / "results.json").write_text(json.dumps({"snapshots": res, "captures": dict(caps)}, indent=1, default=str), encoding="utf-8")


def run(snapshots, out, decoded=None, pcaps=()):
    """Check one or more sysdiagnoses, write report.md and results.json into `out`, and return the same data as results.json.

    snapshots  unpacked sysdiagnose folders or .tar.gz files
    out        folder for the report; must not lie inside a snapshot, because evidence stays unchanged
    decoded    optional folder written by tools/decode_mac.sh
    pcaps      optional .pcapng captures
    Raises InputError when an input is missing or is not a sysdiagnose.
    """
    if isinstance(snapshots, (str, os.PathLike)):
        snapshots = [snapshots]
    if isinstance(pcaps, (str, os.PathLike)):
        pcaps = [pcaps]
    snapshots, pcaps = list(snapshots), list(pcaps)
    if not snapshots:
        raise InputError("no sysdiagnose given")
    out = Path(out).resolve()
    for p in [*snapshots, *pcaps, *([decoded] if decoded else [])]:
        if not Path(p).exists():
            raise InputError(f"not found: {p}")
    for p in snapshots:
        if Path(p).is_dir() and Path(p).resolve() in (out, *out.parents):
            raise InputError("the output folder must not be inside a snapshot: evidence stays unchanged")
    out.mkdir(parents=True, exist_ok=True)
    snaps = [Snapshot(unpack(p, out) if Path(p).is_file() else p, decoded) for p in snapshots]
    for s in snaps:
        if not s.capture and not (s.path / "ps.txt").is_file():
            raise InputError(f"{s.path} does not look like a sysdiagnose folder (no spindump-nosymbols.txt or ps.txt)")
    snaps.sort(key=lambda s: s.capture or dt.datetime.min)
    maps = {}
    for s in snaps:  # shared, because samples from before an update need the library list of an older snapshot
        for cache, libs in library_ranges(s.spindump).items():
            maps.setdefault(cache, {}).update(libs)
    maps = {k: v for k, v in maps.items() if v}
    res = []
    for s in snaps:
        res.append(analyse(s, maps))
        s.raw = None  # large

    def kind_of(name):
        ks = [s.kind(name) for s in snaps]
        return next((k for k in ks if k != "unknown"), "unknown")
    caps = [(Path(p).name if len({Path(q).name for q in pcaps}) == len(pcaps) else f"{Path(p).parent.name}/{Path(p).name}",
             check_pcap(p, kind_of, snaps[0].tz)) for p in pcaps]
    write_report(res, caps, out)
    return {"snapshots": res, "captures": dict(caps)}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="implantrace check", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("snapshots", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--decoded")
    ap.add_argument("--pcap", nargs="*", default=[])
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        found = run(a.snapshots, a.out, a.decoded, a.pcap)
    except InputError as e:
        ap.error(str(e))
    for r in found["snapshots"]:
        print(f"{r['capture']}  {r['verdict']:12s} {r['verdict_text']}")
    for n, c in found["captures"].items():
        print(f"{n}  {c['status']}  {c['summary']}")
    print(f"report: {Path(a.out).resolve() / 'report.md'}")
