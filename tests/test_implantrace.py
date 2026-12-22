"""All data here is invented. No real device data belongs in this repo."""
import datetime as dt
import json
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
import implantrace  # noqa: E402
from implantrace import detector as ic  # noqa: E402

NAME = "sysdiagnose_2030.01.10_12-00-00+0100_iPhone-OS_iPhone_99A1"
CAPTURE = dt.datetime(2030, 1, 10, 12, tzinfo=dt.timezone(dt.timedelta(hours=1)))
BOOT = CAPTURE - dt.timedelta(hours=10)
OFFSET = 600  # invented clock error: PowerLog runs 10 minutes ahead
JS = "    3  ??? (JavaScriptCore + 100) [0x1]\n      3  ??? (JavaScriptCore + 200) [0x2]\n        2  ??? (libsqlite3.dylib + 5) [0x3]\n"


def section(name, samples, js, start, end, uuid="AAAA"):
    return (f"Powerstats for:   {name}\nUUID:             {uuid}\nStart time:       {start:%Y-%m-%d %H:%M:%S}.000 +0100\n"
            f"End time:         {end:%Y-%m-%d %H:%M:%S}.000 +0100\nNum samples:      {samples} (1%)\n"
            f"  {samples}  ??? (libsystem_kernel.dylib + 4) [0x9]\n" + (JS if js else "") + "\n")


class Case(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.snap = self.root / NAME
        self.dec = self.root / "decoded" / NAME
        self.dec.mkdir(parents=True)
        (self.snap / "logs" / "powerlogs").mkdir(parents=True)
        (self.snap / "crashes_and_spins").mkdir()
        extra = self.snap / "system_logs.logarchive" / "Extra"
        extra.mkdir(parents=True)
        (extra / "shutdown.0.log").write_text(f"SIGTERM: [{int((BOOT - dt.timedelta(minutes=1)).timestamp())}] All buffers flushed\n")
        (self.snap / "ps.txt").write_text("USER PID\nroot 1 0:00.00 /sbin/launchd\n")
        self.spindump()
        self.samples()
        self.powerlog()
        self.connections([])

    def spindump(self, js_in=()):
        out = "Date/Time:        2030-01-10 12:00:00.000 +0100\nOS Version:       iPhone OS 99 (Build 99A1)\nTime Since Boot:  36000s\n\n"
        for name, path in (("SpringBoard", "/System/Library/CoreServices/SpringBoard.app/SpringBoard"), ("MobileSafari", "/Applications/MobileSafari.app/MobileSafari"),
                           ("amsengagementd", "/System/Library/x/amsengagementd"), ("Shop", "/private/var/containers/Bundle/Application/1/Shop.app/Shop")):
            out += f"Process:          {name} [34]\nPath:             {path}\n\n  Thread 0x1    8 samples\n"
            out += "  8  ??? (JavaScriptCore + 1) [0x1]\n" if name in js_in else "  8  ??? (libsystem_kernel.dylib + 1) [0x1]\n"
        (self.snap / "spindump-nosymbols.txt").write_text(out)

    def samples(self, sb_js=False, start=BOOT + dt.timedelta(hours=1), end=CAPTURE, control=True, extra=""):
        text = section("SpringBoard", 50, sb_js, start, end) + section("com.apple.WebKit.WebContent", 20, control, BOOT, CAPTURE) + extra
        for n in ("cpu_all.txt", "io_all.txt"):
            (self.dec / n).write_text(text)

    def powerlog(self, upload=0, crash=False):
        f = self.snap / "logs" / "powerlogs" / "p.PLSQL"
        f.unlink(missing_ok=True)
        db = sqlite3.connect(f)
        ts = lambda **k: (CAPTURE - dt.timedelta(**k)).timestamp() + OFFSET
        db.execute("create table PLStorageOperator_EventForward_TimeOffset (ID integer, timestamp real, system real)")
        db.execute("insert into PLStorageOperator_EventForward_TimeOffset values (1, ?, ?)", (ts(hours=1), -OFFSET))
        db.execute("create table ConfigMetrics_SysdiagnoseEvent_1_2 (ID integer, timestamp real, Start integer)")
        db.execute("insert into ConfigMetrics_SysdiagnoseEvent_1_2 values (1, ?, 1)", (ts(),))
        db.execute(f"create table {ic.PowerLog.NET} (ID integer, timestamp real, timestampEnd real, ProcessName text, WifiIn int, WifiOut int, CellIn int, CellOut int)")
        db.execute(f"insert into {ic.PowerLog.NET} values (1, ?, ?, 'apsd', 10, 10, 0, 0)", (ts(hours=60), ts(hours=59)))
        if upload:
            db.execute(f"insert into {ic.PowerLog.NET} values (2, ?, ?, 'com.apple.springboard', 100, ?, 0, 0)", (ts(hours=5), ts(hours=4.9), upload))
        db.execute(f"create table {ic.PowerLog.DISK} (ID integer, timestamp real, timestampEnd real, LaunchdName text, byteswritten int, bytesread int)")
        db.execute(f"insert into {ic.PowerLog.DISK} values (1, ?, ?, 'com.apple.SpringBoard', 5, 5)", (ts(hours=5), ts(hours=4)))
        db.execute(f"create table {ic.PowerLog.EXIT} (ID integer, timestamp real, ProcessName text, PID int, ReasonNamespace int, ReasonCode int)")
        db.execute(f"insert into {ic.PowerLog.EXIT} values (1, ?, 'com.apple.WebKit.GPU', 7, 2, 9)", (ts(hours=6),))
        if crash:
            db.execute(f"insert into {ic.PowerLog.EXIT} values (2, ?, 'com.apple.WebKit.GPU', 8, 2, 11)", (ts(hours=5),))
        db.commit()
        db.close()

    def connections(self, times, proc="SpringBoard"):
        head = f"{BOOT:%Y-%m-%d %H:%M:%S}.000 Df apsd[9:1] [C0 A x:443 tcp] start\n"
        (self.dec / "nw_conn_starts.txt").write_text(head + "".join(
            f"{t:%Y-%m-%d %H:%M:%S}.000 Df {proc}[34:1f] [com.apple.network:connection] [C1 AB Hostname#0badcafe:443 tcp, attribution: developer] start\n" for t in times))

    def run_it(self, decoded=True):
        out = self.root / "out"
        ic.main([str(self.snap), "--out", str(out)] + (["--decoded", str(self.root / "decoded")] if decoded else []))
        return json.loads((out / "results.json").read_text(encoding="utf-8"))["snapshots"][0]

    # --- verdicts
    def test_nothing_unusual(self):
        r = self.run_it()
        self.assertEqual(r["verdict"], "NONE FOUND", r)
        self.assertEqual({c["status"] for c in r["checks"].values()}, {"CLEAR"})

    def test_live_code_is_active(self):
        self.spindump(js_in=("SpringBoard",))
        self.assertEqual(self.run_it()["verdict"], "ACTIVE")

    def test_allowed_app_and_browser_javascript_is_fine(self):
        self.spindump(js_in=("MobileSafari", "amsengagementd", "Shop"))
        self.assertEqual(self.run_it()["verdict"], "NONE FOUND")

    def test_missing_decode_is_never_clean(self):
        r = self.run_it(decoded=False)
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["checks"]["cpu_js"]["status"], "NOT RUN")

    def test_zero_without_browser_control_is_not_clean(self):
        self.samples(control=False)
        self.assertEqual(self.run_it()["verdict"], "INCOMPLETE")

    def test_supporting_signals_alone_only_ask_for_review(self):
        self.powerlog(upload=8_000_000, crash=True)
        r = self.run_it()
        self.assertEqual(r["verdict"], "REVIEW")
        self.assertEqual({k for k, c in r["checks"].items() if c["status"] == "SUPPORTING"}, {"net_upload", "webkit_crash", "crash_reports"})

    # --- old against current
    def test_old_infection_before_boot(self):
        self.samples(sb_js=True, start=BOOT - dt.timedelta(days=2), end=BOOT - dt.timedelta(hours=1),
                     extra=section("SpringBoard", 40, False, BOOT, CAPTURE, uuid="BBBB"))
        self.assertEqual(self.run_it()["verdict"], "HISTORICAL")

    def test_section_spanning_boot_needs_the_since_boot_decode(self):
        self.samples(sb_js=True, start=BOOT - dt.timedelta(days=2))
        self.assertEqual(self.run_it()["verdict"], "HISTORICAL?")
        clean = section("SpringBoard", 9, False, BOOT, CAPTURE)
        for n in ("cpu", "io"):
            (self.dec / f"{n}_since_boot.txt").write_text("No samples\n")
        self.assertEqual(self.run_it()["verdict"], "HISTORICAL?")
        for n in ("cpu", "io"):
            (self.dec / f"{n}_since_boot.txt").write_text(clean)
        self.assertEqual(self.run_it()["verdict"], "HISTORICAL")
        (self.dec / "cpu_since_boot.txt").write_text(section("SpringBoard", 9, True, BOOT, CAPTURE))
        self.assertEqual(self.run_it()["verdict"], "ACTIVE")

    def test_mac_in_another_time_zone(self):
        # Ends one hour before the boot in real time, but a +0300 Mac prints a clock time after it.
        text = (section("SpringBoard", 50, True, BOOT - dt.timedelta(hours=5), BOOT + dt.timedelta(hours=1)).replace("+0100", "+0300")
                + section("SpringBoard", 9, False, BOOT + dt.timedelta(hours=2), CAPTURE, uuid="BBBB")
                + section("com.apple.WebKit.WebContent", 20, True, BOOT, CAPTURE))
        for n in ("cpu_all.txt", "io_all.txt"):
            (self.dec / n).write_text(text)
        self.assertEqual(self.run_it()["verdict"], "HISTORICAL")
        self.connections([BOOT + dt.timedelta(minutes=m) for m in range(0, 60)])
        (self.dec / "nw_timezone.txt").write_text("+0300\n")
        self.assertEqual(self.run_it()["checks"]["beacon"]["data"]["hits"][0]["timing"], "before the last boot")

    def test_disk_burst_needs_a_crash_or_upload_nearby(self):
        self.spindump(js_in=("SpringBoard",))
        self.assertEqual(self.run_it()["checks"]["disk_burst"]["status"], "NOT COVERED")

    def test_update_and_unidentified_programs_are_reported(self):
        self.samples(sb_js=True, start=BOOT - dt.timedelta(days=2), end=BOOT - dt.timedelta(hours=1),
                     extra=section("SpringBoard", 40, False, BOOT, CAPTURE, uuid="BBBB") + section("Mystery", 5, True, BOOT, CAPTURE))
        db = sqlite3.connect(self.snap / "logs" / "powerlogs" / "p.PLSQL")
        db.execute("create table ConfigMetrics_DeviceConfig_14_2 (ID integer, timestamp real, Build text)")
        for i, (b, h) in enumerate((("98Z1", 40), ("99A1", 10))):
            db.execute("insert into ConfigMetrics_DeviceConfig_14_2 values (?, ?, ?)", (i, (CAPTURE - dt.timedelta(hours=h)).timestamp() + OFFSET, b))
        db.commit()
        db.close()
        r = self.run_it()
        self.assertEqual([b["build"] for b in r["builds"]], ["98Z1", "99A1"])
        self.assertEqual(r["checks"]["cpu_js"]["data"]["unidentified"], ["Mystery"])
        self.assertFalse(any("Mystery" in e["text"] for e in r["checks"]["cpu_js"]["evidence"]))
        self.assertEqual({(x["uuid"], x["js"]) for x in r["before_after"] if x["source"] == "CPU"}, {("AAAA", 3), ("BBBB", 0)})
        self.assertEqual({x["restarts_inside"] for x in r["before_after"]}, {0})
        self.assertEqual(r["network_of_flagged"], ["springboard: no network rows"])

    def test_shutdown_and_next_boot_are_one_restart(self):
        self.samples(sb_js=True, start=BOOT - dt.timedelta(days=2))
        self.assertEqual({x["restarts_inside"] for x in self.run_it()["before_after"]}, {1})

    def test_shutdown_log_identifies_closed_programs(self):
        with open(self.snap / "system_logs.logarchive" / "Extra" / "shutdown.0.log", "a") as f:
            f.write("\t\tremaining client pid: 9 (/usr/libexec/closedd/AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB)\n")
        self.assertEqual(ic.Snapshot(self.snap, None).kind("closedd"), "system")

    # --- single methods
    def test_sample_is_counted_once(self):
        f = self.dec / "one.txt"
        f.write_text(section("X", 5, True, BOOT, CAPTURE))
        x = ic.parse_samples(f)[0]
        self.assertEqual((x["samples"], x["js"], x["js_sql"]), (5, 3, 2))

    def test_clock_correction(self):
        self.powerlog(crash=True)
        self.assertIn("2030-01-10 07:00:00", self.run_it()["checks"]["webkit_crash"]["summary"])

    def test_beacon_and_jitter_and_burst(self):
        t0 = BOOT + dt.timedelta(hours=1)
        for gaps, want in (([60] * 20, "SUPPORTING"), ([221, 299, 262, 254, 271, 243] * 3, "SUPPORTING"),
                           ([10] * 20, "CLEAR"), ([5, 400, 30, 900, 61, 7] * 4, "CLEAR")):
            times = [t0]
            for g in gaps:
                times.append(times[-1] + dt.timedelta(seconds=g))
            self.connections(times)
            self.assertEqual(self.run_it()["checks"]["beacon"]["status"], want, gaps[:6])

    def test_forced_restart(self):
        (self.snap / "system_logs.logarchive" / "Extra" / "shutdown.0.log").write_text(f"SIGTERM: [{int((BOOT - dt.timedelta(days=1)).timestamp())}] x\n")
        self.assertEqual(self.run_it()["checks"]["shutdown"]["status"], "SUPPORTING")

    def test_program_outside_system_folders(self):
        with open(self.snap / "ps.txt", "a") as f:
            f.write("root 66 0:01.00 /private/var/tmp/agent\n")
        self.assertEqual(self.run_it()["checks"]["processes"]["status"], "SUPPORTING")

    def test_app_list_cannot_excuse_a_core_process(self):
        s = ic.Snapshot(self.snap, None)
        s.kinds, s.app_names = {}, {"SpringBoard", "Shop"}
        self.assertEqual((s.kind("SpringBoard"), s.kind("Shop"), s.kind("Other")), ("system", "app", "unknown"))

    # --- raw samples, no Mac
    CACHE, OLD = "11111111-2222-3333-4444-555555555555", "99999999-2222-3333-4444-555555555555"

    def raw(self, rows):
        """rows: (time, name, 'js' | 'sql' | '', is disk write[, cache])"""
        import gzip
        import uuid
        out = b"HEAD"
        for t, name, what, io, *cache in rows:
            us = int(t.timestamp() * 1e6)
            base = 0x190000000
            frames = {"js": [base + 0x9, base + 0x1010], "sql": [base + 0x9, base + 0x5010, base + 0x1010], "": [base + 0x9]}[what]
            rec = ic.REC + struct.pack("<IQQBH", 0, us // 10**6, us % 10**6, 8 if io else 0, 0)
            rec += ic.TASK + struct.pack("<i", 34) + bytes(24) + uuid.UUID(cache[0] if cache else self.CACHE).bytes + struct.pack("<Q", base - 0x180000000)
            rec += bytes(44) + name.encode()[:16].ljust(33, b"\0")
            rec += ic.THREAD + struct.pack("<II", 0, len(frames)) + bytes(16) + struct.pack("<Q", 0x5E) + struct.pack(f"<{len(frames)}Q", *frames)
            out += rec
        (self.snap / "microstackshots").write_bytes(gzip.compress(out))
        with open(self.snap / "spindump-nosymbols.txt", "a") as f:
            f.write(f"Shared Cache:     {self.CACHE} slid base address 0x1a0000000, slide 0x0 (System Primary)\n  Binary Images:\n"
                    f"         0x1a0001000 -        0x1a0001fff  JavaScriptCore   <X>  /System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore\n"
                    f"         0x1a0005000 -        0x1a0005fff  libsqlite3.dylib   <X>  /usr/lib/libsqlite3.dylib\n")
        for f in self.dec.glob("*_all.txt"):
            f.unlink()

    def test_raw_samples_give_exact_times_without_a_mac(self):
        t = BOOT + dt.timedelta(hours=1, milliseconds=173)
        s = dt.timedelta(seconds=1)
        self.raw([(t - 9 * s, "SpringBoard", "", False), (t, "SpringBoard", "js", False), (t + s, "SpringBoard", "sql", True), (t, "com.apple.WebKit.WebContent", "js", False)])
        r = self.run_it()
        self.assertEqual(r["verdict"], "ACTIVE")
        o = r["onset"][0]
        self.assertEqual((o["first"], o["last"], o["clean_before"], o["thread"]), ("2030-01-10 03:00:00.173", "2030-01-10 03:00:01.173", 1, "0x5e"))
        self.assertEqual([(x["js"], x["samples"], x["js_sqlite"]) for x in r["before_after"]], [(1, 2, 0), (1, 1, 1)])

    def test_raw_samples_before_the_boot_are_history(self):
        d = dt.timedelta(hours=1)
        self.raw([(BOOT - d, "SpringBoard", "js", False), (BOOT + d, "SpringBoard", "", False), (BOOT + d, "com.apple.WebKit", "js", False)])
        self.assertEqual(self.run_it()["verdict"], "HISTORICAL")

    def test_raw_samples_of_another_ios_version_are_a_gap(self):
        d = dt.timedelta(hours=1)
        self.raw([(BOOT - d, "SpringBoard", "js", False, self.OLD), (BOOT + d, "com.apple.WebKit", "js", False), (BOOT + d, "Mystery", "js", False)])
        r = self.run_it()
        self.assertEqual((r["verdict"], r["checks"]["cpu_js"]["status"]), ("INCOMPLETE", "NOT COVERED"))

    def test_cut_names_are_matched(self):
        self.raw([(BOOT, "HeuristicInterpreter", "js", False), (BOOT, "com.apple.WebKit", "js", False), (BOOT, "SpringBoard", "", True)])
        self.assertEqual(self.run_it()["verdict"], "NONE FOUND")

    def test_offline_retries(self):
        t = BOOT + dt.timedelta(hours=1)
        self.connections([t + dt.timedelta(minutes=i) for i in range(20)])
        (self.dec / "nw_failures.txt").write_text("".join(f"{t + dt.timedelta(minutes=i):%Y-%m-%d %H:%M:%S}.000 Df SpringBoard[34:1f] [com.apple.network:connection] "
            f"[C{i} Hostname#0badcafe:443 waiting parent-flow (unsatisfied (No network route))] event\n" * 2 for i in range(3)))
        self.assertIn("3 connections failed with no network", self.run_it()["checks"]["beacon"]["summary"])

    def test_dns_lists_every_address(self):
        q = b"\x03bad\x07example\0"
        reply = struct.pack(">HHHHHH", 1, 0x8180, 1, 2, 0, 0) + q + b"\0\1\0\1" + b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, n]) for n in (1, 2))
        udp = struct.pack(">HHHH", 53, 5000, 8 + len(reply), 0) + reply
        ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + bytes(8) + udp
        self.assertEqual(ic.dns_answers(101, ip), ("bad.example", ["192.0.2.1", "192.0.2.2"]))
        self.assertIsNone(ic.dns_answers(101, ip[:40]))

    # --- safety
    def test_evidence_is_not_changed_and_out_is_refused_inside_it(self):
        before = {p: p.read_bytes() for p in self.snap.rglob("*") if p.is_file()}
        self.run_it()
        self.assertEqual(before, {p: p.read_bytes() for p in self.snap.rglob("*") if p.is_file()})
        with self.assertRaises(SystemExit):
            ic.main([str(self.snap), "--out", str(self.snap / "report")])

    def test_archive_input(self):
        tgz = self.root / "s.tar.gz"
        with tarfile.open(tgz, "w:gz") as t:
            t.add(self.snap, NAME)
        ic.main([str(tgz), "--out", str(self.root / "o2"), "--decoded", str(self.root / "decoded")])
        self.assertEqual(json.loads((self.root / "o2" / "results.json").read_text(encoding="utf-8"))["snapshots"][0]["verdict"], "NONE FOUND")

    def test_capture_names_the_server(self):
        host = b"beacon.example"
        sni = struct.pack(">HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
        body = b"\x03\x03" + bytes(32) + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + struct.pack(">H", len(sni)) + sni
        hello = b"\x16\x03\x01" + struct.pack(">H", len(body) + 4) + b"\x01" + len(body).to_bytes(3, "big") + body
        block = lambda kind, b: struct.pack("<II", kind, len(b) + 12) + b + struct.pack("<I", len(b) + 12)
        data = block(1, struct.pack("<HHI", 101, 0, 0))
        for i in range(5):
            tcp = struct.pack(">HHIIBBHHH", 5000 + i, 443, 0, 0, 0x50, 24, 0, 0, 0) + hello
            ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + bytes([10, 0, 0, 2]) + bytes([192, 0, 2, 1]) + tcp
            t = int((CAPTURE.timestamp() + 60 * i) * 1e6)
            note = b"PID: 34, ProcName: SpringBoard, "
            pad = lambda b: b + bytes(-len(b) % 4)
            data += block(6, struct.pack("<IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(ip), len(ip)) + pad(ip) + struct.pack("<HH", 1, len(note)) + pad(note) + bytes(4))
        f = self.root / "c.pcapng"
        f.write_bytes(data)
        r = ic.check_pcap(f, lambda n: "system", CAPTURE.tzinfo)
        self.assertEqual(r["data"]["hits"], [{"process": "SpringBoard", "server": "beacon.example", "count": 5, "every_s": 60, "dns": []}])
        # Stopped in the last packet: still valid. Damaged in the middle: a gap, even if nothing was found.
        app = lambda n: "app"
        f.write_bytes(data[:-5])
        self.assertEqual(ic.check_pcap(f, lambda n: "system", CAPTURE.tzinfo)["data"]["hits"][0]["count"], 4)
        self.assertEqual(ic.check_pcap(f, app, CAPTURE.tzinfo)["status"], "CLEAR")
        one = (len(data) - 20) // 5
        for size in (b"\x03\0\0\0", b"\xff\xff\xff\x7f"):
            f.write_bytes(data[:20 + 3 * one + 4] + size + data[20 + 3 * one + 8:])
            r = ic.check_pcap(f, app, CAPTURE.tzinfo)
            self.assertEqual(r["status"], "NOT COVERED")
            self.assertIn("damaged at byte", r["summary"])

    # --- gaps and hostile or damaged input
    def test_no_samples_since_boot_is_a_gap(self):
        d = dt.timedelta(hours=1)
        old = [(BOOT - 2 * d, "SpringBoard", "js", False), (BOOT - 2 * d, "SpringBoard", "js", True), (BOOT - d, "com.apple.WebKit", "js", False)]
        self.raw(old)
        r = self.run_it()
        self.assertEqual(r["verdict"], "HISTORICAL?")
        self.assertIn("not covered", r["verdict_text"])
        self.assertNotIn("none since", r["verdict_text"])
        self.raw(old + [(BOOT + d, "SpringBoard", "", False)])
        r = self.run_it()
        self.assertEqual(r["verdict"], "HISTORICAL")
        self.assertIn("SpringBoard 1", r["verdict_text"])
        self.raw(old + [(BOOT - d, "securityd", "js", False), (BOOT + d, "SpringBoard", "", False)])
        r = self.run_it()
        self.assertEqual(r["verdict"], "HISTORICAL")
        self.assertIn("Not covered since then: securityd", r["verdict_text"])

    def fake(self, name, path):
        self.spindump()
        with open(self.snap / "spindump-nosymbols.txt", "a") as f:
            f.write(f"Process:          {name} [77]\nPath:             {path}\n\n  Thread 0x7    8 samples\n  8  ??? (JavaScriptCore + 1) [0x1]\n")
        return self.run_it()

    def test_excused_names_need_a_trusted_path(self):
        for name in ("maild", "amsengagementd", "com.apple.WebKit.GPU", "MobileSafari"):
            with self.subTest(name=name):
                r = self.fake(name, f"/private/var/tmp/{name}")
                self.assertEqual((r["verdict"], r["checks"]["live_js"]["status"]), ("REVIEW", "SUPPORTING"))
                self.assertIn("/private/var/tmp/", json.dumps(r["checks"]["live_js"]))
        self.assertEqual(self.fake("maild", "/System/Library/x/maild")["verdict"], "NONE FOUND")
        self.assertEqual(self.fake("helper", "/private/var/tmp/WebKit/helper")["verdict"], "REVIEW")
        self.assertEqual(self.fake("SpringBoard", "/private/var/tmp/SpringBoard")["verdict"], "ACTIVE")

    def test_damaged_captures_do_not_crash(self):
        block = lambda kind, b: struct.pack("<II", kind, len(b) + 12) + b + struct.pack("<I", len(b) + 12)
        packet = block(6, struct.pack("<IIIII", 0, 0, 0, 0, 0) + struct.pack("<HH", 1, 24) + b"PID: 1, ProcName: abcd, " + bytes(4))
        good = block(1, struct.pack("<HHI", 101, 0, 0)) + packet * 2
        f = self.root / "c.pcapng"
        for cut in range(len(good)):
            f.write_bytes(good[:cut])
            self.assertEqual(ic.check_pcap(f, lambda n: "system", CAPTURE.tzinfo)["status"], "NOT COVERED", cut)
        f.write_bytes(good[:-5])
        self.assertIn("middle of a packet", ic.check_pcap(f, lambda n: "system", CAPTURE.tzinfo)["summary"])

    def test_empty_powerlog_values_do_not_crash(self):
        self.samples(sb_js=True)
        self.powerlog(upload=5_000_000, crash=True)
        f = self.snap / "logs" / "powerlogs" / "p.PLSQL"
        for table in (ic.PowerLog.NET, ic.PowerLog.DISK, ic.PowerLog.EXIT):
            db = sqlite3.connect(f)
            cols = [c[1] for c in db.execute(f"pragma table_info({table})")]
            db.close()
            for col in cols[1:]:
                with self.subTest(table=table, column=col):
                    self.powerlog(upload=5_000_000, crash=True)
                    db = sqlite3.connect(f)
                    db.execute(f"update {table} set {col}=null")
                    db.commit()
                    db.close()
                    self.run_it()
        self.powerlog(upload=5_000_000)
        db = sqlite3.connect(f)
        db.execute(f"update {ic.PowerLog.NET} set CellOut=null, WifiIn=null, CellIn=null")
        db.commit()
        db.close()
        r = self.run_it()["checks"]["net_upload"]
        self.assertEqual(r["status"], "SUPPORTING")
        self.assertIn("5,000,000 B", json.dumps(r))

    # --- library and command
    def test_library_call_returns_what_it_writes(self):
        found = implantrace.run(str(self.snap), self.root / "lib", decoded=self.root / "decoded")
        self.assertEqual(found["snapshots"][0]["verdict"], "NONE FOUND")
        written = json.loads((self.root / "lib" / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(json.loads(json.dumps(found, default=str)), written)

    def test_mac_metadata_files_are_not_crash_reports(self):
        for name in ("x-2030-01-09-080000.ips", "._x-2030-01-09-080000.ips"):
            (self.snap / "crashes_and_spins" / name).write_text("{}")
        self.assertIn("oldest of 1 reports", self.run_it()["checks"]["crash_reports"]["summary"])
        tgz = self.root / "mac.tar.gz"
        with tarfile.open(tgz, "w:gz") as t:
            t.add(self.snap, NAME)
        implantrace.run(tgz, self.root / "mac")
        self.assertEqual([f.name for f in (self.root / "mac").rglob("*.ips")], ["x-2030-01-09-080000.ips"])

    def test_library_refuses_bad_input(self):
        (self.root / "empty").mkdir()
        (self.root / "bad.tar.gz").write_bytes(b"not an archive")
        for snaps, out in (([], "o"), ([self.root / "missing"], "o"), ([self.root / "empty"], "o"), ([self.root / "bad.tar.gz"], "o"),
                           ([self.snap], self.snap / "report")):
            with self.subTest(snaps=snaps), self.assertRaises(implantrace.InputError):
                implantrace.run(snaps, self.root / out)
        self.assertFalse((self.snap / "report").exists())

    def test_command_from_another_folder(self):
        script = Path(__file__).resolve().parents[1] / "check.py"
        call = lambda *a: subprocess.run([sys.executable, "-I", str(script), *a], cwd=self.root, capture_output=True, text=True, encoding="utf-8")
        self.assertIn("NOT RUN and NOT COVERED must appear", call("playbook").stdout)
        self.assertIn("what fools it", call("methods").stdout)
        self.assertEqual(call("nonsense").returncode, 2)
        r = call("check", NAME, "--decoded", "decoded", "--out", "cmd")
        self.assertEqual((r.returncode, (self.root / "cmd" / "report.md").is_file()), (0, True), r.stderr)


if __name__ == "__main__":
    unittest.main()
