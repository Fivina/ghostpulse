# Methods: what each one sees, and what fools it

| Method | Source | Strength | Needs a Mac decode |
|---|---|---|---|
| JavaScript threads live in system processes | `spindump-nosymbols.txt` | decides | no |
| JavaScript in CPU samples | `microstackshots` | decides | no |
| JavaScript in disk-write samples | `microstackshots` (I/O) | decides | no |
| Fixed-interval connections | unified log | supports | yes |
| Sudden uploads by system processes | PowerLog | supports | no |
| Disk bursts of flagged processes | PowerLog | supports | no |
| Browser-engine crashes | PowerLog | supports | no |
| Crashes without a crash report | PowerLog and `crashes_and_spins` | supports | no |
| Shutdown history | `shutdown*.log`, spindump | supports | no |
| Programs outside system locations | `ps.txt` | supports | no |
| Packet capture | `.pcapng` with process names | supports | no |

## Methods that decide

**Live threads.** Apple's system processes normally do not run the JavaScript engine. A `JavaScriptCore` frame in a
thread of SpringBoard or securityd means script code is executing there. It shows only the two seconds of the capture.

**CPU samples.** iOS records short snapshots of what the processor does over several days. The detector counts samples
that contain a JavaScriptCore frame, once per sample at its outermost frame. Details that matter:
- Sections are kept apart by process name **and** binary ID. After an iOS update the old binary's section can still hold
  the infection while the new one is clean.
- A section is a summary. If it spans the last boot, only a separate decode from the boot onwards shows whether the
  code came back.
- Browsers are the control. If they show no JavaScript, the method proved nothing.

**Reading the samples without a Mac.** The file is a list of single samples with time, process, thread and stack. The position of
JavaScriptCore comes from the image list in `spindump-nosymbols.txt`, matched by shared-cache ID. That is what gives exact first and
last times. Two limits: the format is undocumented and may change with iOS, and samples from another iOS version stay unread unless a
snapshot of that version is included. If counts look odd, compare with the Mac decode. Process names are cut to 16 characters.

**Disk-write samples.** The same idea, for the code that caused a disk write. JavaScript leading into `libsqlite3` means
a script was writing a database. The samples hold no file names, so which database remains unknown.

A system program that was not running at capture and appears in no path list is "unidentified". JavaScript in it is reported
as SUPPORTING, not as a FINDING, so read those names.

**What fools them:** Apple processes that use JavaScript by design. The detector carries a short list
(`ALLOW_JS`: amsengagementd, HeuristicInterpreter, reversetemplated, maild). It comes from **one** device. A new name on
another iPhone may be normal; compare with a known clean phone on the same iOS version before calling it an implant.

Names are only trusted together with a path. A program outside the system and app folders is never excused as a browser or as a known JavaScript user, whatever it is
called. The samples hold names but no paths, so this relies on the paths in `spindump-nosymbols.txt` and the shutdown log. A program that imitated an excused name and
was closed at capture time could still be missed in the history.

**After a restart** there may be only a few samples, or none for a process. The report gives the number per process. Few samples are weak evidence that code is gone.

## Methods that support

**Fixed-interval connections.** Flags a system process that contacts the same host at a steady interval for at least ten
minutes. iOS hides the host as `Hostname#xxxxxxxx`; only a packet capture shows the real name. Push and sync services
can be regular too.

**Offline retries.** Failed attempts ("No network route") show an implant that stays alive without a network. They usually come at a
different interval than normal check-ins, so a changed interval is often just the phone being offline.

**Uploads.** Flags a system process that was silent for over a day and then uploaded at least 1 MB within an hour, mostly
outgoing, and one-off uploads far above a process's own normal. Syncing explains many of these. If the start of the
upload lies before the table begins, this check is blind to it.

**PowerLog clock.** It can be many minutes wrong. The detector reads the correction from PowerLog's own offset table and
confirms it with the sysdiagnose start event. The report states both; never reuse an offset from another device.

**Browser crashes.** Exploits often crash the browser's graphics or content process. So do ordinary bugs. SIGKILL and
SIGTERM are normal and ignored.

**Crash without a report.** Can mean deleted reports, or reports that simply expired. The data cannot tell which.

**Shutdown history.** A boot without an orderly shutdown means a forced restart, a crash, an empty battery or a phone that
was off.

**Programs outside system locations.** Script implants live inside genuine Apple processes, so this check being clear says
little about them.

**Screen activity.** The report lists the apps on screen around the first JavaScript samples. It helps to tell the page that was open
from an app that merely came up at the same moment. Being on screen is not proof of being the cause.

**Packet capture.** The only method that names the server. The DNS replies list all its addresses, which matters for blocking and reporting. It shows only the minutes it ran. A file that ends in the middle of a packet is normal when a capture is stopped; damage inside the file is reported as a gap.

**Disk bursts.** Only looked at for flagged processes, and only next to a browser crash, a sudden upload or the first JavaScript sample. Every busy process
has a largest interval, so size alone means nothing.

## Not automated: do these by hand when it matters

- **What the script called.** Compare the libraries below the JavaScriptCore frames, and the frame offsets between processes.
  Offsets that also appear in an allowed process are generic, not a fingerprint.
- **Apple's own apps** (`/Applications/...`). JavaScript in them is treated like any app's and not reported.
- **Jetsam memory** of system processes over time, **sandbox violations**, **unnamed binary images**, and log lines about
  **deleted crash folders**. Weak signals on their own; compare across snapshots.

## Limits

- "None found" describes the covered window. It is not proof of a clean phone.
- Code that runs briefly or rarely can fall between samples.
- The decisive rule catches script-based implants. Native-code implants need other methods, such as indicator lists.
- Samples last a few days. An older infection removed by a restart may leave nothing.
- Thresholds and the allowed list come from one investigated device. The false-alarm rate has not been measured.
