# Implantrace: DarkSword-type iPhone spyware detection from a sysdiagnose

Implantrace examines iPhone and iPad sysdiagnoses for script-based in-memory implants, such as DarkSword-type spyware. It combines two independent lines of
evidence: **what the processor executed** and **what the device sent over the network**. Each finding in the report cites its source.

- **Offline:** no network connections and no third-party packages
- **Non-invasive:** no jailbreak and no software on the device
- **Traceable:** findings cite the source file and line or record
- **Explicit about gaps:** checks that could not run are reported, never treated as passed

> **Status: early release (0.2.0).** Developed from a single confirmed case. The false-positive rate has not been measured. Results require human review.

## Background

Implantrace was developed during the investigation of a compromised iPhone on which established checks, including 6,548 published spyware domains, produced no
match. CPU and disk-write samples showed JavaScript executing in the home screen, media and keychain services: 0 of 418 samples before the compromise and
169 of 727 after.
Network records showed the home screen process contacting one server every 60 seconds, from the same thread that executed the JavaScript.
See the [anonymised case study](docs/case-study.md) and the [validation](docs/validation.md).

## Capabilities

Every entry describes implemented behaviour or a documented playbook procedure. *Sysdiagnose* means that no further input is required.

### Execution evidence

| Capability | Mode | Input |
|---|---|---|
| Detect JavaScript in system processes at the time of capture | Automatic | Sysdiagnose |
| Detect it in CPU and disk-write samples from the preceding days | Automatic | Sysdiagnose |
| Report the first and last affected sample per process, to the millisecond | Automatic | Sysdiagnose |
| Distinguish activity before and after the last restart, and across iOS updates | Automatic | Sysdiagnose |
| Verify the method against browser processes as a control | Automatic | Sysdiagnose |
| Identify the libraries called by the injected code | Manual, playbook | Sysdiagnose |

### Network evidence

| Capability | Mode | Input |
|---|---|---|
| Detect sudden uploads by system processes, with byte counts | Automatic | Sysdiagnose |
| Detect connections at fixed intervals (beaconing) per process | Automatic | Unified log export (macOS) |
| Detect connection attempts that continue while the device is offline | Automatic | Unified log export (macOS) |
| Identify the contacted server by process, from the TLS server name (SNI) | Automatic | Packet capture with process names |
| List every address returned by DNS for a server contacted at fixed intervals | Automatic | Packet capture with process names |
| Match the connecting thread to the thread executing JavaScript | Manual, playbook | Unified log export (macOS) |
| Examine the TLS version and server certificate | Manual, playbook | Packet capture |

iOS redacts server names in the unified log. A sysdiagnose alone can therefore show *that* a process contacts a server regularly, but not *which* server.
Identifying it requires a packet capture taken while the implant is active.

### Supporting evidence

| Capability | Mode | Input |
|---|---|---|
| Browser-engine crashes, and crashes without a matching report | Automatic | Sysdiagnose |
| Disk activity bursts of affected processes | Automatic | Sysdiagnose |
| Applications on screen around the first affected sample | Automatic | Sysdiagnose |
| Restarts without an orderly shutdown; programs outside system locations | Automatic | Sysdiagnose |
| Correction of the PowerLog clock before events are correlated | Automatic | Sysdiagnose |
| Side-by-side comparison of several sysdiagnoses | Automatic | Two or more sysdiagnoses |

### Out of scope

Implantrace does not remove spyware, monitor a device in real time, decrypt traffic, recover stolen data, attribute an attack or certify a device as clean.

## Components

| Component | Purpose |
|---|---|
| Playbook | Investigation procedure, from evidence preservation to reporting |
| Python library and command | Runs all methods and generates the report |
| Agent instructions | Allow an AI agent to apply the playbook and the tool |

A standalone agent skill is available at **[implantrace-skill](https://github.com/Fivina/implantrace-skill)**.

## Quick start

Requires Python 3.12 or newer. No installation is necessary:

```
git clone https://github.com/Fivina/implantrace
cd implantrace
python3 -I check.py check <sysdiagnose folder or .tar.gz> [more ...] --out <report folder>
```

On Windows, use `py -3` instead of `python3`.

| Command | Function |
|---|---|
| `check` | Runs all methods and writes `report.md` and `results.json` |
| `playbook` | Prints the investigation procedure |
| `methods` | Prints the scope and known weaknesses of each method |

| Option for `check` | Function |
|---|---|
| `--pcap <file>` | Includes packet captures that contain process names |
| `--decoded <folder>` | Includes a unified log export created on a Mac with `tools/decode_mac.sh`, which enables the fixed-interval connection check |

Multiple sysdiagnoses are compared side by side. The CPU sample analysis does not require a Mac.

### Python library

After `pip install .`:

```python
from implantrace import run, guide

found = run(["sysdiagnose_..."], out="report")
for s in found["snapshots"]:
    print(s["capture"], s["verdict"], s["verdict_text"])

print(guide("playbook"))
```

### AI agents

Open the repository in Claude Code or another agent and request the analysis of a sysdiagnose. Instructions are provided in `AGENTS.md`.

## Results

| Result | Meaning |
|---|---|
| `ACTIVE` | Injected code at the time of capture or since the last restart |
| `HISTORICAL` | Injected code before the last restart, none in the samples taken since. The text gives the number of samples per process and names any process without samples |
| `HISTORICAL?` | Injected code in the recorded history, but the time since the last restart is not covered or not resolved |
| `REVIEW` | No injected code, but supporting signals require an explanation |
| `INCOMPLETE` | Essential checks could not be performed |
| `NONE FOUND` | No indicators within the period covered |

Only JavaScript execution inside a system process constitutes a finding. All other signals are supporting evidence. For automation, read
`snapshots[].verdict` in `results.json`; the exit code indicates only whether the program completed.

## Comparison with existing tools

| Approach | Detection basis | Detects an unpublished script implant in a genuine Apple process |
|---|---|---|
| Indicator matching, e.g. [MVT](https://github.com/mvt-project/mvt) | Known domains, process names and files | Only after relevant indicators are published |
| Shutdown log analysis, e.g. [iShutdown](https://github.com/KasperskyLab/iShutdown) | Anomalous entries at restart | Not expected, because the process itself is genuine |
| Structured parsing, e.g. [EU Sysdiagnose Analysis Framework](https://github.com/EC-DIGIT-CSIRC/sysdiagnose) | Parsed data and detection rules | Not from CPU samples, for which no parser exists |
| **Implantrace** | JavaScript execution in system processes | Yes, provided the code was running when iOS took a sample |

Assessment date: 22 December 2026. Implantrace does not check published indicators and should be used alongside MVT. A detailed comparison is part of the
[case study](docs/case-study.md#8-comparison-with-existing-tools).

## Frequently asked questions

**For iPhone owners**

### How can I check whether my iPhone has been hacked?

Create a sysdiagnose and analyse it with Implantrace. For broader coverage, also run [MVT](https://github.com/mvt-project/mvt),
which checks for published indicators.

### My WhatsApp account sent messages I did not write. Is my iPhone infected?

Not necessarily. Unknown linked devices, a shared verification code or a SIM swap are common causes. Check Settings > Linked Devices in WhatsApp first. An
infected device becomes more plausible if iOS is outdated and no other cause is found. In this case the linked devices showed nothing unusual.

### Can an iPhone be hacked by visiting a website?

Yes, if it runs a vulnerable iOS version. In this case the entry point was a web page in Safari on an outdated iOS 18.4 beta. No app was installed.

### Can iPhone spyware hide without leaving an app or file?

Yes. DarkSword is reported to run inside genuine Apple processes without a traditional binary implant. This is why Implantrace examines CPU samples.

### What should I do first if I suspect an active infection?

1. Enable airplane mode and disable Wi-Fi. Do not restart the device yet.
2. Create a sysdiagnose and copy it to a computer.
3. Restart the device and install the latest iOS version.
4. From a separate, trusted device, change passwords **and end all active sessions**.

### How is a sysdiagnose created?

Briefly press both volume buttons and the side button together, then wait approximately ten minutes. The file appears under
Settings > Privacy & Security > Analytics & Improvements > Analytics Data.

### Does restarting an iPhone remove spyware?

It removed the implant in this case, which existed only in memory. A restart does not recover stolen data or invalidate stolen sessions.

### Which iOS versions does DarkSword affect?

Google reports support for iOS 18.4 through 18.7 and states that all vulnerabilities were fixed by iOS 26.3
([Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain)).

### Is any data transmitted?

Implantrace makes no network connections. Content read by an AI agent is, however, processed by the agent's provider, and a sysdiagnose contains extensive
personal data. The tool can be run without an agent.

### Where can people at risk obtain help?

Contact the [Access Now Digital Security Helpline](https://www.accessnow.org/help/) or the national CERT.

**Technical questions**

### How can DarkSword be detected on an iPhone?

DarkSword is reported to run as JavaScript inside existing Apple processes, without a traditional binary implant
([iVerify](https://iverify.com/blog/darksword-ios-exploit-kit-explained)). Implantrace therefore looks for JavaScript execution in system processes in the
CPU samples of a sysdiagnose. This identified the implant in the one case examined. Samples from other DarkSword infections have not been tested.

### Is JavaScriptCore in SpringBoard, securityd or mediaplaybackd normal?

In the device examined, none of these processes showed JavaScript in 418 samples before the compromise or after the restart that removed the implant. Other
Apple processes, such as `amsengagementd`, use JavaScript legitimately. A match in another process or iOS version needs comparison with a known clean device.

### What are microstackshots, and how can they be decoded without a Mac?

Microstackshots are call-stack samples that iOS records for power and performance diagnostics. They are stored in the `microstackshots` file of a sysdiagnose.
Apple's `spindump` decodes them on macOS. Implantrace reads them directly in Python on Windows, and is written to run on Linux and macOS as well. The record
layout is documented in the [playbook](src/implantrace/playbook/playbook.md).

### Does a mediaplaybackd or WebKit crash mean that an iPhone is infected?

No. Such crashes also have ordinary causes. Implantrace treats them as supporting evidence and never as a finding on their own.

### Which server does a process contact, if iOS shows only `Hostname#`?

iOS replaces server names in the unified log. A packet capture with process names, taken while the activity continues, can reveal the name through DNS or the
TLS handshake. Implantrace reads such captures with `--pcap`.

### Can it detect Pegasus, Predator or Coruna?

This has not been tested. Implantrace covers script-based implants only. Use [MVT](https://github.com/mvt-project/mvt) for published Pegasus and Predator indicators.

## Limitations

- The false-positive rate has not been measured. Evaluation on uncompromised devices is outstanding (see [validation](docs/validation.md)).
- Validation is limited to one device, on iOS 18.4 beta and, after its update, iOS 27.3.
- The primary rule covers script-based implants only, not native-code spyware.
- Network evidence has gaps: packet analysis reads unencrypted DNS and TLS over TCP. It does not read encrypted DNS or QUIC, and TLS servers that hide
  their name (ECH) are not identified. A capture shows only the minutes it ran.
- CPU samples cover only a few days, and briefly executed code may not be recorded.
- `tools/decode_mac.sh` is based on commands that were verified manually; the script itself has not yet been run.
- Some procedures remain manual and are listed in `methods.md`.

A result of `NONE FOUND` does not establish that a device is free of compromise.

## Repository structure

| Path | Content |
|---|---|
| `src/implantrace/` | Library: `detector.py` (methods and verdict), `cli.py` (commands) |
| `src/implantrace/playbook/` | `playbook.md` (procedure), `methods.md` (scope and weaknesses of each method) |
| `docs/` | `case-study.md` (anonymised case), `validation.md` (tests and their limits) |
| `check.py` | Entry point for use without installation |
| `AGENTS.md`, `CLAUDE.md`, `skills/` | Agent instructions |
| `tools/decode_mac.sh` | Optional unified log export (macOS) |
| `tests/` | Unit tests on synthetic data; `validate_case.py` compares results with an external answer key |

Run the tests with `python3 -m unittest discover tests`.

## Glossary

| Term | Meaning |
|---|---|
| Sysdiagnose | Diagnostic archive that any iPhone or iPad user can create |
| Microstackshots | Periodic call-stack samples of running processes, included in a sysdiagnose |
| JavaScriptCore | Apple's JavaScript engine, used by Safari and WebKit |
| SpringBoard | iOS process that provides the home screen |
| `mediaplaybackd` | iOS media playback service, named in public DarkSword analyses |
| `securityd` | iOS service that manages the keychain |
| PowerLog | iOS database of battery, network and process activity |
| In-memory or fileless implant | Malicious code that runs without a program file on disk |
| Beaconing | Regular contact between malicious code and its server |

## Privacy and contributions

A sysdiagnose contains extensive personal data. **Do not attach a sysdiagnose, report or log excerpt to an issue.** `.gitignore` excludes common evidence
formats, but review every commit. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report false positives safely.

## Licence

Copyright 2026 Fivina. Licensed under the Apache License 2.0, see [LICENSE](LICENSE). This project is not affiliated with Apple or the organisations named above.
