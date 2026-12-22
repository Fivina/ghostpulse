# Case study: DarkSword-type in-memory implant on an iPhone (anonymised)

**Purpose.** This document illustrates how a confirmed finding appears in the evidence. It is not a template: conclusions about another device must rest on that
device's own data. How the results were tested is described in [validation.md](validation.md).

**Redactions.** Names, dates, attacker infrastructure, affected accounts and message contents have been withheld.

## 1. Scope

| Item | Description |
|---|---|
| Device | One iPhone running an outdated iOS 18.4 beta |
| Evidence | Six sysdiagnoses taken before and after a restart and an iOS update, and two packet captures |
| Entry point | Web page opened in Safari; the site was not identified |
| Affected processes | `mediaplaybackd`, `SpringBoard`, `securityd` |

**How it came to light.** The owner's WhatsApp account sent payment requests that the owner had not written. Checks for unknown applications, configuration
profiles and processes, the shutdown log, and the public MVT indicators (6,548 domains, 83 process names, 679 application identifiers) produced no evidence of
compromise. The samples that iOS records for power and performance diagnostics did.

**Consequences.** A restart removed the implant. Sessions stolen earlier remained valid, and two further accounts were misused hours later.

## 2. Timeline

Times are relative to T, the first sample containing injected code. Execution may have begun shortly before T.

| Time | Observation | Source |
|---|---|---|
| T | First JavaScript sample in `mediaplaybackd` (media service) | CPU samples |
| T + approx. 3 s | Safari's graphics process crashes; the only such crash in three days | PowerLog |
| T + approx. 15 s | Crash-report directory deleted and recreated | Backup index (outside the scope of Implantrace) |
| T + 27 s | First JavaScript sample in `SpringBoard` (home screen) | CPU samples |
| T + 59 s | First JavaScript sample in `securityd` (keychain service), with writes through SQLite | CPU and disk-write samples |
| Same period | `securityd` writes 24 MB, its highest volume in three days | PowerLog |
| Within approx. 12 min | `SpringBoard` uploads 8.8 MB, with no recorded upload on the preceding day | PowerLog |
| Following approx. 30 h | `SpringBoard` contacts one server every 60 seconds | Unified log, packet capture |
| After an orderly restart | No JavaScript in the affected processes; no further contact with the server | CPU samples, spindump, packet capture |

## 3. Sample comparison

iOS records two kinds of call-stack samples: CPU samples and disk-write samples. The table counts samples whose stack contains the JavaScript engine.

| Process | 47 h before | 25 h after |
|---|---|---|
| `SpringBoard` | 0 of 247 | 53 of 305 |
| `mediaplaybackd` | 0 of 95 | 113 of 330 |
| `securityd` | 0 of 76 | 3 of 92 |
| **Total** | **0 of 418** | **169 of 727** |
| of which CPU samples | 0 of 287 | 155 of 532 |
| of which disk-write samples | 0 of 131 | 14 of 195 |

## 4. Network findings

| Item | Observation | Source |
|---|---|---|
| Baseline | No recorded `SpringBoard` traffic for 38 hours before the upload | PowerLog |
| Upload | 8.8 MB within minutes of the first injected code; 10.8 MB sent in total | PowerLog |
| Interval | Median 60 to 61 s, with 73 and 118 connections in two separate periods | Unified log |
| Thread | Same thread ID for the connections and for the JavaScript, within one boot session | Unified log, CPU samples |
| DNS | One server name, two addresses in a shared hosting network | Packet capture |
| TLS | Five handshakes at 60 s intervals, TLS 1.2, server name in clear text | Packet capture |
| Volume per contact | 0.8 to 1.2 KB sent, 0.8 to 4.7 KB received | Packet capture |
| Offline | 47 failed attempts recorded; the median interval rose to approximately 4.4 minutes in the longer period | Unified log |
| After restart | No contact with the server in 2,795 packets over five minutes | Packet capture |

**Interpretation.** The upload volume, the fixed interval and the shared thread are separate observations from different sources. None is conclusive alone, since
legitimate services also upload data and connect regularly. Together with JavaScript in the same thread, they link the network activity to the injected code.

**Limits.** The transmitted content was encrypted and is unknown. iOS redacted the server name in the unified log, so the capture was the only source for it.

## 5. Assessment

| Conclusion | Confidence | Basis |
|---|---|---|
| Injected JavaScript executed in three system processes | Confirmed | CPU samples, spindump |
| Data was uploaded and a remote server contacted regularly by the injected code | Confirmed | PowerLog, unified log, packet capture |
| The keychain was copied and included in the upload | Likely | Process, write path and data volumes are consistent; the content was not recovered |
| The tooling belongs to the DarkSword family | Consistent with published reports | Behavioural comparison only |
| Identity of the operator | Unknown | No supporting evidence |

## 6. Lessons for investigators

1. **Absence of indicators is not absence of compromise.** An initial AI-assisted review concluded that the device had not been compromised. It had examined
   evidence in which this type of implant leaves no trace.
2. **Test the initial hypothesis.** A vulnerability in a messaging application was suspected first. The evidence identified the browser as the entry point.
3. **Calibrate clocks before correlating sources.** The PowerLog clock differed from real time by almost 15 minutes.
4. **Account for connectivity.** A change in the contact interval was caused by retries while the device was offline, not by new behaviour.

## 7. Observed signs of compromise

The following signs were observed in this case. Apart from JavaScript in system processes, each also has ordinary causes and does not prove an infection.

| Sign | Visible to the owner | Observed in this case |
|---|---|---|
| Safari froze and the iPhone needed a forced restart | Yes | Shortly before the compromise; a connection is possible but not proven |
| WhatsApp messages the owner did not write, asking contacts for money | Yes | The following day, sent from another device |
| Notifications of new logins or unknown sessions in other accounts | Yes | After the implant had been removed |
| Safari's graphics process crashed | No, only in diagnostic data | Within seconds of the first injected code |
| JavaScript in `SpringBoard`, `mediaplaybackd` and `securityd` | No, only in diagnostic data | In `securityd` for a few seconds during the compromise; in the other two for hours, and still present in a capture shortly before the restart |
| Regular contact between a system process and an unknown server | No, only in diagnostic data | Every 60 seconds |

The implant itself produced no visible warning, unknown app or configuration profile.

## 8. Comparison with existing tools

Existing tools address different questions and remain valuable. The table describes why each approach did not, or would not be expected to, identify this implant.

| Approach | Detection basis | Relevance to this case | Basis of assessment |
|---|---|---|---|
| MVT [2] | Published indicators | The server was newly registered and unlisted; the affected processes were genuine Apple software | Public indicators applied: no match |
| iShutdown [3] | Anomalous entries in the shutdown log | The code ran inside genuine processes, so no anomalous path was recorded | Log reviewed manually; script not run |
| EU Sysdiagnose Analysis Framework [4] | Structured parsing and detection rules | No parser for CPU samples | Source code review |
| TraceScan [5] | Published indicators | Documentation lists no process indicators for DarkSword | Documentation review |
| iVerify (commercial) [1] | Not public | Vendor states that its apps detect live DarkSword infections | Not tested |

Assessment date: 22 December 2026. No public tool that decodes these samples for implant detection was identified. Corrections are welcome as issues.

## 9. References

1. iVerify, [*Inside DarkSword: A New iOS Exploit Kit Delivered Via Compromised Legitimate Websites*](https://iverify.com/blog/darksword-ios-exploit-kit-explained), March 2026.
2. [Mobile Verification Toolkit (MVT)](https://github.com/mvt-project/mvt).
3. Kaspersky, [iShutdown](https://github.com/KasperskyLab/iShutdown); method described in [*A lightweight method to detect potential iOS malware*](https://securelist.com/shutdown-log-lightweight-ios-malware-detection-method/111734/), January 2024.
4. European Commission, EC DIGIT CSIRC, [Sysdiagnose Analysis Framework](https://github.com/EC-DIGIT-CSIRC/sysdiagnose).
5. [TraceScan](https://github.com/iAnonymous3000/tracescan).
