# Validation

This document describes how Implantrace has been tested and what the results do and do not show. All tests on real evidence concern one device, described in the
[case study](case-study.md). That evidence contains personal data and is not published.

## 1. Tests on real evidence

| Test | Method | Result |
|---|---|---|
| Comparison with an answer key | Six sysdiagnoses and two packet captures analysed; results compared with a key created from an earlier investigation of the same case (`tests/validate_case.py`) | 56 of 56 checks match |
| Comparison with Apple's decoder | JavaScript counts per minute and process, over 30 minutes, compared with `spindump` on macOS | 40 of 40 pairs equal |
| Archive and folder input | The same sysdiagnose analysed as `.tar.gz` and as an unpacked folder | Identical results |
| Evidence after the restart and update | Three sysdiagnoses taken after the restart | No JavaScript in 866 samples of the affected processes |

## 2. Sealed investigations

An AI agent received the raw evidence and a general playbook in an isolated environment. It received no times, server names or earlier conclusions. Its report was
scored against 16 points defined before the first run.

| Run | Playbook | Score |
|---|---|---|
| 1 | First version | 14 of 16 |
| 2 | Revised after run 1, with one additional log export | 16 of 16 |

Run 1 missed the volume written by the keychain service, the second server address, and the explanation for a changed contact interval.

## 3. Synthetic tests

`tests/test_implantrace.py` contains 36 tests on invented data. They cover each result, damaged and incomplete input, imitated process names, clock correction, archive handling, DNS and TLS parsing, and
the rule that evidence is never modified. Run them with `python3 -m unittest discover tests`.

## 4. Limits of this validation

- **One device.** The results show consistency within one case, not accuracy on other devices.
- **No independent assessment.** Detector, answer key and scoring were produced within the same project. Run 2 followed changes prompted by run 1.
- **Not fully blind.** The agent knew that malware was suspected, and the playbook directs attention to JavaScript in system processes.
- **No control group.** No uncompromised device has been tested, so the false-positive rate is unknown.
- **Not yet executed:** `tools/decode_mac.sh`, and the tool itself on macOS.

## 5. Changes

Version 0.2.0 renames the project to Implantrace and changes no function. Version 0.1.1 corrects four defects that were found with invented data:

- With no samples since the last restart, the result still stated that no indicators had been seen since then. The period is now reported as not covered.
- A program that imitated a permitted name, such as `maild`, was excused even outside the system folders. The same applied to browser names.
- A cut-off or damaged packet capture stopped the program.
- Empty values in PowerLog stopped the program.

The results for the case above did not change. The descriptions now state how many samples cover the time since the restart.

## 6. Next step

Evaluation on 5 to 10 uncompromised iPhones with different iOS versions, with the owners' consent. Results will be published here, including false positives.
