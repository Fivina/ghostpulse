# GhostPulse: iPhone spyware detection from a sysdiagnose

**Finds in-memory implants in iPhone sysdiagnoses.** Malware can hide its files and delete its crash reports, but its code still has to run. iOS
records what runs, and GhostPulse reads those records: no jailbreak, no app on the phone, no network, no packages.

It was built after a real DarkSword-type infection in which unknown apps, the shutdown log and 6,548 known spyware domains all came back with nothing.
The CPU samples showed JavaScript running inside the iPhone's home screen and keychain service: 0 of 418 samples before the attack, 98 of 727 after.
**[Read the anonymised story](https://github.com/Fivina/ghostpulse-skill#the-story-every-standard-check-found-nothing)**.

> Early version, built from one infected iPhone. The false-alarm rate is unknown. "None found" never means "clean".

One repo holds the **playbook** (how to investigate), the **pipeline** (a Python library and command that runs every method and writes a cited
report) and the **instructions for AI agents** to use both. Want only the agent skill? See
**[ghostpulse-skill](https://github.com/Fivina/ghostpulse-skill)**.

## What makes it different

| | Looks for | Finds an unknown script implant inside an Apple process? |
|---|---|---|
| Indicator lists, such as [MVT](https://github.com/mvt-project/mvt) | Known domains, process names, files | Only once its indicators are published |
| Shutdown log, such as [iShutdown](https://github.com/KasperskyLab/iShutdown) | Suspicious programs at restart | Not when the program itself is genuine |
| Parsers, such as the [EU framework](https://github.com/EC-DIGIT-CSIRC/sysdiagnose) | Structured data plus rules | No parser for the CPU samples (22 December 2026) |
| **GhostPulse** | JavaScript running where it does not belong | Yes, if it ran while iOS was sampling |

They complement each other. GhostPulse does not check indicator lists, so run MVT as well.
[Why this method worked, and its blind spots](https://github.com/Fivina/ghostpulse-skill#why-this-method-worked).

## Use

Python 3.12 or newer. No packages, no network, nothing to install:

```
python3 -I check.py check <sysdiagnose folder or .tar.gz> [more ...] --out <report folder>
python3 -I check.py playbook
python3 -I check.py methods
```

On Windows use `py -3` instead of `python3`. Several snapshots appear as columns. `--pcap` adds live captures. `--decoded` adds the
connection check, from an export made on a Mac with `tools/decode_mac.sh`; the CPU-sample check needs no Mac.

As a library, after `pip install .`:

```python
from ghostpulse import run, guide

found = run(["sysdiagnose_..."], out="report")
for s in found["snapshots"]:
    print(s["capture"], s["verdict"], s["verdict_text"])

print(guide("playbook"))
```

**With an agent:** open the repo in Claude Code or another agent and ask it to check a sysdiagnose. It reads `AGENTS.md`, then the playbook.

## What is inside

| Path | What it is |
|---|---|
| `src/ghostpulse/` | The library: `detector.py` has all methods and the verdict, `cli.py` the commands |
| `src/ghostpulse/playbook/` | `playbook.md`, the procedure, and `methods.md`, what each method sees and what fools it |
| `check.py` | Runs the tool from a clone |
| `AGENTS.md`, `CLAUDE.md`, `skills/` | Entry points for agents. They point to the playbook |
| `tools/decode_mac.sh` | Optional export of the unified log, Mac only |
| `tests/` | Tests on invented data, and `validate_case.py` to compare a run with an answer key kept outside this repo |

## Results

`ACTIVE`, `HISTORICAL`, `HISTORICAL?` (timing unsettled), `REVIEW`, `INCOMPLETE`, `NONE FOUND`. Only JavaScript inside a system
process counts as a finding. A check that could not run is shown as a gap, never as clean. For automation, read
`snapshots[].verdict` in `results.json`; the exit code says only whether the program ran.

## Status and limits

Early version, built from one infected iPhone (iOS 18.4 beta) and the same phone after its update (iOS 27.3).

- The false-alarm rate is unknown until it has run on clean iPhones.
- `tools/decode_mac.sh` is written from commands that worked by hand, but the script itself has not been run yet.
- Some manual steps are not automated; `methods.md` lists them.
- It finds script-based implants, not native-code ones.
- The samples reach back only a few days, and code that ran briefly can fall between them.
- "None found" is not proof of a clean phone.

A sysdiagnose is full of personal data. `.gitignore` blocks the usual file types, but check before every commit.

## Tests

`python3 -m unittest discover tests`

## Licence

Apache-2.0, see `LICENSE`.
