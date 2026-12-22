"""implantrace check|playbook|methods"""
import sys

from . import __version__, detector, guide

USAGE = """usage: implantrace <command>

  check SYSDIAGNOSE [...] --out DIR [--decoded DIR] [--pcap FILE ...]
             run every method, write report.md and results.json
  playbook   print the playbook: how to protect evidence, run, verify and report
  methods    print what each method sees and what fools it
  --version  print the version

The exit code says only whether the program ran. The result is in results.json under snapshots[].verdict."""


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["check"]:
        detector.main(argv[1:])
    elif argv in (["playbook"], ["methods"]):
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        print(guide(argv[0]))
    elif argv == ["--version"]:
        print(__version__)
    elif argv in (["-h"], ["--help"]):
        print(USAGE)
    else:
        print(USAGE, file=sys.stderr)
        return 2
    return 0
