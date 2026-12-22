#!/usr/bin/env python3
"""Run the tool straight from a clone, without installing: python3 -I check.py check <sysdiagnose> --out <report folder>"""
import sys
from pathlib import Path

if sys.version_info < (3, 12):
    sys.exit("implantrace needs Python 3.12 or newer")
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from implantrace.cli import main  # noqa: E402

sys.exit(main())
