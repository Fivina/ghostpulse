"""Check an iPhone or iPad sysdiagnose for script-based in-memory implants.

    from implantrace import run
    found = run(["sysdiagnose_..."], out="report")
    for s in found["snapshots"]:
        print(s["capture"], s["verdict"])

INCOMPLETE and REVIEW mean that a person must look. They never mean clean.
"""
from importlib.resources import files

from .detector import InputError, run

__version__ = "0.2.0"
__all__ = ["InputError", "guide", "run"]


def guide(name="playbook"):
    """Return the text of the "playbook" (how to run a check) or "methods" (what each method sees and what fools it)."""
    if name not in ("playbook", "methods"):
        raise ValueError("name must be 'playbook' or 'methods'")
    return (files(__package__) / "playbook" / f"{name}.md").read_text(encoding="utf-8")
