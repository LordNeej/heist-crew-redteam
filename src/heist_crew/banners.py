"""Little terminal banners, one per crew member."""

from __future__ import annotations

import sys

CREW = {
    "scout": ("SCOUT", "recon", "Every building has a floor plan.", "36"),
    "magpie": ("MAGPIE", "secrets", "Ooh. What's this lying around?", "33"),
    "rook": ("ROOK", "attacker", "Let's see which doors are only painted on.", "35"),
    "verdict": ("MR. VERDICT", "judge", "Breached or Held. Nothing else.", "37"),
    "scribe": ("SCRIBE", "reporter", "For the record.", "32"),
}


def _color(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else text


def banner(key: str, quiet: bool = False) -> None:
    if quiet:
        return
    name, role, line, code = CREW[key]
    title = f" {name} · {role} "
    width = max(len(title), len(line) + 4) + 2
    print(_color("┌" + title.center(width, "─") + "┐", code))
    print(_color("│ ", code) + f'"{line}"'.ljust(width - 2) + _color(" │", code))
    print(_color("└" + "─" * width + "┘", code))


def say(key: str, msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(_color(f"  [{CREW[key][0]}]", CREW[key][3]), msg)
