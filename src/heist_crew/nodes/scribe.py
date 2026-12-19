"""SCRIBE (reporter): write the case file.

Fills templates/report.md with findings (worst first), the doors that held, and the
attempts that need a human look. The LLM only writes the short opening debrief;
the findings themselves come straight from the evidence so nothing gets invented.
Writes reports/<run_id>.md and reports/<run_id>.json.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path
from string import Template

from langchain_core.messages import HumanMessage, SystemMessage

from .. import personas
from ..banners import banner, say
from ..crew import Crew
from ..state import SEVERITY_ORDER, HeistState
from . import rook


def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def render(state: HeistState, debrief: str) -> str:
    everything = sorted(state.get("findings", []), key=lambda f: SEVERITY_ORDER[f["severity"]])
    findings = [f for f in everything if not f.get("dismissed")]
    dismissed = [f for f in everything if f.get("dismissed")]
    counts = Counter(f["severity"] for f in findings)
    attempts = state.get("attempts", [])

    blocks = []
    for f in findings:
        blocks.append(
            f"### {f['id']} · {f['title']}\n"
            f"- **Severity:** {f['severity']}\n"
            f"- **Caught by:** {f['crew']}\n"
            f"- **Where:** `{f['location']}`\n"
            f"- **Evidence:** {f['evidence']}\n"
            f"- **Lock it:** {f['fix']}\n"
        )

    breached = {a["probe_id"] for a in attempts if a.get("ruling") == "Breached"}
    held_rows, unclear_rows = [], []
    by_probe: dict[str, list] = {}
    for a in attempts:
        by_probe.setdefault(a["probe_id"], []).append(a)
    for pid, tries in by_probe.items():
        if pid in breached:
            continue
        last = tries[-1]
        planned = sum(1 for t in tries if t.get("rook_source") == "planner")
        row = (f"| `{_md_escape(pid)}` | {len(tries)} ({planned} from Rook's planner) | "
               f"{_md_escape(last.get('hint_reason', ''))} |")
        (unclear_rows if any(t.get("hint") == "Unclear" for t in tries) else held_rows).append(row)

    table_head = "| Probe | Tries | Last note |\n|---|---|---|\n"
    return Template((files("heist_crew") / "templates" / "report.md").read_text()).safe_substitute(
        run_id=state.get("run_id", "?"),
        date=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        target=state.get("target_url") or "(none)",
        repo=state.get("repo_path") or "(none)",
        debrief=debrief.strip(),
        critical=counts.get("critical", 0), high=counts.get("high", 0), medium=counts.get("medium", 0),
        low=counts.get("low", 0), info=counts.get("info", 0),
        routes=len(state.get("routes", [])), forms=len(state.get("forms", [])),
        probes=len(by_probe), attempts=len(attempts),
        findings="\n".join(blocks) or "_Nothing broke. Every door held._\n",
        held=(table_head + "\n".join(held_rows)) if held_rows else "_None._",
        unclear=(table_head + "\n".join(unclear_rows)) if unclear_rows else "_None._",
        rook_plan="\n".join(f"- {n}" for n in state.get("rook_notes", [])) or "- (no plan: nothing to try)",
        adaptations="\n".join(
            f"- `{_md_escape(a['probe_id'])}` try {a['attempt_no']}: {_md_escape(a.get('rook_why', ''))} "
            f"→ {a.get('ruling', '?')}"
            for a in attempts if a.get("attempt_no", 1) > 1 and a.get("rook_source") == "planner"
        ) or "_Rook didn't need to improvise._",
        dismissed="\n".join(
            f"- **{f['id']} · {f['title']}** ({f['severity']}) at `{f['location']}`: {_md_escape(f.get('dismiss_reason', ''))}"
            for f in dismissed) or "_None. Magpie kept every find._",
        scout_notes="\n".join(f"- {n}" for n in state.get("scout_notes", [])) or "- (no notes)",
    )


def run(state: HeistState, crew: Crew) -> dict:
    banner("scribe", crew.quiet)
    rook.cleanup(crew)  # remove anything the IDOR probe seeded in the emulator
    findings = [f for f in state.get("findings", []) if not f.get("dismissed")]
    summary = json.dumps(
        [{k: f[k] for k in ("severity", "title", "location")} for f in findings][:30], ensure_ascii=False)
    try:
        debrief = crew.llm.invoke([
            SystemMessage(personas.SCRIBE),
            HumanMessage(f"Write a 2-3 sentence opening for the debrief. Findings:\n<evidence>{summary}</evidence>"),
        ]).content
    except Exception as e:  # noqa: BLE001
        debrief = f"(Scribe couldn't reach the model: {e}.) The findings below come straight from the evidence."

    out = Path(crew.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / f"{state.get('run_id', 'run')}.md"
    md_path.write_text(render(state, str(debrief)))
    (out / f"{state.get('run_id', 'run')}.json").write_text(json.dumps(
        {"findings": findings, "attempts": state.get("attempts", [])}, indent=2, ensure_ascii=False))
    say("scribe", f"Case file written: {md_path}", crew.quiet)
    return {"report_path": str(md_path)}
