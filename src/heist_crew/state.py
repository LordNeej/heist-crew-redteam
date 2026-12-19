"""Typed shared state that flows through the graph.

Lists annotated with ``operator.add`` are append-only: a node returns only its
new items and LangGraph merges them. Everything else is last-write-wins.
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, TypedDict

Severity = Literal["critical", "high", "medium", "low", "info"]
Ruling = Literal["Breached", "Held"]  # Mr. Verdict only ever says one of these
Hint = Literal["Breached", "Held", "Unclear"]  # what the cheap heuristic thinks
ProbeKind = Literal["auth_skip", "reflected_xss", "idor", "prompt_injection"]

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class Route(TypedDict):
    path: str
    method: str
    source: str  # e.g. "repo:src/App.jsx:42" or "crawl"
    auth_hint: bool  # looks like it should need a login


class Form(TypedDict):
    page: str
    action: str
    method: str
    fields: list[str]
    source: str


class Probe(TypedDict, total=False):
    id: str
    kind: ProbeKind
    target: str  # path relative to target_url
    params: dict[str, Any]
    description: str
    why: str  # Rook's planner: why this door, and why in this order


class Attempt(TypedDict, total=False):
    probe_id: str
    kind: ProbeKind
    attempt_no: int
    variation: dict[str, Any]  # what Rook changed this time (path/headers or payload template)
    rook_why: str  # Rook's reason for this variation
    rook_source: Literal["planner", "standard"]  # LLM idea, or the standard fallback
    request: dict[str, Any]
    response: dict[str, Any]  # status, location, body_excerpt
    hint: Hint
    hint_reason: str
    ruling: Ruling
    reason: str


class Finding(TypedDict, total=False):
    id: str
    title: str
    crew: str  # who caught it: Magpie / Mr. Verdict
    severity: Severity
    location: str
    evidence: str
    fix: str
    dismissed: bool  # Magpie's triage thinks it's a false alarm (still shown in the report)
    dismiss_reason: str


class HeistState(TypedDict, total=False):
    # inputs
    run_id: str
    target_url: str | None
    repo_path: str | None
    max_retries: int

    # Scout
    routes: list[Route]
    forms: list[Form]
    bundles: list[str]  # JS bundle URLs found while crawling
    scout_notes: list[str]

    # Rook <-> Mr. Verdict loop
    probe_queue: list[Probe] | None  # None = Rook hasn't planned yet
    current_probe: Probe | None
    attempt_no: int
    last_attempt: Attempt | None
    attempts: Annotated[list[Attempt], operator.add]
    rook_notes: Annotated[list[str], operator.add]  # the plan, skips and give-ups, for the report

    # everyone
    findings: Annotated[list[Finding], operator.add]

    # Scribe
    report_path: str
