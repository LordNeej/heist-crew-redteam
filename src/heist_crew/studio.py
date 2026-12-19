"""LangGraph Studio entry point (see langgraph.json).

    pip install -e ".[studio]"
    python examples/vuln_lab.py        # terminal 1: the practice range on 127.0.0.1:8808
    langgraph dev                      # terminal 2: opens Studio with the crew graph

In Studio the graph starts with an extra ``intake`` node that fills in the case defaults; the
crew itself (Scout, Magpie, Rook, Mr. Verdict, Scribe) is the same graph the CLI runs.

``make_graph`` is a graph factory: the LangGraph server calls it for each run, so every case
gets a fresh crew (its own request budget and scratch data). Defaults need no API key:
the fake model, and the practice range as the target.

Choose the model in Studio under the assistant's configuration (``configurable``), or in .env:

    llm          fake | anthropic | openai | ollama     (env HEIST_LLM, default fake)
    model        model name                             (env HEIST_MODEL)
    config_path  YAML settings with your allowlist      (env HEIST_CONFIG, default config/targets.yaml if present)
    out_dir      where Scribe writes the case file      (default reports)
    quiet        hide the terminal banners              (default true)

The scope guard still applies to every request: targets must be localhost or an exact host in
your allowlist. Studio has no way around it.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path
from typing import Any

# The LangGraph server loads this file by path, not as part of the package. If the package
# isn't installed (pip install -e .), make src/ importable so the absolute imports below work.
_SRC = str(Path(__file__).resolve().parents[1])
if _SRC not in sys.path:
    try:
        import heist_crew  # noqa: F401
    except ImportError:
        sys.path.insert(0, _SRC)

from langchain_core.runnables import RunnableConfig
from pydantic import BaseModel, Field

from heist_crew.config import Settings
from heist_crew.crew import Crew
from heist_crew.graph import build_state_graph, recursion_limit_for
from heist_crew.llm import get_llm
from heist_crew.scope import ScopedClient

PRACTICE_RANGE = "http://127.0.0.1:8808"
PRACTICE_REPO = "examples/lab_repo"
DEFAULT_CONFIG = Path("config/targets.yaml")


class CaseInput(BaseModel):
    """What the crew goes after. The defaults point at the practice range (python examples/vuln_lab.py)."""

    target_url: str | None = Field(
        default=PRACTICE_RANGE,
        description="localhost or an allowlisted staging URL. Leave empty for a static-only run.",
    )
    repo_path: str | None = Field(
        default=PRACTICE_REPO,
        description="Path to the site's source folder, relative to where you ran langgraph dev.",
    )
    max_retries: int = Field(default=3, ge=1, le=10, description="Attempts per door.")
    run_id: str = Field(
        default_factory=lambda: "studio-" + uuid.uuid4().hex[:8],
        description="Case id. Names the report file.",
    )


def intake(state: dict) -> dict:
    """Open the case file: fill in whatever the Studio form left out with CaseInput's defaults.

    A key that was sent as empty (null or "") stays empty, so a static-only run is still possible.
    """
    given = {k: state[k] for k in CaseInput.model_fields if k in state}
    for k in ("target_url", "repo_path"):
        if isinstance(given.get(k), str) and not given[k].strip():
            given[k] = None
    return CaseInput(**given).model_dump()


def _flag(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in {"0", "false", "no", "off", ""}
    return bool(value)


def _settings(config_path: str | None) -> Settings:
    if config_path:
        return Settings.load(config_path)
    return Settings.load(DEFAULT_CONFIG) if DEFAULT_CONFIG.exists() else Settings()


def make_graph(config: RunnableConfig | None = None):
    """Build the crew's graph for one Studio run."""
    cfg = (config or {}).get("configurable", {}) or {}
    settings = _settings(cfg.get("config_path") or os.getenv("HEIST_CONFIG"))
    llm = get_llm(cfg.get("llm") or os.getenv("HEIST_LLM") or "fake", cfg.get("model"))
    # No target yet: it comes in as graph input, and the first node binds it after check_url.
    crew = Crew(
        settings=settings,
        llm=llm,
        client=ScopedClient(settings, None),
        out_dir=cfg.get("out_dir") or "reports",
        quiet=_flag(cfg.get("quiet"), True),
    )
    graph = build_state_graph(crew, input_schema=CaseInput, intake=intake).compile()  # Studio adds its own checkpointer
    # max_retries is capped at 10 by validation, so this covers any case.
    return graph.with_config(recursion_limit=recursion_limit_for(10))
