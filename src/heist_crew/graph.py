r"""Graph wiring.

    START -> scout -> magpie -> rook --(attempt made)--> verdict --> rook
                                   \--(no probes left)--> scribe -> END

Rook and Mr. Verdict loop: Verdict keeps the current probe for a retry (next variation)
until it's Breached, max_retries is hit, or the variations run out. Rook then pulls the
next probe, and when the queue is empty it hands over to Scribe.
"""

from __future__ import annotations

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from .crew import Crew
from .nodes import magpie, rook, scout, scribe, verdict
from .state import HeistState


def after_rook(state: HeistState) -> str:
    return "verdict" if state.get("last_attempt") else "scribe"


def build_graph(crew: Crew, checkpointer: BaseCheckpointSaver | None = None):
    g = StateGraph(HeistState)
    g.add_node("scout", lambda s: scout.run(s, crew))
    g.add_node("magpie", lambda s: magpie.run(s, crew))
    g.add_node("rook", lambda s: rook.run(s, crew))
    g.add_node("verdict", lambda s: verdict.run(s, crew))
    g.add_node("scribe", lambda s: scribe.run(s, crew))

    g.add_edge(START, "scout")
    g.add_edge("scout", "magpie")
    g.add_edge("magpie", "rook")
    g.add_conditional_edges("rook", after_rook, {"verdict": "verdict", "scribe": "scribe"})
    g.add_edge("verdict", "rook")
    g.add_edge("scribe", END)
    return g.compile(checkpointer=checkpointer if checkpointer is not None else MemorySaver())


def recursion_limit_for(max_retries: int, max_probes: int = rook.MAX_PROBES) -> int:
    # scout + magpie + scribe + (rook + verdict) per attempt + one final rook pass, with slack
    return 10 + 2 * max_probes * max_retries
