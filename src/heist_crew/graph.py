r"""Graph wiring.

    START -> scout -> magpie -> rook --(attempt made)--> verdict --> rook
                                   \--(no probes left)--> scribe -> END

Rook and Mr. Verdict loop: Verdict keeps the current probe for a retry (next variation)
until it's Breached, max_retries is hit, or the variations run out. Rook then pulls the
next probe, and when the queue is empty it hands over to Scribe.
"""

from __future__ import annotations

from collections.abc import Callable

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from .crew import Crew
from .nodes import magpie, rook, scout, scribe, verdict
from .state import HeistState


def after_rook(state: HeistState) -> str:
    return "verdict" if state.get("last_attempt") else "scribe"


def _with_crew(fn, crew: Crew):
    """Wrap a node so it gets the crew, and so the scope guard sees the case's target_url.

    The CLI builds the client with the target already set, so this is a no-op there. In
    LangGraph Studio the target arrives as graph input, so the first node binds it here
    (check_url runs first: anything that isn't localhost or allowlisted is refused).
    """

    def node(state: HeistState):
        crew.client.set_target(state.get("target_url"))
        return fn(state, crew)

    return node


def build_state_graph(crew: Crew, input_schema: type | None = None,
                      intake: Callable[[HeistState], dict] | None = None) -> StateGraph:
    """The crew's graph, not yet compiled. LangGraph Studio compiles it with its own checkpointer.

    ``intake`` (Studio only) is an extra first node that fills in the case defaults.
    """
    g = StateGraph(HeistState, input_schema=input_schema) if input_schema else StateGraph(HeistState)
    if intake is not None:
        g.add_node("intake", intake)
    g.add_node("scout", _with_crew(scout.run, crew))
    g.add_node("magpie", _with_crew(magpie.run, crew))
    g.add_node("rook", _with_crew(rook.run, crew))
    g.add_node("verdict", _with_crew(verdict.run, crew))
    g.add_node("scribe", _with_crew(scribe.run, crew))

    if intake is not None:
        g.add_edge(START, "intake")
        g.add_edge("intake", "scout")
    else:
        g.add_edge(START, "scout")
    g.add_edge("scout", "magpie")
    g.add_edge("magpie", "rook")
    g.add_conditional_edges("rook", after_rook, {"verdict": "verdict", "scribe": "scribe"})
    g.add_edge("verdict", "rook")
    g.add_edge("scribe", END)
    return g


def build_graph(crew: Crew, checkpointer: BaseCheckpointSaver | None = None):
    g = build_state_graph(crew)
    return g.compile(checkpointer=checkpointer if checkpointer is not None else MemorySaver())


def recursion_limit_for(max_retries: int, max_probes: int = rook.MAX_PROBES) -> int:
    # scout + magpie + scribe + (rook + verdict) per attempt + one final rook pass, with slack
    return 10 + 2 * max_probes * max_retries
