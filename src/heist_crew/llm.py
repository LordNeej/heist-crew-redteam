"""Model factory, plus a fake model so the graph runs with no API key.

Providers are optional extras: pip install -e ".[anthropic]" (or openai / ollama).
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from langchain_core.outputs import ChatGeneration, ChatResult


class CrewFakeModel(BaseChatModel):
    """Deterministic stand-in for a real LLM.

    - Mr. Verdict: echoes the heuristic hint as a ruling ("Unclear" becomes Held).
    - Scout (LLM pass): finds no extra routes.
    - Magpie (triage): flags findings under test/fixture/mock/example folders as false alarms.
    - Rook (plan): orders the candidates auth_skip first, then XSS. Skips nothing.
    - Rook (next variation): echoes the standard fallback it was offered.
    - Scribe: returns a canned debrief opener.
    - Anyone else: a short acknowledgement.
    """

    @property
    def _llm_type(self) -> str:
        return "crew-fake"

    def _generate(self, messages: list[BaseMessage], stop=None, run_manager=None, **kw: Any) -> ChatResult:
        system = " ".join(str(m.content) for m in messages if m.type == "system")
        human = " ".join(str(m.content) for m in messages if m.type == "human")
        if "MR. VERDICT" in system:
            m = re.search(r"HEURISTIC_HINT:\s*(Breached|Held|Unclear)", human)
            hint = m.group(1) if m else "Held"
            ruling = "Breached" if hint == "Breached" else "Held"
            text = json.dumps({"ruling": ruling, "reason": f"(fake model) Followed the heuristic: {hint}."})
        elif "You are SCOUT" in system and "TASK: SCOUT_PASS" in human:
            text = json.dumps({"extra_routes": [], "summary": "(fake model) The pattern scan looks complete."})
        elif "You are MAGPIE" in system and "TASK: TRIAGE" in human:
            text = _fake_triage(human)
        elif "You are ROOK" in system and "TASK: PLAN" in human:
            text = _fake_plan(human)
        elif "You are ROOK" in system and "TASK: NEXT_VARIATION" in human:
            m = re.search(r"FALLBACK_SUGGESTION:\s*(.+)", human)
            fb = json.loads(m.group(1)) if m else None
            text = json.dumps({"give_up": fb is None, "variation": fb,
                               "why": "(fake model) Next standard variation." if fb else "(fake model) Out of ideas."})
        elif "SCRIBE" in system:
            text = (
                "(fake model) The crew went in, mapped the place and tried the doors. "
                "Here is what gave way, worst first."
            )
        else:
            text = "(fake model) Noted."
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=text))])


FAKE_TEST_DIRS = re.compile(r"(^|/)(tests?|__tests__|fixtures?|mocks?|__mocks__|examples?)/", re.I)


def _fake_triage(human: str) -> str:
    """Flag findings that live under test/fixture/mock/example folders. Keep everything else."""
    m = re.search(r"<findings>(\[.*?\])</findings>", human, re.S)
    items = json.loads(m.group(1)) if m else []
    verdicts = [{"id": f["id"], "keep": not FAKE_TEST_DIRS.search(f.get("location", "")),
                 "why": "(fake model) Lives in a test/example folder." if FAKE_TEST_DIRS.search(f.get("location", ""))
                 else "(fake model) Looks real."} for f in items]
    return json.dumps({"verdicts": verdicts})


def ask_json(llm: BaseChatModel, system: str, prompt: str) -> dict[str, Any] | None:
    """Invoke the model and return the first JSON object in its reply, or None on any failure."""
    try:
        reply = llm.invoke([SystemMessage(system), HumanMessage(prompt)])
        text = reply.content if isinstance(reply.content, str) else str(reply.content)
        m = re.search(r"\{.*\}", text, re.S)
        data = json.loads(m.group(0)) if m else None
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _fake_plan(human: str) -> str:
    """Order candidates auth_skip first, then XSS, then the rest. Skip nothing."""
    m = re.search(r"<candidates>(\[.*?\])</candidates>", human, re.S)
    cands = json.loads(m.group(1)) if m else []
    rank = {"auth_skip": 0, "reflected_xss": 1}
    ordered = sorted(cands, key=lambda c: rank.get(c.get("kind"), 9))
    return json.dumps({"plan": [{"id": c["id"], "why": f"(fake model) {c['kind']} door, default order."} for c in ordered],
                       "skip": []})


def get_llm(provider: str = "fake", model: str | None = None) -> BaseChatModel:
    provider = provider.lower()
    model = model or os.getenv("HEIST_MODEL")
    if provider == "fake":
        return CrewFakeModel()
    if provider == "anthropic":
        from langchain_anthropic import ChatAnthropic  # pip install -e ".[anthropic]"

        return ChatAnthropic(model=model or "claude-sonnet-5-5", temperature=0, max_tokens=1024)
    if provider == "openai":
        from langchain_openai import ChatOpenAI  # pip install -e ".[openai]"

        return ChatOpenAI(model=model or "gpt-4o-mini", temperature=0)
    if provider == "ollama":
        from langchain_ollama import ChatOllama  # pip install -e ".[ollama]"

        return ChatOllama(model=model or "llama3.1", temperature=0)
    raise ValueError(f"Unknown LLM provider: {provider!r} (use fake, anthropic, openai or ollama)")
