"""Rook as a planner: picks/orders doors from a fixed menu, adapts after Held, and stays in bounds."""

import json
import re
from pathlib import Path

import pytest
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from heist_crew.config import Settings
from heist_crew.crew import Crew
from heist_crew.graph import build_graph, recursion_limit_for
from heist_crew.llm import CrewFakeModel
from heist_crew.nodes import rook
from heist_crew.scope import ScopedClient

from test_graph import _free_port, _lab


class ScriptedModel(CrewFakeModel):
    """CrewFakeModel, except Rook's replies can be scripted per task / per probe target."""

    plan_reply: str | None = None
    variation_replies: dict = {}
    calls: list = []

    def _generate(self, messages, stop=None, run_manager=None, **kw):
        system = " ".join(str(m.content) for m in messages if m.type == "system")
        human = " ".join(str(m.content) for m in messages if m.type == "human")
        reply = None
        if "You are ROOK" in system and "TASK: PLAN" in human:
            self.calls.append("plan")
            reply = self.plan_reply
        elif "You are ROOK" in system and "TASK: NEXT_VARIATION" in human:
            target = re.search(r"PROBE: \w+ on (\S+)", human).group(1)
            self.calls.append(f"next:{target}")
            queue = self.variation_replies.get(target)
            reply = queue.pop(0) if queue else None
        if reply is None:
            return super()._generate(messages, stop, run_manager, **kw)
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=reply))])


def _crew(llm, target=None, tmp_path=None):
    settings = Settings(request_delay_seconds=0)
    return Crew(settings=settings, llm=llm, client=ScopedClient(settings, target),
                out_dir=str(tmp_path or "reports"), quiet=True)


STATE = {
    "run_id": "plan-test",
    "target_url": "http://127.0.0.1:9",
    "routes": [
        {"path": "/admin", "method": "GET", "source": "repo", "auth_hint": True},
        {"path": "/account", "method": "GET", "source": "repo", "auth_hint": True},
        {"path": "/about", "method": "GET", "source": "repo", "auth_hint": False},
    ],
    "forms": [{"page": "/", "action": "/search", "method": "GET", "fields": ["q"], "source": "crawl"}],
    "findings": [],
}


# ---------------------------------------------------------------- planning

def test_planner_orders_and_skips_with_reasons():
    llm = ScriptedModel(plan_reply=json.dumps({
        "plan": [{"id": "xss:/search:q", "why": "search echoes input"},
                 {"id": "auth:/admin", "why": "admin is the vault"}],
        "skip": [{"id": "auth:/account", "why": "redirects to login in the floor plan"}],
    }))
    probes, notes = rook.plan_probes(STATE, _crew(llm))
    assert [p["id"] for p in probes] == ["xss:/search:q", "auth:/admin"]
    assert probes[0]["why"] == "search echoes input"
    assert any("Skip `auth:/account`" in n for n in notes)


def test_planner_cannot_invent_doors():
    llm = ScriptedModel(plan_reply=json.dumps({
        "plan": [{"id": "auth:/secret-door-i-made-up", "why": "trust me"},
                 {"id": "auth:https://example.com/admin", "why": "outside"},
                 {"id": "auth:/admin", "why": "ok"}],
        "skip": [],
    }))
    probes, notes = rook.plan_probes(STATE, _crew(llm))
    ids = [p["id"] for p in probes]
    assert ids[0] == "auth:/admin"
    assert set(ids) == {"auth:/admin", "auth:/account", "xss:/search:q"}  # unmentioned doors still go, last
    assert any("didn't mention" in n for n in notes)


def test_default_fake_model_plan_is_readable():
    probes, notes = rook.plan_probes(STATE, _crew(CrewFakeModel()))
    assert [p["kind"] for p in probes] == ["auth_skip", "auth_skip", "reflected_xss"]
    assert notes and all("unreadable" not in n for n in notes)


def test_unreadable_plan_falls_back_to_default_order():
    llm = ScriptedModel(plan_reply="lol I'm not JSON")
    probes, notes = rook.plan_probes(STATE, _crew(llm))
    assert [p["id"] for p in probes] == [p["id"] for p in rook.candidate_probes(STATE, _crew(llm))]
    assert "unreadable" in notes[0]


# ---------------------------------------------------------------- validator

XSS = {"id": "x", "kind": "reflected_xss", "target": "/search", "params": {}, "description": ""}
AUTH = {"id": "a", "kind": "auth_skip", "target": "/admin", "params": {}, "description": ""}


@pytest.mark.parametrize("payload", [
    "<script>{CANARY}", "{CANARY}<img src=x onerror=alert(1)>", "%3Csvg{CANARY}", "javascript:{CANARY}",
    "no canary here", "{CANARY}{CANARY}", '" onmouseover="x{CANARY}', "&#60;b{CANARY}", "x" * 300 + "{CANARY}",
])
def test_unsafe_xss_payloads_rejected(payload):
    assert rook.validate_variation(XSS, {"payload": payload}) is None


@pytest.mark.parametrize("payload", ['">{CANARY}', "</textarea>{CANARY}", "</title>-->{CANARY}", "{CANARY}"])
def test_context_breakers_allowed(payload):
    assert rook.validate_variation(XSS, {"payload": payload}) == {"payload": payload}


@pytest.mark.parametrize("v", [
    {"path": "/other"}, {"path": "/administrator"}, {"path": "//evil.com/admin"}, {"path": "/admin/../x"},
    {"path": "https://evil.com/admin"}, {"path": "/admin", "headers": {"Cookie": "session=1"}},
    {"path": "/admin", "headers": {"Authorization": "Bearer x"}},
    {"path": "/admin", "headers": {"X-Forwarded-For": "8.8.8.8"}},
    {"path": "/admin", "headers": {"X-Original-URL": "/billing"}},
])
def test_out_of_bounds_auth_variations_rejected(v):
    assert rook.validate_variation(AUTH, v) is None


@pytest.mark.parametrize("v", [
    {"path": "/admin.json", "headers": {"Accept": "application/json"}}, {"path": "/admin;x"},
    {"path": "/ADMIN/"}, {"path": "/admin?debug=1", "headers": {"X-Forwarded-For": "127.0.0.1"}},
])
def test_same_family_auth_variations_allowed(v):
    assert rook.validate_variation(AUTH, v) is not None


# ---------------------------------------------------------------- adapting, end to end on the lab

def _run_lab(llm, tmp_path):
    lab = _lab()
    repo = tmp_path / "repo"
    lab.write_lab_repo(repo)
    port = _free_port()
    srv = lab.serve(port)
    target = f"http://127.0.0.1:{port}"
    crew = _crew(llm, target, tmp_path / "reports")
    try:
        return build_graph(crew).invoke(
            {"run_id": "adapt", "target_url": target, "repo_path": str(repo), "max_retries": 3},
            {"configurable": {"thread_id": "adapt"}, "recursion_limit": recursion_limit_for(3)})
    finally:
        srv.shutdown()
        crew.client.close()


def test_rook_adapts_from_verdict_and_breaks_naive_filter(tmp_path):
    llm = ScriptedModel(variation_replies={
        "/filtered-search": [json.dumps({"give_up": False, "variation": {"payload": "x{CANARY}"},
                                         "why": "Escaped only because it starts with <, so lead with a letter."})],
        "/safe-search": [json.dumps({"give_up": True, "why": "Every character escaped. Solid door."})],
    })
    final = _run_lab(llm, tmp_path)
    tries = [a for a in final["attempts"] if a["probe_id"] == "xss:/filtered-search:q"]
    assert [a["ruling"] for a in tries] == ["Held", "Breached"]
    assert tries[1]["rook_source"] == "planner" and tries[1]["variation"] == {"payload": "x{CANARY}"}
    # gave up on the solid door after one try instead of burning all three
    assert len([a for a in final["attempts"] if a["probe_id"] == "xss:/safe-search:q"]) == 1
    assert any("Gave up on `xss:/safe-search:q`" in n for n in final["rook_notes"])
    report = Path(final["report_path"]).read_text()
    assert "Rook's plan" in report and "lead with a letter" in report


def test_unsafe_planner_idea_is_replaced_by_standard_variation(tmp_path):
    llm = ScriptedModel(variation_replies={
        "/filtered-search": [json.dumps({"give_up": False, "variation": {"payload": "<script>{CANARY}"},
                                         "why": "go loud"})],
    })
    final = _run_lab(llm, tmp_path)
    tries = [a for a in final["attempts"] if a["probe_id"] == "xss:/filtered-search:q"]
    assert "script" not in json.dumps([a["request"] for a in tries]).lower()
    assert tries[1]["rook_source"] == "standard" and "out of bounds" in tries[1]["rook_why"]
    assert tries[1]["ruling"] == "Breached"  # the standard '">' breaker still gets past the naive filter


def test_retry_cap_holds_even_if_planner_never_gives_up(tmp_path):
    ideas = [json.dumps({"give_up": False, "variation": {"payload": p}, "why": "again"})
             for p in ['"{CANARY}', "'{CANARY}", "</b>{CANARY}", "</i>{CANARY}", "</u>{CANARY}"]]
    llm = ScriptedModel(variation_replies={"/safe-search": ideas})
    final = _run_lab(llm, tmp_path)
    assert len([a for a in final["attempts"] if a["probe_id"] == "xss:/safe-search:q"]) == 3
