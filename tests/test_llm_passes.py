"""Scout's LLM pass (finds missed routes, can't invent them) and Magpie's triage (flags, never deletes)."""

import json
from pathlib import Path

from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from heist_crew.cli import main
from heist_crew.config import Settings
from heist_crew.crew import Crew
from heist_crew.graph import build_graph, recursion_limit_for
from heist_crew.llm import CrewFakeModel
from heist_crew.nodes import magpie, scout
from heist_crew.scope import ScopedClient


class TaskScripted(CrewFakeModel):
    """Scripted reply per task marker (e.g. 'TASK: SCOUT_PASS'); records every prompt it sees."""

    replies: dict = {}
    prompts: list = []

    def _generate(self, messages, stop=None, run_manager=None, **kw):
        human = " ".join(str(m.content) for m in messages if m.type == "human")
        self.prompts.append(human)
        for marker, reply in self.replies.items():
            if marker in human:
                return ChatResult(generations=[ChatGeneration(message=AIMessage(content=reply))])
        return super()._generate(messages, stop, run_manager, **kw)


def _crew(llm, tmp_path, **settings):
    s = Settings(request_delay_seconds=0, **settings)
    return Crew(settings=s, llm=llm, client=ScopedClient(s, None), out_dir=str(tmp_path / "reports"), quiet=True)


ROUTER = """import { createBrowserRouter } from "react-router-dom";
const router = createBrowserRouter([
  { path: "/", element: <Home /> },
  { path: "/account", element: <RequireAuth><Account /></RequireAuth>, children: [
      { path: "settings", element: <Settings /> },
      { path: "billing", element: <Billing /> },
  ]},
]);
export default router;
"""


def _router_repo(tmp_path):
    repo = tmp_path / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "router.jsx").write_text(ROUTER)
    return repo


# ---------------------------------------------------------------- Scout

def test_scout_llm_pass_adds_nested_routes_but_not_invented_ones(tmp_path):
    repo = _router_repo(tmp_path)
    llm = TaskScripted(replies={"TASK: SCOUT_PASS": json.dumps({
        "extra_routes": [
            {"path": "/account/settings", "method": "GET", "file": "src/router.jsx", "line": 5, "auth_hint": True, "why": "child"},
            {"path": "/account/billing", "file": "src/router.jsx", "line": 6, "why": "child"},
            {"path": "/account/settings", "file": "src/router.jsx", "line": 5, "why": "duplicate"},
            {"path": "/secret-vault", "file": "src/router.jsx", "line": 1, "why": "made up"},
            {"path": "https://evil.example/admin", "file": "src/router.jsx", "line": 1, "why": "off site"},
            {"path": "/account/settings", "file": "src/not-shown.js", "line": 1, "why": "file not shown"},
            {"path": "/account/settings", "method": "TRACE", "file": "src/router.jsx", "line": 5},
        ],
        "summary": "Account has two private rooms behind one guard.",
    })})
    out = scout.run({"repo_path": str(repo)}, _crew(llm, tmp_path))
    by_path = {r["path"]: r for r in out["routes"]}
    assert by_path["/account/settings"]["source"] == "llm:src/router.jsx:5"
    assert by_path["/account/settings"]["auth_hint"] is True
    assert "/account/billing" in by_path
    assert "/secret-vault" not in by_path and not any("evil" in p for p in by_path)
    assert sum(1 for r in out["routes"] if r["path"] == "/account/settings") == 1
    assert any("two private rooms" in n for n in out["scout_notes"])


def test_scout_unreadable_reply_keeps_pattern_scan(tmp_path):
    repo = _router_repo(tmp_path)
    llm = TaskScripted(replies={"TASK: SCOUT_PASS": "no json today"})
    out = scout.run({"repo_path": str(repo)}, _crew(llm, tmp_path))
    assert {r["path"] for r in out["routes"]} == {"/", "/account"}
    assert any("skipped" in n for n in out["scout_notes"])


def test_scout_pass_can_be_switched_off(tmp_path):
    repo = _router_repo(tmp_path)
    llm = TaskScripted()
    scout.run({"repo_path": str(repo)}, _crew(llm, tmp_path, scout_llm_pass=False))
    assert not any("SCOUT_PASS" in p for p in llm.prompts)


# ---------------------------------------------------------------- Magpie

def _key_repo(tmp_path):
    key = "sk_live_" + "Ab12" * 6  # built at runtime so this file doesn't trip secret scanners
    repo = tmp_path / "shop"
    (repo / "src").mkdir(parents=True)
    (repo / "tests" / "fixtures").mkdir(parents=True)
    (repo / "src" / "pay.js").write_text(f'const stripe = Stripe("{key}");\n')
    (repo / "tests" / "fixtures" / "keys.js").write_text(f'export const FAKE = "{key}";\n')
    return repo, key


def test_magpie_triage_flags_fixture_but_keeps_real_one(tmp_path):
    repo, key = _key_repo(tmp_path)
    llm = TaskScripted()  # default fake triage: test/fixture folders are false alarms
    out = magpie.run({"repo_path": str(repo)}, _crew(llm, tmp_path))
    by_loc = {f["location"]: f for f in out["findings"]}
    assert by_loc["tests/fixtures/keys.js:1"]["dismissed"] is True
    assert not by_loc["src/pay.js:1"].get("dismissed")
    assert len(out["findings"]) == 2  # flagged, not deleted
    triage_prompt = next(p for p in llm.prompts if "TASK: TRIAGE" in p)
    assert key not in triage_prompt  # secrets are masked before the LLM sees the context


def test_magpie_triage_ignores_unknown_ids_and_bad_replies(tmp_path):
    repo, _ = _key_repo(tmp_path)
    llm = TaskScripted(replies={"TASK: TRIAGE": json.dumps({"verdicts": [
        {"id": "MAG-999", "keep": False, "why": "not a real id"}, {"id": "MAG-001", "keep": "nah"}]})})
    out = magpie.run({"repo_path": str(repo)}, _crew(llm, tmp_path))
    assert not any(f.get("dismissed") for f in out["findings"])

    llm2 = TaskScripted(replies={"TASK: TRIAGE": "garbage"})
    out2 = magpie.run({"repo_path": str(repo)}, _crew(llm2, tmp_path))
    assert not any(f.get("dismissed") for f in out2["findings"])
    assert any("skipped" in n for n in out2["scout_notes"])


def test_report_lists_false_alarms_separately_and_exit_code_ignores_them(tmp_path):
    repo, _ = _key_repo(tmp_path)
    (repo / "src" / "pay.js").unlink()  # leave only the fixture key
    crew = _crew(TaskScripted(), tmp_path)
    final = build_graph(crew).invoke(
        {"run_id": "triage", "target_url": None, "repo_path": str(repo), "max_retries": 3},
        {"configurable": {"thread_id": "triage"}, "recursion_limit": recursion_limit_for(3)})
    report = Path(final["report_path"]).read_text()
    assert "Probably false alarms" in report and "tests/fixtures/keys.js" in report
    assert "| 0 | 0 | 0 | 0 | 0 |" in report  # the haul doesn't count the flagged key
    assert main(["run", "--repo", str(repo), "--out", str(tmp_path / "cli"), "--quiet"]) == 0
