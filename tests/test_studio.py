"""The LangGraph Studio entry point (langgraph.json -> src/heist_crew/studio.py:make_graph)."""

import json
from pathlib import Path

import pytest
from langgraph.checkpoint.memory import MemorySaver

from heist_crew.config import Settings
from heist_crew.scope import OutOfScopeError, ScopedClient
from heist_crew.studio import PRACTICE_RANGE, intake, make_graph
from test_graph import _free_port, _lab

ROOT = Path(__file__).resolve().parents[1]


def test_langgraph_json_points_at_the_factory():
    spec = json.loads((ROOT / "langgraph.json").read_text())
    path, _, attr = spec["graphs"]["heist_crew"].partition(":")
    assert (ROOT / path).exists() and attr == "make_graph"


def test_entry_point_builds_with_no_api_key():
    app = make_graph({})
    nodes = set(app.get_graph().nodes)
    assert {"intake", "scout", "magpie", "rook", "verdict", "scribe"} <= nodes
    assert app.checkpointer is None  # Studio brings its own
    assert app.config["recursion_limit"] > 25


def test_intake_fills_defaults_and_keeps_empty_target():
    filled = intake({})
    assert filled["target_url"] == PRACTICE_RANGE and filled["max_retries"] == 3
    assert filled["run_id"].startswith("studio-")
    assert intake({"target_url": "", "run_id": "x"})["target_url"] is None


def test_out_of_scope_target_is_refused():
    with pytest.raises(OutOfScopeError):
        make_graph({}).invoke({"target_url": "https://example.com"})


def test_client_target_cannot_be_swapped_mid_run():
    client = ScopedClient(Settings(), None)
    client.set_target("http://127.0.0.1:8808")
    client.set_target("http://127.0.0.1:8808/")  # same target: fine
    with pytest.raises(OutOfScopeError):
        client.set_target("http://localhost:9999")
    client.close()


def test_studio_run_against_local_lab(tmp_path):
    lab = _lab()
    repo = tmp_path / "repo"
    lab.write_lab_repo(repo)
    port = _free_port()
    srv = lab.serve(port)
    try:
        app = make_graph({"configurable": {"out_dir": str(tmp_path / "reports")}})
        app.checkpointer = MemorySaver()  # what the Studio server does for you
        final = app.invoke({"target_url": f"http://127.0.0.1:{port}", "repo_path": str(repo), "run_id": "studio"},
                           {"configurable": {"thread_id": "studio"}})
    finally:
        srv.shutdown()
    assert final["max_retries"] == 3  # default filled in by intake
    assert any(f["title"].startswith("Reflected XSS") for f in final["findings"])
    assert Path(final["report_path"]).exists()
