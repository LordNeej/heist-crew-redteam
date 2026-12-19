import importlib.util
import socket
import sys
from pathlib import Path

from heist_crew.config import Settings
from heist_crew.crew import Crew
from heist_crew.graph import build_graph, recursion_limit_for
from heist_crew.llm import get_llm
from heist_crew.scope import ScopedClient

ROOT = Path(__file__).resolve().parents[1]


def _lab():
    spec = importlib.util.spec_from_file_location("vuln_lab", ROOT / "examples" / "vuln_lab.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vuln_lab"] = mod
    spec.loader.exec_module(mod)
    return mod


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_graph_compiles_with_fake_llm():
    crew = Crew(settings=Settings(), llm=get_llm("fake"), client=ScopedClient(Settings(), None), quiet=True)
    app = build_graph(crew)
    nodes = set(app.get_graph().nodes)
    assert {"scout", "magpie", "rook", "verdict", "scribe"} <= nodes


def test_static_only_run(tmp_path):
    lab = _lab()
    repo = tmp_path / "repo"
    lab.write_lab_repo(repo)
    settings = Settings(request_delay_seconds=0)
    crew = Crew(settings=settings, llm=get_llm("fake"), client=ScopedClient(settings, None),
                out_dir=str(tmp_path / "reports"), quiet=True)
    final = build_graph(crew).invoke(
        {"run_id": "static", "target_url": None, "repo_path": str(repo), "max_retries": 3},
        {"configurable": {"thread_id": "static"}, "recursion_limit": recursion_limit_for(3)})
    titles = {f["title"] for f in final["findings"]}
    assert "Security rule allows everyone" in titles
    assert "Secret-named variable shipped to the browser" in titles
    assert final["attempts"] == []
    assert Path(final["report_path"]).exists()


def test_full_heist_against_local_lab(tmp_path):
    lab = _lab()
    repo = tmp_path / "repo"
    lab.write_lab_repo(repo)
    port = _free_port()
    srv = lab.serve(port)
    target = f"http://127.0.0.1:{port}"
    settings = Settings(request_delay_seconds=0)
    client = ScopedClient(settings, target)
    crew = Crew(settings=settings, llm=get_llm("fake"), client=client, out_dir=str(tmp_path / "reports"), quiet=True)
    try:
        final = build_graph(crew).invoke(
            {"run_id": "lab", "target_url": target, "repo_path": str(repo), "max_retries": 3},
            {"configurable": {"thread_id": "lab"}, "recursion_limit": recursion_limit_for(3)})
    finally:
        srv.shutdown()
        client.close()

    by_loc = {f["location"]: f for f in final["findings"]}
    assert any(f["title"].startswith("Reflected XSS") and "/search" in loc and "safe" not in loc
               for loc, f in by_loc.items())
    assert not any("safe-search" in loc for loc in by_loc)  # the escaped page held
    assert any(f["title"].startswith("Protected page") and "/admin" in loc for loc, f in by_loc.items())
    assert not any(f["title"].startswith("Protected page") and "/account" in loc for loc, f in by_loc.items())
    assert any(f["title"] == "Stripe live secret key" for f in final["findings"])  # from the crawled bundle

    # retry cap: a door that held got exactly 3 tries
    safe_tries = [a for a in final["attempts"] if "safe-search" in a["probe_id"]]
    assert len(safe_tries) == 3 and all(a["ruling"] == "Held" for a in safe_tries)
    assert client.requests_made <= settings.max_requests
    report = Path(final["report_path"]).read_text()
    assert "Heist Debrief" in report and "What broke" in report
