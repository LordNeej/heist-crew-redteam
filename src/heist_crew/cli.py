"""Command line entry point.

    heist run --target http://localhost:5173 --repo ../shelfmark
    heist run --repo ../shelfmark                 # static only: Scout + Magpie, no network
    heist run --target http://localhost:8808 --llm anthropic
    heist scope https://example.com               # will it be allowed?
    heist graph                                   # print the graph as Mermaid
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
import uuid
from pathlib import Path

from .config import ConfigError, Settings
from .crew import Crew
from .graph import build_graph, recursion_limit_for
from .llm import get_llm
from .scope import OutOfScopeError, ScopedClient, check_url

DEFAULT_CONFIG = Path("config/targets.yaml")


def _settings(path: str | None) -> Settings:
    if path:
        return Settings.load(path)
    return Settings.load(DEFAULT_CONFIG) if DEFAULT_CONFIG.exists() else Settings()


def _checkpointer(spec: str | None):
    if not spec:
        return None  # build_graph falls back to in-memory
    try:
        from langgraph.checkpoint.sqlite import SqliteSaver
    except ImportError:
        sys.exit('SQLite checkpoints need: pip install -e ".[sqlite]"')
    Path(spec).parent.mkdir(parents=True, exist_ok=True)
    return SqliteSaver(sqlite3.connect(spec, check_same_thread=False))


def cmd_run(a: argparse.Namespace) -> int:
    if not a.target and not a.repo:
        print("Give the crew something: --target URL and/or --repo PATH.")
        return 2
    try:
        settings = _settings(a.config)
        if a.target:
            check_url(a.target, settings)
    except (ConfigError, OutOfScopeError) as e:
        print(f"Refused: {e}")
        return 2
    if a.repo and not Path(a.repo).expanduser().is_dir():
        print(f"Repo path not found: {a.repo}")
        return 2

    max_retries = a.max_retries or settings.max_retries
    run_id = a.thread_id or uuid.uuid4().hex[:12]
    client = ScopedClient(settings, a.target)
    crew = Crew(settings=settings, llm=get_llm(a.llm, a.model), client=client, out_dir=a.out, quiet=a.quiet)
    app = build_graph(crew, _checkpointer(a.checkpoint))
    config = {"configurable": {"thread_id": run_id}, "recursion_limit": recursion_limit_for(max_retries)}

    try:
        if a.thread_id and app.get_state(config).next:
            print(f"Resuming case {run_id}...")
            final = app.invoke(None, config)
        else:
            final = app.invoke({"run_id": run_id, "target_url": a.target, "repo_path": a.repo,
                                "max_retries": max_retries}, config)
    finally:
        client.close()

    findings = [f for f in final.get("findings", []) if not f.get("dismissed")]
    flagged = len(final.get("findings", [])) - len(findings)
    worst = sorted({f["severity"] for f in findings}, key=["critical", "high", "medium", "low", "info"].index)
    print(f"\nCase {run_id}: {len(findings)} findings ({', '.join(worst) or 'none'}). "
          f"{flagged} flagged as probably false alarms. {client.requests_made} requests sent.")
    print(f"Report: {final.get('report_path')}")
    return 1 if any(f["severity"] in ("critical", "high") for f in findings) else 0


def cmd_scope(a: argparse.Namespace) -> int:
    try:
        check_url(a.url, _settings(a.config))
        print(f"Allowed: {a.url}")
        return 0
    except (ConfigError, OutOfScopeError) as e:
        print(f"Refused: {e}")
        return 2


def cmd_graph(a: argparse.Namespace) -> int:
    crew = Crew(settings=Settings(), llm=get_llm("fake"), client=ScopedClient(Settings(), None), quiet=True)
    print(build_graph(crew).get_graph().draw_mermaid())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="heist", description="Heist Crew: red-team your own site (localhost/staging only).")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="send the crew in")
    r.add_argument("--target", help="localhost or allowlisted staging URL, e.g. http://localhost:5173")
    r.add_argument("--repo", help="path to the site's source folder")
    r.add_argument("--config", help="YAML config (default: config/targets.yaml if present)")
    r.add_argument("--llm", default="fake", choices=["fake", "anthropic", "openai", "ollama"])
    r.add_argument("--model", help="model name (default: $HEIST_MODEL or provider default)")
    r.add_argument("--max-retries", type=int, help="attempts per probe (default from config, 3)")
    r.add_argument("--out", default="reports", help="where to write the case file")
    r.add_argument("--checkpoint", help="SQLite file for resumable runs, e.g. checkpoints/heist.db")
    r.add_argument("--thread-id", help="resume an earlier case by its id (needs --checkpoint)")
    r.add_argument("--quiet", action="store_true", help="no banners")
    r.set_defaults(func=cmd_run)

    s = sub.add_parser("scope", help="check whether a URL is allowed")
    s.add_argument("url")
    s.add_argument("--config")
    s.set_defaults(func=cmd_scope)

    gph = sub.add_parser("graph", help="print the graph as Mermaid")
    gph.set_defaults(func=cmd_graph)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main())
