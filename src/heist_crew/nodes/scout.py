"""SCOUT (recon): sketch the floor plan.

Two modes, use either or both:
- repo mode: read a local project folder and pull out routes, API endpoints and forms.
- crawl mode: walk the staging/localhost URL (same host only) and collect links,
  forms and JS bundle URLs for Magpie.

React SPAs render on the client, so crawl mode sees little. Repo mode is the
better map for Shelfmark-style apps.

LLM pass (repo mode, on by default, `scout_llm_pass` in config): the LLM reads the files
most likely to define routes and reports routes the patterns missed, such as nested child
routes in a createBrowserRouter config. A suggestion is kept only if every fixed part of the
path appears in the file it names, so the LLM can't invent doors.
"""

from __future__ import annotations

import json
import os
import re
from collections import deque
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .. import personas
from ..banners import banner, say
from ..crew import Crew
from ..llm import ask_json
from ..scope import OutOfScopeError
from ..state import Form, HeistState, Route

CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".html", ".mjs"}
PROTECTED_WORDS = re.compile(r"ProtectedRoute|RequireAuth|PrivateRoute|AuthGuard|requireAuth|isAdmin", re.I)
SENSITIVE_PATH = re.compile(r"/(admin|dashboard|account|settings|orders|profile|billing|internal|api)\b", re.I)

RE_ROUTE = re.compile(r"""\bpath\s*[=:]\s*\{?\s*["'`](/[^"'`\s]*)["'`]""")
RE_SERVER_ROUTE = re.compile(r"""\b(?:app|router|server)\.(get|post|put|patch|delete)\(\s*["'`](/[^"'`]*)["'`]""", re.I)
RE_FETCH = re.compile(r"""\b(?:fetch|axios\.(?:get|post|put|patch|delete))\(\s*["'`](/[^"'`\s]*)["'`]""")
RE_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
RE_ATTR = lambda name: re.compile(name + r"""\s*=\s*\{?\s*["'`]([^"'`]*)["'`]""", re.I)  # noqa: E731
RE_FIELD = re.compile(r"""<(?:input|textarea|select)\b[^>]*\bname\s*=\s*\{?\s*["'`]([^"'`]+)["'`]""", re.I)


def _iter_code_files(root: Path, ignore: set[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ignore and d not in {"dist", "build"}]
        for f in filenames:
            p = Path(dirpath) / f
            if p.suffix in CODE_EXT:
                yield p


def _next_routes(root: Path) -> list[str]:
    """File-system routes for Next.js pages/ and app/ folders."""
    out = []
    for base in ("pages", "src/pages", "app", "src/app"):
        d = root / base
        if not d.is_dir():
            continue
        for p in d.rglob("*"):
            if p.suffix not in {".js", ".jsx", ".ts", ".tsx"}:
                continue
            rel = p.relative_to(d).with_suffix("").as_posix()
            if base.endswith("app") and not rel.endswith(("page", "route")):
                continue
            rel = re.sub(r"(^|/)(index|page|route)$", "", rel)
            out.append("/" + rel)
    return out


def scan_repo(root: Path, ignore: set[str]) -> tuple[list[Route], list[Form]]:
    routes: dict[tuple[str, str], Route] = {}
    forms: list[Form] = []
    for path in _iter_code_files(root, ignore):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        for i, line in enumerate(text.splitlines(), 1):
            guarded = bool(PROTECTED_WORDS.search(line))
            for m in RE_ROUTE.finditer(line):
                p = m.group(1)
                routes.setdefault((p, "GET"), Route(
                    path=p, method="GET", source=f"repo:{rel}:{i}",
                    auth_hint=guarded or bool(SENSITIVE_PATH.search(p))))
            for m in RE_SERVER_ROUTE.finditer(line):
                meth, p = m.group(1).upper(), m.group(2)
                routes.setdefault((p, meth), Route(
                    path=p, method=meth, source=f"repo:{rel}:{i}", auth_hint=bool(SENSITIVE_PATH.search(p))))
            for m in RE_FETCH.finditer(line):
                p = m.group(1)
                routes.setdefault((p, "GET"), Route(
                    path=p, method="GET", source=f"repo:{rel}:{i} (fetch)", auth_hint=bool(SENSITIVE_PATH.search(p))))
        for m in RE_FORM.finditer(text):
            attrs, body = m.group(1), m.group(2)
            action = (RE_ATTR("action").search(attrs) or [None, ""])[1] or ""
            method = ((RE_ATTR("method").search(attrs) or [None, "get"])[1] or "get").upper()
            line_no = text[: m.start()].count("\n") + 1
            forms.append(Form(page=rel, action=action, method=method,
                              fields=RE_FIELD.findall(body), source=f"repo:{rel}:{line_no}"))
    for p in _next_routes(root):
        routes.setdefault((p, "GET"), Route(path=p, method="GET", source="repo:next-fs-route",
                                            auth_hint=bool(SENSITIVE_PATH.search(p))))
    return list(routes.values()), forms


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get").upper(), "fields": []}
        elif tag in {"input", "textarea", "select"} and self._form is not None and a.get("name"):
            self._form["fields"].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def crawl(crew: Crew, start: str) -> tuple[list[Route], list[Form], list[str]]:
    host = urlparse(start).hostname
    seen, queue = set(), deque([start])
    routes: list[Route] = []
    forms: list[Form] = []
    bundles: set[str] = set()
    while queue and len(seen) < crew.settings.crawl_max_pages:
        url = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        try:
            resp = crew.client.get(url)
        except (OutOfScopeError, Exception) as e:  # noqa: BLE001 - keep walking
            say("scout", f"skipped {url}: {e}", crew.quiet)
            continue
        path = urlparse(url).path or "/"
        routes.append(Route(path=path, method="GET", source="crawl",
                            auth_hint=bool(SENSITIVE_PATH.search(path)) or resp.status_code in (301, 302, 401, 403)))
        if "html" not in resp.headers.get("content-type", ""):
            continue
        parser = _PageParser()
        parser.feed(resp.text)
        for s in parser.scripts:
            full = urljoin(url, s)
            if urlparse(full).hostname == host:
                bundles.add(full)
        for f in parser.forms:
            forms.append(Form(page=path, action=f["action"] or path, method=f["method"],
                              fields=f["fields"], source="crawl"))
        for href in parser.links:
            full = urljoin(url, href).split("#")[0]
            if urlparse(full).hostname == host and full not in seen:
                queue.append(full)
    return routes, forms, sorted(bundles)


def _dedupe_forms(forms: list[Form]) -> list[Form]:
    seen, out = set(), []
    for f in forms:
        key = (f["action"], f["method"], tuple(sorted(f["fields"])))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


ROUTE_HINTS = re.compile(r"createBrowserRouter|useRoutes|<Route\b|routes\s*[=:]|children\s*:|path\s*:|router\.|navigate\(|to=[\"'{]", re.I)
LLM_MAX_FILES = 8
LLM_MAX_CHARS = 4000
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


def _route_files(root: Path, ignore: set[str]) -> dict[str, str]:
    """The files most likely to define routes, ranked by how many routing hints they contain."""
    scored = []
    for path in _iter_code_files(root, ignore):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        hits = len(ROUTE_HINTS.findall(text))
        if hits:
            scored.append((hits, path.relative_to(root).as_posix(), text))
    scored.sort(key=lambda t: -t[0])
    return {rel: text for _, rel, text in scored[:LLM_MAX_FILES]}


def validate_llm_route(item: object, files: dict[str, str], known: set[tuple[str, str]]) -> Route | None:
    """Accept an LLM-suggested route only if the file shown to it backs it up."""
    if not isinstance(item, dict):
        return None
    path, file = item.get("path"), item.get("file")
    method = str(item.get("method") or "GET").upper()
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 200 or "://" in path or re.search(r"\s", path):
        return None
    if file not in files or method not in METHODS or (path, method) in known:
        return None
    static = [seg for seg in path.strip("/").split("/") if seg and not seg.startswith((":", "{", "[", "*", "$"))]
    if not static or any(seg not in files[file] for seg in static):
        return None  # every fixed part of the path must appear in that file: no invented doors
    line = item.get("line") if isinstance(item.get("line"), int) else "?"
    return Route(path=path, method=method, source=f"llm:{file}:{line}",
                 auth_hint=bool(item.get("auth_hint") is True or SENSITIVE_PATH.search(path)))


def llm_pass(root: Path, routes: list[Route], crew: Crew) -> tuple[list[Route], str | None]:
    files = _route_files(root, set(crew.settings.ignore_dirs))
    if not files:
        return [], None
    shown = {rel: text[:LLM_MAX_CHARS] for rel, text in files.items()}
    blocks = "\n".join(
        f'<file path="{rel}">\n' + "\n".join(f"{i:>4} {ln}" for i, ln in enumerate(text.splitlines(), 1)) + "\n</file>"
        for rel, text in shown.items())
    known = [{"path": r["path"], "method": r["method"]} for r in routes][:120]
    data = ask_json(crew.llm, personas.SCOUT + personas.SCOUT_PASS, (
        "TASK: SCOUT_PASS\n"
        f"ALREADY_FOUND: {json.dumps(known)}\n"
        f"<evidence>\n{blocks}\n</evidence>"
    ))
    if not data:
        return [], "LLM pass skipped: the reply was unreadable."
    seen = {(r["path"], r["method"]) for r in routes}
    extra: list[Route] = []
    for item in data.get("extra_routes", []) if isinstance(data.get("extra_routes"), list) else []:
        route = validate_llm_route(item, shown, seen)
        if route:
            extra.append(route)
            seen.add((route["path"], route["method"]))
    summary = str(data.get("summary") or "").strip()[:400] or None
    return extra, summary


def run(state: HeistState, crew: Crew) -> dict:
    banner("scout", crew.quiet)
    routes: list[Route] = []
    forms: list[Form] = []
    bundles: list[str] = []
    notes: list[str] = []

    if state.get("repo_path"):
        root = Path(state["repo_path"]).expanduser().resolve()
        r, f = scan_repo(root, set(crew.settings.ignore_dirs))
        routes += r
        forms += f
        notes.append(f"Repo {root.name}: {len(r)} routes, {len(f)} forms.")
        if crew.settings.scout_llm_pass:
            extra, summary = llm_pass(root, routes, crew)
            routes += extra
            if extra:
                notes.append(f"LLM pass found {len(extra)} more: {', '.join(x['path'] for x in extra[:8])}")
            if summary:
                notes.append(f"Scout's read: {summary}")

    if state.get("target_url"):
        r, f, b = crawl(crew, state["target_url"])
        known = {(x["path"], x["method"]) for x in routes}
        routes += [x for x in r if (x["path"], x["method"]) not in known]
        forms += f
        bundles = b
        notes.append(f"Crawl: {len(r)} pages, {len(f)} forms, {len(b)} JS bundles.")

    forms = _dedupe_forms(forms)
    guarded = [x["path"] for x in routes if x["auth_hint"]]
    for n in notes:
        say("scout", n, crew.quiet)
    if guarded:
        say("scout", f"Doors that should have guards: {', '.join(sorted(set(guarded))[:8])}", crew.quiet)

    return {"routes": routes, "forms": forms, "bundles": bundles, "scout_notes": notes}
