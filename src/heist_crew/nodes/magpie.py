"""MAGPIE (secrets check): grab anything shiny left lying around.

Looks in:
- the local repo (source, built dist/ or build/ bundles, .env files, rules files)
- JS bundles Scout found while crawling (fetched through the scope guard)

Checks:
- secret-looking keys (service accounts, private keys, Stripe/OpenAI/Anthropic/AWS keys)
- Supabase JWTs with role=service_role (anon keys are fine in the browser)
- browser-exposed env vars (VITE_ / REACT_APP_ / NEXT_PUBLIC_) whose names say SECRET/PRIVATE/SERVICE
- Firebase rules left open (`if true`, test-mode expiry, ".read": true)
- Supabase migrations that create tables without enabling row level security

Secrets are never printed in full: only the first 6 characters and the length.

LLM triage (on by default, `magpie_llm_triage` in config): the LLM sees each find with a few
lines of context, secrets masked first, and flags likely false alarms (test fixtures,
placeholders, .example files). Flagged finds move to a "probably false alarms" list in the
report. Nothing is deleted, and they don't count toward the exit code.
"""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path

from .. import personas
from ..banners import banner, say
from ..crew import Crew
from ..llm import ask_json
from ..state import Finding, HeistState

TEXT_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".html", ".vue", ".svelte",
            ".env", ".yaml", ".yml", ".toml", ".py", ".rules", ".sql", ".txt", ".map"}
MAX_FILE_BYTES = 3_000_000

# name -> (regex, severity, fix)
PATTERNS: dict[str, tuple[re.Pattern, str, str]] = {
    "Google service account JSON": (
        re.compile(r'"type"\s*:\s*"service_account"'), "critical",
        "Delete it from the repo and bundle, rotate the key in Google Cloud IAM, and keep it only in server-side env."),
    "Private key": (
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical",
        "Remove the key, rotate it, and load it from a secret manager on the server only."),
    "Stripe live secret key": (
        re.compile(r"sk_live_[0-9A-Za-z]{20,}"), "critical",
        "Roll the key in the Stripe dashboard now. Secret keys belong only in server code or a Cloud Function."),
    "Stripe test secret key": (
        re.compile(r"sk_test_[0-9A-Za-z]{20,}"), "medium",
        "Move it to server-side env. Test keys still leak your Stripe account structure."),
    "Anthropic API key": (
        re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"), "high",
        "Revoke it in the Anthropic console and call the API from a backend route instead of the browser."),
    "OpenAI API key": (
        re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}"), "high",
        "Revoke it and proxy model calls through your backend."),
    "AWS access key ID": (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "high",
        "Deactivate the key in IAM, check CloudTrail for use, and switch to server-side roles."),
    "Firebase web API key": (
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "info",
        "This key is public by design. What protects you is Firestore/Storage rules, App Check, "
        "and restricting the key to your domains in Google Cloud console."),
}

RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
RE_PUBLIC_ENV = re.compile(r"\b((?:VITE|REACT_APP|NEXT_PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE)[A-Z0-9_]*)\b")
RE_RULES_OPEN = re.compile(r"allow\s+[a-z,\s]+:\s*if\s+true\s*;", re.I)
RE_RULES_TESTMODE = re.compile(r"request\.time\s*<\s*timestamp\.date\(")
RE_RTDB_OPEN = re.compile(r'"\.(read|write)"\s*:\s*(true|"true")')
RE_SQL_TABLE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?([a-z_][a-z0-9_]*)\"?", re.I)


def mask(secret: str) -> str:
    return f"{secret[:6]}… ({len(secret)} chars)"


def _jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("role")
    except Exception:  # noqa: BLE001
        return None


def _iter_files(root: Path, ignore: set[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ignore]
        for f in filenames:
            p = Path(dirpath) / f
            if (p.suffix in TEXT_EXT or p.name.startswith(".env")) and p.stat().st_size <= MAX_FILE_BYTES:
                yield p


def scan_text(text: str, where: str) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), 1):
        loc = f"{where}:{i}"
        for name, (rx, sev, fix) in PATTERNS.items():
            for m in rx.finditer(line):
                out.append(Finding(id="", title=name, crew="Magpie", severity=sev, location=loc,
                                   evidence=f"Found {mask(m.group(0))}", fix=fix))
        for m in RE_JWT.finditer(line):
            role = _jwt_role(m.group(0))
            if role == "service_role":
                out.append(Finding(id="", title="Supabase service_role key", crew="Magpie", severity="critical",
                                   location=loc, evidence=f"JWT with role=service_role: {mask(m.group(0))}",
                                   fix="Rotate the service_role key in Supabase now. The browser should only ever see the anon key."))
        for m in RE_PUBLIC_ENV.finditer(line):
            out.append(Finding(id="", title="Secret-named variable shipped to the browser", crew="Magpie",
                               severity="high", location=loc, evidence=m.group(1),
                               fix="Anything prefixed VITE_/REACT_APP_/NEXT_PUBLIC_ ends up in the bundle. "
                                   "Rename it without the prefix and use it only from server code."))
    return out


def scan_rules(path: Path, rel: str) -> list[Finding]:
    text = path.read_text(errors="ignore")
    out: list[Finding] = []
    if path.name.endswith(".rules"):
        for i, line in enumerate(text.splitlines(), 1):
            if RE_RULES_OPEN.search(line):
                out.append(Finding(id="", title="Security rule allows everyone", crew="Magpie", severity="critical",
                                   location=f"{rel}:{i}", evidence=line.strip()[:160],
                                   fix="Replace `if true` with checks like `request.auth != null && request.auth.uid == userId`."))
            if RE_RULES_TESTMODE.search(line):
                out.append(Finding(id="", title="Rules still in test mode (time-limited open access)", crew="Magpie",
                                   severity="high", location=f"{rel}:{i}", evidence=line.strip()[:160],
                                   fix="Write real per-user rules before the date passes, or the database is open until then."))
    if path.name in {"database.rules.json"}:
        for i, line in enumerate(text.splitlines(), 1):
            if RE_RTDB_OPEN.search(line):
                out.append(Finding(id="", title="Realtime Database rule open to everyone", crew="Magpie",
                                   severity="critical", location=f"{rel}:{i}", evidence=line.strip()[:160],
                                   fix='Use "auth != null" plus per-user paths instead of true.'))
    return out


def scan_supabase_rls(root: Path) -> list[Finding]:
    mig = root / "supabase" / "migrations"
    if not mig.is_dir():
        return []
    sql = "\n".join(p.read_text(errors="ignore") for p in sorted(mig.glob("*.sql")))
    out = []
    for table in sorted(set(t.lower() for t in RE_SQL_TABLE.findall(sql))):
        if not re.search(rf"alter\s+table\s+(?:public\.)?\"?{table}\"?\s+enable\s+row\s+level\s+security", sql, re.I):
            out.append(Finding(id="", title=f"Table '{table}' without row level security", crew="Magpie",
                               severity="high", location="supabase/migrations",
                               evidence=f"No `enable row level security` found for {table}",
                               fix=f"alter table {table} enable row level security; then add policies per user."))
    return out


TRIAGE_MAX = 40


def mask_line(line: str) -> str:
    """Hide every secret-looking value in a line before it goes anywhere near an LLM."""
    for rx, _, _ in PATTERNS.values():
        line = rx.sub(lambda m: mask(m.group(0)), line)
    return RE_JWT.sub(lambda m: mask(m.group(0)), line)


def _context(root: Path | None, location: str) -> str:
    """A few masked lines around a repo finding. Bundle URLs get none (minified one-liners)."""
    if root is None or location.startswith("http"):
        return ""
    file, _, line = location.rpartition(":")
    if not line.isdigit():
        file, line = location, "0"
    try:
        lines = (root / file).read_text(errors="ignore").splitlines()
    except OSError:
        return ""
    n = int(line)
    lo, hi = max(0, n - 4), min(len(lines), n + 3)
    return "\n".join(f"{i + 1:>4} {mask_line(lines[i])[:200]}" for i in range(lo, hi))


def triage(findings: list[Finding], root: Path | None, crew: Crew) -> str:
    """Ask the LLM which finds are false alarms. Marks them dismissed in place; deletes nothing."""
    batch = findings[:TRIAGE_MAX]
    if not batch:
        return ""
    items = [{"id": f["id"], "title": f["title"], "severity": f["severity"], "location": f["location"],
              "evidence": f["evidence"], "context": _context(root, f["location"])} for f in batch]
    data = ask_json(crew.llm, personas.MAGPIE + personas.MAGPIE_TRIAGE, (
        "TASK: TRIAGE\n"
        f"<findings>{json.dumps(items, ensure_ascii=False)}</findings>"
    ))
    if not data or not isinstance(data.get("verdicts"), list):
        return "Triage skipped: the reply was unreadable, so every find stays."
    by_id = {f["id"]: f for f in batch}
    flagged = 0
    for v in data["verdicts"]:
        if isinstance(v, dict) and v.get("id") in by_id and v.get("keep") is False:
            f = by_id[v["id"]]
            f["dismissed"] = True
            f["dismiss_reason"] = str(v.get("why") or "No reason given.")[:200]
            flagged += 1
    extra = f" {len(findings) - TRIAGE_MAX} more weren't triaged." if len(findings) > TRIAGE_MAX else ""
    return f"Triage flagged {flagged} of {len(batch)} as probably false alarms.{extra}"


def run(state: HeistState, crew: Crew) -> dict:
    banner("magpie", crew.quiet)
    findings: list[Finding] = []
    root: Path | None = None

    if state.get("repo_path"):
        root = Path(state["repo_path"]).expanduser().resolve()
        for p in _iter_files(root, set(crew.settings.ignore_dirs)):
            rel = p.relative_to(root).as_posix()
            try:
                findings += scan_text(p.read_text(errors="ignore"), rel)
                findings += scan_rules(p, rel)
            except OSError:
                continue
            if p.name == ".env" or (p.name.startswith(".env.") and not p.name.endswith((".example", ".sample"))):
                findings.append(Finding(id="", title="Real .env file in the project folder", crew="Magpie",
                                        severity="medium", location=rel, evidence="File exists",
                                        fix="Make sure it's in .gitignore and was never committed (check `git log -- .env`)."))
        findings += scan_supabase_rls(root)

    for url in state.get("bundles", []):
        try:
            resp = crew.client.get(url)
            findings += scan_text(resp.text, url)
        except Exception as e:  # noqa: BLE001
            say("magpie", f"couldn't fetch {url}: {e}", crew.quiet)

    # One finding per (title, location) is plenty.
    seen, unique = set(), []
    for f in findings:
        key = (f["title"], f["location"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    for n, f in enumerate(unique, 1):
        f["id"] = f"MAG-{n:03d}"
    say("magpie", f"Pocketed {len(unique)} shiny things.", crew.quiet)
    notes = []
    if crew.settings.magpie_llm_triage and unique:
        note = triage(unique, root, crew)
        if note:
            say("magpie", note, crew.quiet)
            notes.append(f"Magpie: {note}")
    return {"findings": unique, "scout_notes": state.get("scout_notes", []) + notes}
