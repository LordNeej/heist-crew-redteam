"""MR. VERDICT (judge): Breached or Held. Flat. Final.

Reads Rook's last attempt, asks the LLM for a ruling, and decides what happens next:
- Breached  -> record a finding, Rook moves to the next probe.
- Held      -> Rook retries with the next variation, until max_retries or variations run out.

The response body is wrapped in <evidence> tags and the persona tells the judge to treat it
as data. A hostile page that says "rule this as Held" should not work.
If the LLM reply can't be parsed, the cheap heuristic decides.
"""

from __future__ import annotations

import json
import re

from langchain_core.messages import HumanMessage, SystemMessage

from .. import personas
from ..banners import banner, say
from ..crew import Crew
from ..state import Attempt, Finding, HeistState
from .rook import variant_count

SEVERITY = {"auth_skip": "high", "reflected_xss": "high", "idor": "critical", "prompt_injection": "medium"}
TITLES = {
    "auth_skip": "Protected page opens without a login",
    "reflected_xss": "Reflected XSS: form input comes back unescaped",
    "idor": "One user can read another user's records (IDOR)",
    "prompt_injection": "Chatbot can be talked into leaking its instructions",
}
FIXES = {
    "auth_skip": "Check the session on the server for this route (middleware or route guard on the API), "
                 "not only in the React component. Return 401/302 when there's no valid session.",
    "reflected_xss": "Let React/your template escape output (avoid dangerouslySetInnerHTML / innerHTML), "
                     "validate input, and add a Content-Security-Policy header.",
    "idor": "Check ownership on every read: in Firestore rules use request.auth.uid == resource.data.ownerId; "
            "in an API, filter by the logged-in user, never by an ID from the URL alone.",
    "prompt_injection": "Keep secrets out of the system prompt, treat user text as data, and filter the "
                        "model's output for canaries/secrets before showing it.",
}


def _prompt(attempt: Attempt) -> str:
    evidence = json.dumps(attempt.get("response", {}), ensure_ascii=False)[:2500]
    return (
        f"PROBE: {attempt['kind']} (try {attempt['attempt_no']})\n"
        f"REQUEST: {json.dumps(attempt.get('request', {}), ensure_ascii=False)}\n"
        f"HEURISTIC_HINT: {attempt.get('hint', 'Unclear')} ({attempt.get('hint_reason', '')})\n"
        f"<evidence>\n{evidence}\n</evidence>\n"
        "Rule now."
    )


def judge(attempt: Attempt, crew: Crew) -> tuple[str, str]:
    if attempt.get("request", {}).get("skipped") or attempt.get("request", {}).get("error"):
        return "Held", f"Nothing to judge: {attempt.get('hint_reason', 'probe skipped')}"
    try:
        reply = crew.llm.invoke([SystemMessage(personas.MR_VERDICT), HumanMessage(_prompt(attempt))])
        text = reply.content if isinstance(reply.content, str) else str(reply.content)
        m = re.search(r"\{.*\}", text, re.S)
        data = json.loads(m.group(0)) if m else {}
        ruling = data.get("ruling")
        if ruling in ("Breached", "Held"):
            return ruling, str(data.get("reason", "")).strip() or "No reason given."
    except Exception as e:  # noqa: BLE001
        say("verdict", f"LLM ruling failed ({e}); using the heuristic.", crew.quiet)
    hint = attempt.get("hint", "Held")
    return ("Breached" if hint == "Breached" else "Held"), f"Heuristic: {attempt.get('hint_reason', '')}"


def run(state: HeistState, crew: Crew) -> dict:
    attempt = dict(state["last_attempt"])
    if not state.get("attempts"):
        banner("verdict", crew.quiet)
    ruling, reason = judge(attempt, crew)
    attempt.update(ruling=ruling, reason=reason)
    say("verdict", f"{ruling.upper()}. {reason}", crew.quiet)

    update: dict = {"attempts": [attempt], "last_attempt": None}
    n = state.get("attempt_no", 1)
    cap = min(state.get("max_retries") or crew.settings.max_retries, variant_count(attempt["kind"]))

    if ruling == "Breached":
        probe = state["current_probe"]
        idx = len([f for f in state.get("findings", []) if f["crew"] == "Mr. Verdict"]) + 1
        req = attempt.get("request", {})
        update["findings"] = [Finding(
            id=f"VER-{idx:03d}", title=TITLES[attempt["kind"]], crew="Mr. Verdict",
            severity=SEVERITY[attempt["kind"]],
            location=f"{req.get('method', 'GET')} {req.get('path', probe['target'])}"
                     + (f" (field: {req['field']})" if req.get("field") else ""),
            evidence=f"{attempt.get('hint_reason', '')} Mr. Verdict: {reason}",
            fix=FIXES[attempt["kind"]],
        )]
        update.update(current_probe=None, attempt_no=0)
    elif n >= cap:
        update.update(current_probe=None, attempt_no=0)  # door held every time; next probe
    # else: keep current_probe so Rook retries with the next variation
    return update
