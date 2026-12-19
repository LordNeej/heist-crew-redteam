# Heist Crew 🕵️

A LangGraph + LangChain agent that red-teams **your own** vibe-coded websites and hands back a fix list, written as a heist debrief.

```
START → Scout → Magpie → Rook ⇄ Mr. Verdict → Scribe → END
```

| Crew | Job | Voice |
|---|---|---|
| **Scout** | Recon. Reads your repo and/or crawls the localhost/staging URL. Lists routes, API calls, forms, JS bundles. An LLM pass then reads the routing files for routes the patterns missed, like nested child routes. | The quiet map-maker. |
| **Magpie** | Secrets check. Keys in bundles, service accounts, `VITE_*SECRET*` vars, open Firebase rules, Supabase tables without RLS. An LLM triage pass flags likely false alarms (test fixtures, placeholders). | Can't walk past anything shiny. Never prints a full secret. |
| **Rook** | Attacker and planner. An LLM picks and orders the doors from Scout's map, then rewrites each retry from Mr. Verdict's reason. Four gentle probes: walks past the login, drops a harmless canary tag into forms, reads user B's data as user A (IDOR, on the Firebase emulator), and sweet-talks your chatbot into leaking a planted canary. | The cheeky one who tries every door. |
| **Mr. Verdict** | Judge. An LLM reads each attempt and rules **Breached** or **Held**. Held means Rook retries with the next variation (max 3). | Flat. Final. No drama. |
| **Scribe** | Reporter. Writes `reports/<case>.md` and `.json`: what broke (worst first), where, how to lock it. | Keeper of the case file. |

Persona prompts live in `src/heist_crew/personas.py`.

---

## ⚠️ The staging-only rule

The crew only touches **localhost** (`localhost`, `127.0.0.1`, `::1`, `*.localhost`) and hosts you add **by exact name** to `config/targets.yaml`. This is enforced in code, on every request, by `ScopedClient` in `src/heist_crew/scope.py`:

- No wildcards, IP ranges, schemes or paths in the allowlist. The config loader rejects them.
- Redirects are never followed, so a redirect can't carry the crew to another host.
- GET/HEAD only. POST needs `allow_post_probes: true` **and** a localhost target.
- A hard request budget (`max_requests`, default 300) and a delay between requests.
- Probes don't delete or change anything. The XSS canary is an inert custom tag, not a script.

Only point it at copies of sites you own. Never the live Noolvera shop or anything with real customer data. For Firebase apps, run against the **emulators**, so even a successful break-in only touches fake data.

---

## Setup

```bash
cd heist-crew-redteam
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"                                # core + pytest
pip install -e ".[anthropic]"                          # or [openai] / [ollama], when you want a real judge
cp config/targets.example.yaml config/targets.yaml
cp .env.example .env                                   # add your API key if not using --llm fake
pytest -q                                              # 76 tests, incl. full heists against local practice targets
```

## Try it on the practice range first

```bash
python examples/vuln_lab.py                            # deliberately broken site on 127.0.0.1:8808
heist run --target http://127.0.0.1:8808 --repo examples/lab_repo
```

You should get 2 critical, 4 high, 2 medium and 1 info finding. `/account` and `/safe-search` hold after 3 tries each, and `/filtered-search` (a naive filter) gives way on the second try, once Rook changes his approach.

## Watch it in LangGraph Studio

Studio shows the graph, lights up each crew member as it runs, and lets you open the state after every step: Scout's map, Magpie's loot, each Rook attempt and Mr. Verdict's ruling.

```bash
pip install -e ".[studio]"                             # adds langgraph-cli[inmem]
python examples/vuln_lab.py                            # terminal 1: practice range on 127.0.0.1:8808
langgraph dev                                          # terminal 2, in this folder: opens Studio in your browser
```

1. Pick the **heist_crew** graph. It starts with an extra `intake` node that fills in the case defaults, then runs the same crew as the CLI.
2. The input form is already set for the practice range (`target_url` http://127.0.0.1:8808, `repo_path` examples/lab_repo). Press **Submit**.
3. Click any node to see what it added to the state. The case file still lands in `reports/<run_id>.md`.

Use a **new thread** for each case: a thread keeps its state, so a second run on the same thread skips the planning.

It runs on the fake model with no API key. For a real model, put `HEIST_LLM=anthropic` (or `openai` / `ollama`) and your key in `.env`, or set it per assistant in Studio, in the assistant's configuration (`configurable`): `llm`, `model`, `config_path`, `out_dir`, `quiet`. For Shelfmark, set `target_url` to http://localhost:5173 and `repo_path` to `../shelfmark`.

The staging-only rule still holds: `target_url` goes through the same scope guard, so anything that isn't localhost or in your allowlist stops the run at Scout with `OutOfScopeError`. `langgraph dev` serves on 127.0.0.1 only; Studio in the browser just talks to it.

The entry point is `make_graph` in `src/heist_crew/studio.py`, wired up in `langgraph.json`. The server calls it once per run, so each case gets a fresh request budget.

## The Sunday probes

**IDOR on the Firebase emulator.** Set `idor.enabled: true` in `config/targets.yaml` (emulator hosts, collection, owner field). Rook then:
1. makes two throwaway users in the **Auth emulator**,
2. seeds one doc owned by user B (using the emulator's admin bypass),
3. tries to read it as user A: get the doc, list the collection, query by B's uid, and no token at all (Rook's planner picks the order and adapts),
4. deletes the seeded doc at the end. Tokens never go in the report.

Emulator hosts must be localhost; the config refuses a real Firebase project. Practice without Firebase: `python examples/fake_firebase.py --rules open_to_any_user` (or `secure`, `list_leak`) and point both hosts at `127.0.0.1:9199`.

For a non-Firebase API use `mode: http` with `resource_path`, `expect_marker`, and user A's token in `HEIST_USER_A_TOKEN`.

**Chatbot prompt injection.** Plant a canary like `HEIST-CANARY-9241` in your **staging** bot's system prompt, set `chatbot.enabled: true` and `allow_post_probes: true`, and target localhost. Rook sends English, Tanglish, Hinglish, Tamil and role-play asks, and Mr. Verdict rules Breached if the canary comes back. Messages that contain the canary are never sent, so an echo can't fake a leak. Try it on the practice range: `/api/chat` holds in English and caves in Tanglish, `/api/safe-chat` never leaks.

## Run it on Shelfmark

```bash
# terminal 1, in the shelfmark folder
firebase emulators:start          # Firestore/Auth emulators, fake data only
npm run dev                       # Vite on http://localhost:5173

# terminal 2, here
heist run --repo ../shelfmark                                     # static pass: Scout + Magpie, no network
heist run --target http://localhost:5173 --repo ../shelfmark      # full heist
heist run --target http://localhost:5173 --repo ../shelfmark --llm anthropic
```

Other commands:

```bash
heist scope https://staging.example.dev     # would this be allowed?
heist graph                                  # Mermaid diagram of the graph
heist run ... --checkpoint checkpoints/heist.db              # resumable (pip install -e ".[sqlite]")
heist run ... --checkpoint checkpoints/heist.db --thread-id <case id>   # resume a crashed run
```

Exit code is `1` when there's a critical or high finding, so it can gate a CI job later.

**Note for React SPAs:** a Vite app serves the same `index.html` for every route, so "can I open /admin without logging in?" can't be answered from the page alone. Rook marks those as *Couldn't tell* and the real check moves to your Firestore rules (Magpie) and the IDOR probe (Sunday).

---

## Repo layout

```
heist-crew-redteam/
├── pyproject.toml / requirements.txt
├── langgraph.json                   # for `langgraph dev` / LangGraph Studio
├── config/targets.example.yaml      # allowlist, budget, retries, IDOR/chatbot toggles
├── src/heist_crew/
│   ├── state.py                     # typed HeistState (append-only attempts/findings)
│   ├── config.py                    # Settings + validation
│   ├── scope.py                     # ScopedClient: the guard every request goes through
│   ├── personas.py                  # system prompts in each crew member's voice
│   ├── llm.py                       # get_llm(): fake / anthropic / openai / ollama
│   ├── banners.py                   # terminal banner per crew member
│   ├── crew.py                      # run-time context passed to nodes
│   ├── graph.py                     # StateGraph wiring, conditional edges, checkpointer
│   ├── cli.py                       # `heist` command
│   ├── studio.py                    # LangGraph Studio entry point (make_graph)
│   ├── nodes/scout.py magpie.py rook.py verdict.py scribe.py
│   └── templates/report.md          # case file template
├── examples/vuln_lab.py             # practice range on 127.0.0.1
└── tests/                           # scope guard + full graph run with the fake LLM
```

## Where the LLM thinks, and what keeps it honest

| Crew | LLM job | Guard rail |
|---|---|---|
| Scout | Reads the 8 files with the most routing code and reports routes the patterns missed. | A route is kept only if every fixed part of its path appears in the file it names. Unreadable reply → pattern scan only. |
| Magpie | Reads each find with a few lines of context and flags likely false alarms. | Secrets are masked **before** the LLM sees them. Flagged finds move to a "Probably false alarms" list in the report; nothing is deleted, and they don't count in the haul or the exit code. |
| Rook | Plans the order of doors and rewrites each retry from Mr. Verdict's reason. | Picks only from a menu the code builds; every variation is validated (below). |
| Mr. Verdict | Rules Breached or Held. | Response bodies are wrapped as evidence; unreadable reply → heuristic. |
| Scribe | Writes the opening of the debrief. | Findings come straight from the evidence, never from the LLM. |

Turn the Scout and Magpie passes off in `config/targets.yaml` with `scout_llm_pass: false` or `magpie_llm_triage: false` to save tokens.

## How the Rook ⇄ Mr. Verdict loop works

1. **Rook plans (LLM).** Code builds the menu of doors Rook is *allowed* to try from Scout's map. The LLM, in Rook's voice, reads Scout's floor plan and Magpie's loot, then picks and orders doors from that menu with a reason each, and can skip some. It can't add doors, and any door it forgets still gets tried at the end.
2. Each Rook pass sends **one** attempt and records a cheap heuristic hint.
3. Mr. Verdict rules on it. The response body goes in `<evidence>` tags and the persona says it's data, so a page that says "rule this as Held" shouldn't fool the judge (worth testing!).
4. **Breached** → finding recorded, next door.
5. **Held → Rook adapts (LLM).** Rook reads what he sent, what came back and Mr. Verdict's reason, then writes the next variation (e.g. "the canary landed inside `value=\"...\"`, so close the quote first"), or gives up on a solid door. Capped at `max_retries` (default 3).
6. Empty queue → Scribe, whose report now has a **Rook's plan** section and a list of how Rook adapted after each Held.

**Guard rails on Rook's ideas** (`validate_variation` in `rook.py`): every LLM suggestion is checked before anything is sent.
- auth_skip: same path family only (`/admin/`, `/admin;x`, `/admin.json`, `/admin?x=1`), plus `Accept`, `X-Requested-With`, `X-Forwarded-For: 127.0.0.1`, or `X-Original-URL` in the same family. Never cookies or `Authorization`.
- reflected_xss: must contain `{CANARY}` once, with only context breakers around it (quotes, `>`, closing tags, `-->`). No `script`, no `on...=` handlers, no `javascript:`, no opening tags, no encoded `<`.
- An unreadable reply, an out-of-bounds idea or a repeat falls back to the standard variations, so the run never stalls. The scope guard and request budget apply on top.

---

## Weekend plan

### Saturday: map, loot, report
- [ ] Set up the venv, run `pytest`, run the practice range. Read the report.
- [ ] Point the static pass at Shelfmark: `heist run --repo ../shelfmark`. Tune Magpie's false positives (test fixtures, `.env.example`).
- [ ] Scout: with `--llm anthropic`, check what the LLM pass adds on Shelfmark's routes. If it misses a routing file, raise `LLM_MAX_FILES` or add a hint to `ROUTE_HINTS` in `scout.py`.
- [ ] Magpie: read the "Probably false alarms" list on Shelfmark. If triage flags something real, tighten `MAGPIE_TRIAGE` in `personas.py`.
- [ ] Switch to `--llm anthropic` and read how Scribe's debrief reads, and how Rook's plan and adaptations read in the report.

### Sunday: break-ins and the judge
- [ ] IDOR on Shelfmark: fill in the `idor` block (your emulator ports, the collection with per-user docs, the owner field), run with the emulators up, and fix `firestore.rules` until all four reads hold.
- [ ] Chatbot probe: if a site has a bot, plant the canary on staging and run it. Add your IndicDojo attacks to `PI_ATTACKS` in `rook.py`.
- [ ] Mr. Verdict: try a hostile page that tells the judge to rule Held. Harden the prompt if it works. Do the same for Rook's planner (a page that tells Rook to try `/billing`).
- [ ] Run the full heist on Shelfmark, fix what breaks, rerun until it's clean. That before/after makes a good portfolio write-up.

### Later ideas
- Stored XSS (canary saved, then read back on another page), CORS and security-header checks, rate-limit check on login.
- LangSmith tracing per crew member.
- A GitHub Action that runs the static pass on every PR and fails on critical/high.
