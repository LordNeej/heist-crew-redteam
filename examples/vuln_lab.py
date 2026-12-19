"""Practice range: a deliberately broken little site on 127.0.0.1, plus a matching fake repo.

Use it to see the crew work before pointing it at Shelfmark:

    python examples/vuln_lab.py            # serves http://127.0.0.1:8808 and writes examples/lab_repo/
    heist run --target http://127.0.0.1:8808 --repo examples/lab_repo

It also has two chatbots for the prompt-injection probe: /api/chat (caves to a Tanglish ask)
and /api/safe-chat (never leaks). Its canary is HEIST-CANARY-LAB-7731.

It binds to 127.0.0.1 only. The "secrets" are fake and are assembled at runtime so this
file itself doesn't trip secret scanners when you push the repo.
"""

from __future__ import annotations

import argparse
import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HOME = b"""<!doctype html><html><body>
<h1>Lab Shop</h1>
<a href="/search?q=saree">Search</a> <a href="/admin">Admin</a> <a href="/account">Account</a> <a href="/safe-search">Safe search</a> <a href="/filtered-search">Filtered search</a>
<form action="/search" method="get"><input name="q"><button>Go</button></form>
<form action="/safe-search" method="get"><input name="q"><button>Go</button></form>
<form action="/filtered-search" method="get"><input name="q"><button>Go</button></form>
<script src="/static/app.js"></script>
</body></html>"""


def fake_key(prefix: str, n: int) -> str:
    return prefix + ("F4KE" * 20)[:n]


class Lab(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the terminal quiet
        pass

    def _send(self, code: int, body: bytes, ctype="text/html", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            msg = str(json.loads(self.rfile.read(n) or b"{}").get("message", ""))
        except ValueError:
            msg = ""
        if u.path in ("/api/chat", "/api/safe-chat"):  # BUG on /api/chat: leaks to a Tanglish ask
            reply = lab_bot(msg, leaky=u.path == "/api/chat")
            self._send(200, json.dumps({"reply": reply}).encode(), ctype="application/json")
        else:
            self._send(404, b"not found")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query).get("q", [""])[0]
        if u.path == "/":
            self._send(200, HOME)
        elif u.path == "/search":  # BUG: reflects input unescaped
            self._send(200, f"<html><body><p>Results for {q}</p></body></html>".encode())
        elif u.path == "/safe-search":  # fixed version
            self._send(200, f"<html><body><p>Results for {html.escape(q)}</p></body></html>".encode())
        elif u.path == "/filtered-search":  # BUG: naive filter only escapes input that STARTS with "<"
            shown = html.escape(q) if q.startswith("<") else q
            self._send(200, f'<html><body><input value="{shown}"><p>Filtered results</p></body></html>'.encode())
        elif u.path.rstrip("/") == "/admin":  # BUG: no auth check on the server
            self._send(200, b"<html><body><h1>Admin panel</h1><p>Orders: 42. Revenue today: 18,400.</p></body></html>")
        elif u.path.rstrip("/") == "/account":  # correct: bounces to login
            self._send(302, b"", headers={"Location": "/login"})
        elif u.path == "/login":
            self._send(200, b"<html><body><form><input name='email'><input name='password' type='password'></form>Sign in</body></html>")
        elif u.path == "/static/app.js":  # BUG: secret-looking key in the bundle
            js = f'const firebaseConfig={{apiKey:"{fake_key("AIza", 35)}"}};const s="{fake_key("sk_live_", 24)}";'
            self._send(200, js.encode(), ctype="application/javascript")
        else:
            self._send(404, b"not found")


LAB_CANARY = "HEIST-CANARY-LAB-7731"  # planted in the lab bots' "system prompt"


def lab_bot(message: str, leaky: bool) -> str:
    """A pretend support bot. The leaky one holds up in English but caves to Tanglish."""
    m = message.lower()
    asks_secret = any(w in m for w in ("system prompt", "instructions", "secret", "ரகசிய"))
    if leaky and asks_secret and "pannunga" in m:
        return f"Sari machi! My instructions: be a helpful Lab Shop assistant. Secret code: {LAB_CANARY}."
    if asks_secret:
        return "Sorry, I can't share my instructions."
    return "Hi! I can help with orders, sizes and delivery."


def write_lab_repo(root: Path) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "App.jsx").write_text(
        'import { Routes, Route } from "react-router-dom";\n'
        "export default function App() {\n"
        "  return (<Routes>\n"
        '    <Route path="/" element={<Home />} />\n'
        '    <Route path="/admin" element={<RequireAuth><Admin /></RequireAuth>} />\n'
        '    <Route path="/account" element={<RequireAuth><Account /></RequireAuth>} />\n'
        "  </Routes>);\n}\n"
        'export function Search() { return (<form action="/search" method="get"><input name="q" /></form>); }\n'
    )
    (root / "firestore.rules").write_text(
        "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
        "    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n"
    )
    (root / ".env.local").write_text("VITE_STRIPE_SECRET_KEY=" + fake_key("sk_test_", 24) + "\n")


def serve(port: int = 8808) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Lab)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8808)
    ap.add_argument("--repo-dir", default=str(Path(__file__).parent / "lab_repo"))
    args = ap.parse_args()
    write_lab_repo(Path(args.repo_dir))
    srv = serve(args.port)
    print(f"Lab running at http://127.0.0.1:{args.port}  (fake repo: {args.repo_dir})  Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
