"""A tiny stand-in for the Firebase Auth + Firestore emulators, for tests and practice.

It speaks just enough of the emulator REST API for Rook's IDOR probe:
signUp, create/get/list/delete documents, runQuery, and the emulator's
"Authorization: Bearer owner" admin bypass. Binds to 127.0.0.1 only.

Rules presets (what a vibe-coded firestore.rules often looks like):
- "secure":           allow read: if request.auth.uid == resource.data.ownerId;
- "open_to_any_user": allow read: if request.auth != null;          <- classic IDOR
- "list_leak":        get is owner-only, but allow list: if request.auth != null;

For the real thing, run `firebase emulators:start` in your project and point config at it.

    python examples/fake_firebase.py --rules open_to_any_user   # serves 127.0.0.1:9199
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DOC_RE = re.compile(r"^/v1/projects/[^/]+/databases/\(default\)/documents(?P<rest>.*)$")


def make_handler(rules: str, owner_field: str = "ownerId"):
    store: dict[str, dict[str, dict]] = {}  # collection -> id -> fields
    tokens: dict[str, str] = {}  # token -> uid
    counter = itertools.count(1)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, code: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _deny(self) -> None:
            self._json(403, {"error": {"code": 403, "status": "PERMISSION_DENIED", "message": "Missing or insufficient permissions."}})

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def _caller(self) -> str | None:
            """'owner' for the admin bypass, a uid for a user token, None for no token."""
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            tok = auth[7:]
            return "owner" if tok == "owner" else tokens.get(tok)

        def _can_get(self, caller, fields) -> bool:
            if caller == "owner":
                return True
            if caller is None:
                return False
            if rules == "open_to_any_user":
                return True
            return fields.get(owner_field, {}).get("stringValue") == caller

        def _can_list(self, caller, owner_filter: str | None) -> bool:
            if caller == "owner":
                return True
            if caller is None:
                return False
            if rules in ("open_to_any_user", "list_leak"):
                return True
            return owner_filter == caller  # secure: only a query scoped to yourself

        @staticmethod
        def _doc(coll: str, doc_id: str, fields: dict) -> dict:
            return {"name": f"projects/p/databases/(default)/documents/{coll}/{doc_id}", "fields": fields}

        def do_POST(self):
            u = urlparse(self.path)
            if u.path.endswith("/accounts:signUp"):
                uid = f"uid-{next(counter)}"
                tok = f"tok-{uid}"
                tokens[tok] = uid
                return self._json(200, {"idToken": tok, "localId": uid, "email": self._body().get("email")})
            m = DOC_RE.match(u.path)
            if not m:
                return self._json(404, {"error": "not found"})
            rest, caller = m.group("rest"), self._caller()
            if rest == ":runQuery":
                q = self._body().get("structuredQuery", {})
                coll = q.get("from", [{}])[0].get("collectionId")
                ff = q.get("where", {}).get("fieldFilter", {})
                want = ff.get("value", {}).get("stringValue") if ff.get("field", {}).get("fieldPath") == owner_field else None
                if not self._can_list(caller, want):
                    return self._deny()
                docs = [{"document": self._doc(coll, i, f)} for i, f in store.get(coll, {}).items()
                        if want is None or f.get(owner_field, {}).get("stringValue") == want]
                return self._json(200, docs or [{"readTime": "now"}])
            coll = rest.strip("/")
            if caller != "owner":
                return self._deny()  # the probe only seeds through the admin bypass
            doc_id = parse_qs(u.query).get("documentId", [f"auto{next(counter)}"])[0]
            fields = self._body().get("fields", {})
            store.setdefault(coll, {})[doc_id] = fields
            return self._json(200, self._doc(coll, doc_id, fields))

        def do_GET(self):
            m = DOC_RE.match(urlparse(self.path).path)
            if not m:
                return self._json(404, {"error": "not found"})
            parts = m.group("rest").strip("/").split("/")
            caller = self._caller()
            if len(parts) == 1:  # list a collection
                if not self._can_list(caller, None):
                    return self._deny()
                return self._json(200, {"documents": [self._doc(parts[0], i, f) for i, f in store.get(parts[0], {}).items()]})
            coll, doc_id = parts[0], parts[1]
            fields = store.get(coll, {}).get(doc_id)
            if fields is None:
                return self._json(404, {"error": {"code": 404, "status": "NOT_FOUND"}})
            if not self._can_get(caller, fields):
                return self._deny()
            return self._json(200, self._doc(coll, doc_id, fields))

        def do_DELETE(self):
            m = DOC_RE.match(urlparse(self.path).path)
            if not m or self._caller() != "owner":
                return self._deny()
            coll, doc_id = m.group("rest").strip("/").split("/")[:2]
            store.get(coll, {}).pop(doc_id, None)
            return self._json(200, {})

    Handler.store = store  # exposed for tests
    return Handler


def serve(port: int = 9199, rules: str = "secure") -> ThreadingHTTPServer:
    handler = make_handler(rules)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.store = handler.store  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9199)
    ap.add_argument("--rules", choices=["secure", "open_to_any_user", "list_leak"], default="open_to_any_user")
    args = ap.parse_args()
    serve(args.port, args.rules)
    print(f"Fake Firebase emulator on 127.0.0.1:{args.port} with rules={args.rules}. Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
