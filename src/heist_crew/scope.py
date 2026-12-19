"""The scope guard. Every byte the crew sends goes through ScopedClient.

Rules:
- Only http/https.
- Host must be localhost-family or an EXACT entry in the allowlist.
- Checked on every request, not just at startup.
- Redirects are never followed automatically (a redirect to another host would
  otherwise escape scope). Rook records the Location header instead.
- Hard request budget and a delay between requests.
- GET/HEAD only, unless allow_post_probes is on AND the host is localhost.
"""

from __future__ import annotations

import time
from urllib.parse import urljoin, urlparse

import httpx

from .config import Settings

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
SAFE_METHODS = {"GET", "HEAD"}


class OutOfScopeError(PermissionError):
    pass


def is_local(host: str) -> bool:
    host = host.lower().rstrip(".").strip("[]")
    return host in LOCAL_HOSTS or host.endswith(".localhost")


def host_allowed(host: str | None, allowlist: list[str]) -> bool:
    if not host:
        return False
    h = host.lower().rstrip(".").strip("[]")
    return is_local(h) or h in {a.lower().rstrip(".") for a in allowlist}


def check_url(url: str, settings: Settings) -> None:
    """Raise OutOfScopeError unless the URL is fair game."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise OutOfScopeError(f"Refusing non-http(s) URL: {url}")
    if not host_allowed(parsed.hostname, settings.allowlist):
        raise OutOfScopeError(
            f"Refusing {parsed.hostname!r}: not localhost and not in your allowlist. "
            "Add it to config/targets.yaml only if it is a staging copy of a site you own."
        )


class ScopedClient:
    def __init__(self, settings: Settings, base_url: str | None):
        self.settings = settings
        self.base_url = base_url
        self.requests_made = 0
        self._last = 0.0
        if base_url:
            check_url(base_url, settings)
        self._client = httpx.Client(
            follow_redirects=False,
            timeout=settings.timeout_seconds,
            headers={"User-Agent": "heist-crew/0.1 (self-owned red team; staging only)"},
        )

    def set_target(self, url: str | None) -> None:
        """Point a client that started with no target at one (LangGraph Studio passes it as input).

        The URL goes through check_url first. Once a target is set it can't be swapped for
        another one mid-run: a new case needs a new run.
        """
        if not url:
            return
        check_url(url, self.settings)
        if self.base_url is None:
            self.base_url = url
        elif self.base_url.rstrip("/") != url.rstrip("/"):
            raise OutOfScopeError(
                f"This crew is already on {self.base_url}; start a new run (new thread) for {url}."
            )

    def url(self, path_or_url: str) -> str:
        if urlparse(path_or_url).scheme in ("http", "https"):
            return path_or_url  # absolute: still checked against scope in request()
        if self.base_url is None:
            raise OutOfScopeError("No target_url configured; network probes are disabled.")
        return urljoin(self.base_url, path_or_url)

    def request(self, method: str, path_or_url: str, **kwargs) -> httpx.Response:
        method = method.upper()
        url = self.url(path_or_url)
        check_url(url, self.settings)
        if method not in SAFE_METHODS:
            host = urlparse(url).hostname or ""
            if not (self.settings.allow_post_probes and is_local(host)):
                raise OutOfScopeError(
                    f"{method} blocked: set allow_post_probes: true and target localhost to allow it."
                )
        if self.requests_made >= self.settings.max_requests:
            raise OutOfScopeError(f"Request budget of {self.settings.max_requests} used up.")
        wait = self.settings.request_delay_seconds - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self.requests_made += 1
        self._last = time.monotonic()
        return self._client.request(method, url, **kwargs)

    def local_service(self, method: str, url: str, **kwargs) -> httpx.Response:
        """Talk to a local emulator declared in config (Firebase Auth/Firestore emulators).

        Allows POST/PATCH/DELETE, but only to a host:port that is on this machine AND listed in
        config. Budget and delay still apply. Never reaches a real Firebase project.
        """
        parsed = urlparse(url)
        hostport = (parsed.netloc or "").lower()
        if parsed.scheme != "http" or not is_local(parsed.hostname or "") or hostport not in self.settings.emulator_hosts():
            raise OutOfScopeError(f"Refusing {url}: not a localhost emulator declared in config.")
        if method.upper() not in {"GET", "POST", "PATCH", "DELETE"}:
            raise OutOfScopeError(f"{method} not allowed for emulators.")
        if self.requests_made >= self.settings.max_requests:
            raise OutOfScopeError(f"Request budget of {self.settings.max_requests} used up.")
        wait = self.settings.request_delay_seconds - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self.requests_made += 1
        self._last = time.monotonic()
        return self._client.request(method.upper(), url, **kwargs)

    def get(self, path_or_url: str, **kwargs) -> httpx.Response:
        return self.request("GET", path_or_url, **kwargs)

    def close(self) -> None:
        self._client.close()
