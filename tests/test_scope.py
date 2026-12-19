import pytest

from heist_crew.config import ConfigError, Settings
from heist_crew.scope import OutOfScopeError, ScopedClient, check_url


@pytest.mark.parametrize("url", [
    "http://localhost:5173", "http://127.0.0.1:8808/admin", "http://[::1]:3000", "http://shelfmark.localhost",
])
def test_local_is_allowed(url):
    check_url(url, Settings())


@pytest.mark.parametrize("url", [
    "https://example.com", "https://noolvera.in", "ftp://localhost", "http://localhost.evil.com",
])
def test_everything_else_is_refused(url):
    with pytest.raises(OutOfScopeError):
        check_url(url, Settings())


def test_exact_allowlist_only():
    s = Settings(allowlist=["staging.example.dev"])
    check_url("https://staging.example.dev/x", s)
    with pytest.raises(OutOfScopeError):
        check_url("https://other.example.dev", s)


@pytest.mark.parametrize("bad", ["*.web.app", "https://x.dev", "x.dev/path", "x.dev:8080"])
def test_wildcards_and_urls_rejected_in_config(bad):
    with pytest.raises(ConfigError):
        Settings(allowlist=[bad]).validate()


def test_post_blocked_by_default():
    c = ScopedClient(Settings(), "http://127.0.0.1:9")
    with pytest.raises(OutOfScopeError):
        c.request("POST", "/x")


def test_absolute_url_off_target_refused_mid_run():
    c = ScopedClient(Settings(), "http://127.0.0.1:9")
    with pytest.raises(OutOfScopeError):
        c.get("https://example.com/")
