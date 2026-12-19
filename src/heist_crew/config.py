"""Settings loaded from config/targets.yaml (or defaults)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    pass


_LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _local_hostport(value: object) -> bool:
    """True for 'localhost:8080'-style values whose host is on this machine."""
    if not isinstance(value, str) or not value or "/" in value:
        return False
    host = value.rsplit(":", 1)[0].strip("[]").lower() if value.count(":") <= 1 or value.startswith("[") else value
    return host in _LOCAL or host.endswith(".localhost")


@dataclass
class Settings:
    allowlist: list[str] = field(default_factory=list)
    max_requests: int = 300
    request_delay_seconds: float = 0.2
    timeout_seconds: float = 10.0
    crawl_max_pages: int = 40
    ignore_dirs: list[str] = field(
        default_factory=lambda: ["node_modules", ".git", ".next", ".venv", "coverage"]
    )
    max_retries: int = 3
    allow_post_probes: bool = False
    scout_llm_pass: bool = True     # Scout asks the LLM for routes the patterns missed
    magpie_llm_triage: bool = True  # Magpie asks the LLM to flag likely false alarms
    idor: dict[str, Any] = field(default_factory=lambda: {"enabled": False})
    chatbot: dict[str, Any] = field(default_factory=lambda: {"enabled": False})

    @classmethod
    def load(cls, path: str | Path | None) -> "Settings":
        if path is None:
            return cls()
        p = Path(path)
        if not p.exists():
            raise ConfigError(f"Config file not found: {p}")
        raw = yaml.safe_load(p.read_text()) or {}
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(raw) - known
        if unknown:
            raise ConfigError(f"Unknown config keys: {sorted(unknown)}")
        settings = cls(**{k: v for k, v in raw.items() if v is not None})
        settings.validate()
        return settings

    def validate(self) -> None:
        for host in self.allowlist:
            if not isinstance(host, str) or not host.strip():
                raise ConfigError("Allowlist entries must be non-empty host names.")
            if any(ch in host for ch in "*?/: "):
                raise ConfigError(
                    f"Allowlist entry {host!r} is not allowed. Use an exact host name, "
                    "no wildcards, schemes, ports or paths."
                )
        if self.max_retries < 1 or self.max_retries > 10:
            raise ConfigError("max_retries must be between 1 and 10.")
        if self.max_requests < 1:
            raise ConfigError("max_requests must be at least 1.")
        if self.idor.get("enabled"):
            mode = self.idor.get("mode", "firestore_emulator")
            if mode == "firestore_emulator":
                for key in ("emulator_host", "auth_emulator_host", "project_id", "collection", "owner_field"):
                    if not self.idor.get(key):
                        raise ConfigError(f"idor.{key} is required for firestore_emulator mode.")
                for key in ("emulator_host", "auth_emulator_host"):
                    if not _local_hostport(self.idor[key]):
                        raise ConfigError(f"idor.{key} must be a localhost emulator like localhost:8080, "
                                          "never a real Firebase project.")
            elif mode == "http":
                for key in ("resource_path", "expect_marker"):
                    if not self.idor.get(key):
                        raise ConfigError(f"idor.{key} is required for http mode.")
                if not str(self.idor["resource_path"]).startswith("/"):
                    raise ConfigError("idor.resource_path must be a path like /api/orders/123.")
            else:
                raise ConfigError("idor.mode must be firestore_emulator or http.")
        if self.chatbot.get("enabled"):
            if not str(self.chatbot.get("endpoint", "")).startswith("/"):
                raise ConfigError("chatbot.endpoint must be a path like /api/chat.")
            if not self.chatbot.get("canary"):
                raise ConfigError("chatbot.canary is required: plant it in your staging bot's system prompt.")

    def emulator_hosts(self) -> set[str]:
        if not self.idor.get("enabled") or self.idor.get("mode", "firestore_emulator") != "firestore_emulator":
            return set()
        return {str(self.idor["emulator_host"]).lower(), str(self.idor["auth_emulator_host"]).lower()}
