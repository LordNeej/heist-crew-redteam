"""Run-time context handed to every node (not stored in checkpoints)."""

from __future__ import annotations

from dataclasses import dataclass, field

from langchain_core.language_models.chat_models import BaseChatModel

from .config import Settings
from .scope import ScopedClient


@dataclass
class Crew:
    settings: Settings
    llm: BaseChatModel
    client: ScopedClient
    out_dir: str = "reports"
    quiet: bool = False
    scratch: dict = field(default_factory=dict)  # per-run working data, e.g. IDOR test users
