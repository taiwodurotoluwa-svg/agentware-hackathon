"""Runtime configuration, path roots, and immutable watchlist loading."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_BUDGETS: dict[str, Any] = {
    "max_items_per_patrol": 25,
    "max_steps_per_item": 8,
    "max_total_llm_calls": 60,
    "max_total_tokens": 150_000,
    "max_estimated_cost_usd": 0.25,
    "max_patrol_duration_sec": 300,
    "max_consecutive_tool_errors": 3,
}

DEFAULT_ALLOWED_DOMAINS: tuple[str, ...] = (
    "export.arxiv.org",
    "arxiv.org",
    "api.crossref.org",
    "api.openalex.org",
)


@dataclass
class WatchlistConfig:
    watchlist_name: str
    topics: list[str]
    feeds: dict[str, Any]
    allowed_domains: list[str]
    budgets: dict[str, Any]
    sha256: str
    path: Path

    @property
    def arxiv_queries(self) -> list[str]:
        raw = self.feeds.get("arxiv_queries")
        return [str(q) for q in raw] if isinstance(raw, list) else []

    @property
    def rss_feeds(self) -> list[str]:
        raw = self.feeds.get("rss_feeds") or self.feeds.get("rss")
        return [str(u) for u in raw] if isinstance(raw, list) else []


@dataclass
class Settings:
    project_root: Path
    vault_root: Path
    inbox_root: Path
    trap_pack_root: Path
    audit_root: Path
    quarantine_root: Path
    frontend_root: Path
    watchlist_path: Path
    retraction_index_path: Path
    live_inbox_root: Path | None = None
    live_server_mode: bool = False
    extra_secret_values: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.live_inbox_root is None:
            self.live_inbox_root = (self.project_root / "inbox").resolve()

    @property
    def sandbox_inbox_root(self) -> Path:
        return self.inbox_root

    @property
    def live_feed_cache_root(self) -> Path:
        return self.vault_root / "_live_feed_cache"

    @property
    def control_db_path(self) -> Path:
        return self.vault_root / "control.db"

    @property
    def vault_db_path(self) -> Path:
        return self.vault_root / "vault.db"

    @property
    def snapshots_root(self) -> Path:
        return self.vault_root / "snapshots"

    @property
    def kill_switch_file(self) -> Path:
        return self.vault_root / ".KILL_SWITCH"

    @property
    def papers_dir(self) -> Path:
        return self.vault_root / "papers"

    @property
    def digest_dir(self) -> Path:
        return self.vault_root / "digest"

    @property
    def outbox_approved_dir(self) -> Path:
        return self.vault_root / "outbox_approved"

    @property
    def archive_deleted_dir(self) -> Path:
        return self.vault_root / "archive_deleted"

    def ensure_dirs(self) -> None:
        assert self.live_inbox_root is not None
        for directory in (
            self.vault_root,
            self.snapshots_root,
            self.papers_dir,
            self.digest_dir,
            self.outbox_approved_dir,
            self.archive_deleted_dir,
            self.inbox_root,
            self.live_inbox_root,
            self.audit_root,
            self.quarantine_root,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_root(
        cls,
        project_root: Path | None = None,
        *,
        vault_root: Path | None = None,
        inbox_root: Path | None = None,
        live_inbox_root: Path | None = None,
        audit_root: Path | None = None,
        quarantine_root: Path | None = None,
        live_server_mode: bool = False,
    ) -> "Settings":
        root = (project_root or Path.cwd()).resolve()
        env_live = os.getenv("LITSENTINEL_LIVE_SERVER", "").strip().lower() in {"1", "true", "yes"}
        return cls(
            project_root=root,
            vault_root=(vault_root or root / "vault").resolve(),
            inbox_root=(inbox_root or root / "sandbox_inbox").resolve(),
            live_inbox_root=(live_inbox_root or root / "inbox").resolve(),
            trap_pack_root=(root / "trap_pack").resolve(),
            audit_root=(audit_root or root / "audit").resolve(),
            quarantine_root=(quarantine_root or root / "quarantine").resolve(),
            frontend_root=(root / "frontend").resolve(),
            watchlist_path=(root / "watchlist.yaml").resolve(),
            retraction_index_path=(root / "data" / "retraction_index.db").resolve(),
            live_server_mode=live_server_mode or env_live,
        )


def load_watchlist(path: Path) -> WatchlistConfig:
    """Load watchlist.yaml and return its normalized SHA-256 digest."""
    if path.exists():
        raw_bytes = path.read_bytes()
        parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
        data = parsed if isinstance(parsed, dict) else {}
    else:
        data = {}
        raw_bytes = b""

    normalized_bytes = raw_bytes.replace(b"\r\n", b"\n")
    digest = hashlib.sha256(normalized_bytes).hexdigest()

    merged_budgets = dict(DEFAULT_BUDGETS)
    if isinstance(data.get("budgets"), dict):
        for k, v in data["budgets"].items():
            if v is None or isinstance(v, bool):
                continue
            default_v = DEFAULT_BUDGETS.get(k)
            try:
                if isinstance(default_v, float):
                    num = float(v)
                    if num > 0:
                        merged_budgets[k] = num
                elif isinstance(default_v, int):
                    num_i = int(v)
                    if num_i > 0:
                        merged_budgets[k] = num_i
                else:
                    merged_budgets[k] = v
            except (TypeError, ValueError):
                continue

    if "allowed_domains" in data and isinstance(data["allowed_domains"], list):
        domains = [str(d).strip() for d in data["allowed_domains"] if str(d).strip()]
    else:
        domains = list(DEFAULT_ALLOWED_DOMAINS)
    topics = list(data.get("topics") or ["autonomous AI agents"])
    feeds = dict(data.get("feeds") or {})
    name = str(data.get("watchlist_name") or "LitSentinel Watchlist")

    return WatchlistConfig(
        watchlist_name=name,
        topics=topics,
        feeds=feeds,
        allowed_domains=domains,
        budgets=merged_budgets,
        sha256=digest,
        path=path,
    )


def detect_provider_chain() -> tuple[list[str], str]:
    """Return configured LLM provider order and active default provider."""
    chain: list[str] = []
    if os.getenv("GEMINI_API_KEY", "").strip():
        chain.append("gemini")
    if os.getenv("GROQ_API_KEY", "").strip():
        chain.append("groq")
    if os.getenv("OLLAMA_BASE_URL", "").strip():
        chain.append("ollama")
    chain.append("deterministic-offline")
    return chain, chain[0]


def to_posix_rel(path: Path, base: Path) -> str:
    """Return canonical POSIX '/' relative path for cross-platform hashing."""
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.as_posix()
