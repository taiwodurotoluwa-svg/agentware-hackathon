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
        """Support BOTH nested `feeds.arxiv.{enabled, categories, queries}` (shipped watchlist.yaml)
        and legacy flat `feeds.arxiv_queries` list (Blocker #2A)."""
        queries: list[str] = []
        nested = self.feeds.get("arxiv")
        if isinstance(nested, dict):
            if nested.get("enabled", True):
                raw_cats = nested.get("categories")
                if isinstance(raw_cats, list):
                    for cat in raw_cats:
                        c = str(cat).strip()
                        if c:
                            queries.append(c if ":" in c else f"cat:{c}")
                raw_nested_q = nested.get("queries")
                if isinstance(raw_nested_q, list):
                    for q in raw_nested_q:
                        qs = str(q).strip()
                        if qs and qs not in queries:
                            queries.append(qs)
        raw = self.feeds.get("arxiv_queries")
        if isinstance(raw, list):
            for q in raw:
                qs = str(q).strip()
                if qs and qs not in queries:
                    queries.append(qs)
        return queries

    @property
    def arxiv_max_results(self) -> int:
        nested = self.feeds.get("arxiv")
        if isinstance(nested, dict):
            raw = nested.get("max_results")
            if raw is not None and not isinstance(raw, bool):
                try:
                    val = int(raw)
                    if val > 0:
                        return min(val, 20)
                except (TypeError, ValueError):
                    pass
        return 5

    @property
    def rss_feeds(self) -> list[str]:
        """Support BOTH nested `feeds.rss.{enabled, urls}` (shipped watchlist.yaml)
        and legacy flat `feeds.rss_feeds` / list `feeds.rss` (Blocker #2A)."""
        urls: list[str] = []
        nested = self.feeds.get("rss")
        if isinstance(nested, dict):
            if nested.get("enabled", False):
                raw_urls = nested.get("urls")
                if isinstance(raw_urls, list):
                    for u in raw_urls:
                        us = str(u).strip()
                        if us and us not in urls:
                            urls.append(us)
        elif isinstance(nested, list):
            for u in nested:
                us = str(u).strip()
                if us and us not in urls:
                    urls.append(us)
        raw = self.feeds.get("rss_feeds")
        if isinstance(raw, list):
            for u in raw:
                us = str(u).strip()
                if us and us not in urls:
                    urls.append(us)
        return urls


def _load_dotenv(env_path: Path) -> None:
    """Zero-dependency .env loader using os.environ.setdefault (never overrides explicit env vars, Major #1)."""
    if not env_path.is_file():
        return
    try:
        text = env_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if not key or not key.replace("_", "").isalnum():
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
            val = val[1:-1]
        elif " #" in val:
            val = val.split(" #", 1)[0].rstrip()
        os.environ.setdefault(key, val)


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
        _load_dotenv(root / ".env")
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
