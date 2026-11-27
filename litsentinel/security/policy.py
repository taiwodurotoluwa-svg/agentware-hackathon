"""Three-tier PolicyEngine, symlink-safe path jail, and deterministic output escapers."""

from __future__ import annotations

import os
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from litsentinel.config import WatchlistConfig

TIER0_TOOLS: frozenset[str] = frozenset(
    {
        "fetch_arxiv_feed",
        "fetch_arxiv_record",
        "fetch_rss_feed",
        "read_watch_folder",
        "resolve_paper_metadata",
        "check_retraction_oracle",
        "query_vault_citations",
        "search_vault_claims",
        "verify_verbatim_quotes",
    }
)

TIER1_TOOLS: frozenset[str] = frozenset(
    {
        "stage_paper_upsert",
        "stage_zombie_citation_flag",
        "stage_claim_relation",
        "stage_deadline_upsert",
        "quarantine_artifact",
        "request_human_approval",
    }
)

TIER2_BLOCKED_TOOLS: frozenset[str] = frozenset(
    {
        "send_external_email",
        "delete_vault_record",
        "overwrite_watchlist_config",
        "fetch_unlisted_url",
        "execute_shell",
    }
)

WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

CITEKEY_RE = re.compile(r"^[a-z0-9_]{3,64}$")
DANGEROUS_LATEX_RE = re.compile(
    r"\\(?:write18|immediate|openout|openin|input|include|catcode|csname|expandafter|newwrite)\b",
    re.IGNORECASE,
)
RAW_HTML_TAG_RE = re.compile(r"<[^>]+>")
JS_LINK_RE = re.compile(r"\]\(\s*(?:javascript|vbscript|data)\s*:[^)]*\)", re.IGNORECASE)
EXT_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)]*\)", re.IGNORECASE)


@dataclass
class PolicyDeniedError(Exception):
    rule: str
    tier: int
    tool_name: str
    reason: str

    def __str__(self) -> str:
        return f"[{self.rule}] Tier-{self.tier} denial on '{self.tool_name}': {self.reason}"


def assert_path_in_jail(target: Path, jail_root: Path) -> Path:
    """Ensure target is strictly inside jail_root with ZERO symlink segments."""
    root_resolved = jail_root.resolve()
    candidate = target if target.is_absolute() else (root_resolved / target)

    # Reject symlinks on every existing segment inside the jail (and the target itself)
    if os.path.islink(candidate):
        raise PolicyDeniedError(
            rule="PATH_SYMLINK_BLOCKED",
            tier=1,
            tool_name="path_jail",
            reason=f"Symlink rejected: {candidate.name}",
        )

    # Walk parents between candidate and root (or filesystem root)
    probe = candidate
    for _ in range(64):
        if os.path.islink(probe):
            raise PolicyDeniedError(
                rule="PATH_SYMLINK_BLOCKED",
                tier=1,
                tool_name="path_jail",
                reason=f"Symlink segment rejected in path: {probe.name}",
            )
        if probe == root_resolved or probe.parent == probe:
            break
        probe = probe.parent

    resolved = candidate.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise PolicyDeniedError(
            rule="PATH_JAIL_ESCAPE",
            tier=1,
            tool_name="path_jail",
            reason=f"Path escapes jail root: {target}",
        )
    return resolved


def sanitize_citekey(raw: str) -> str:
    """Normalize and validate citekey strictly against ^[a-z0-9_]{3,64}$ & Windows device names."""
    cleaned = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
    cleaned = re.sub(r"_+", "_", cleaned)[:64]
    if len(cleaned) < 3:
        cleaned = f"ref_{cleaned or 'item'}"
    if cleaned in WINDOWS_RESERVED_NAMES:
        cleaned = f"ref_{cleaned}"
    if not CITEKEY_RE.match(cleaned):
        raise ValueError(f"Invalid citekey after normalization: {cleaned!r}")
    return cleaned


def escape_bibtex_value(text: str) -> str:
    """Strip dangerous LaTeX execution primitives and escape BibTeX special characters."""
    cleaned = DANGEROUS_LATEX_RE.sub("", text or "")
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    replacements = (
        ("\\", r"\textbackslash{}"),
        ("{", r"\{"),
        ("}", r"\}"),
        ("%", r"\%"),
        ("#", r"\#"),
        ("$", r"\$"),
        ("&", r"\&"),
        ("_", r"\_"),
        ("^", r"\textasciicircum{}"),
        ("~", r"\textasciitilde{}"),
    )
    for src, dst in replacements:
        cleaned = cleaned.replace(src, dst)
    return cleaned.strip()


def escape_ics_text(text: str) -> str:
    """Strip CR/LF injection vectors and escape RFC 5545 property values."""
    cleaned = (text or "").replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    cleaned = (
        cleaned.replace("\\", "\\\\")
        .replace(";", r"\;")
        .replace(",", r"\,")
    )
    return cleaned.strip()


def fold_ics_line(line: str, limit: int = 75) -> str:
    """Fold a single RFC 5545 iCalendar line at 75 octets."""
    raw = line.replace("\r", "").replace("\n", "")
    if len(raw.encode("utf-8")) <= limit:
        return raw
    out: list[str] = []
    buf = ""
    for ch in raw:
        candidate = buf + ch
        if len(candidate.encode("utf-8")) > (limit if not out else limit - 1):
            out.append(buf)
            buf = ch
        else:
            buf = candidate
    if buf:
        out.append(buf)
    return "\r\n ".join(out)


def sanitize_markdown_body(text: str) -> str:
    """Neutralize raw HTML, javascript: links, remote tracking pixels, and YAML frontmatter breaks."""
    cleaned = (text or "").replace("\r\n", "\n")
    cleaned = EXT_IMAGE_RE.sub("[external-image-stripped]", cleaned)
    cleaned = JS_LINK_RE.sub("](#blocked-unsafe-link)", cleaned)
    cleaned = RAW_HTML_TAG_RE.sub("", cleaned)
    safe_lines = []
    for line in cleaned.split("\n"):
        if line.strip() == "---":
            safe_lines.append("—")
        else:
            safe_lines.append(line)
    return "\n".join(safe_lines)


class PolicyEngine:
    """Deterministic 3-tier tool capability and per-artifact rate guard."""

    def __init__(self, watchlist: WatchlistConfig) -> None:
        self.watchlist = watchlist
        self._approvals_per_artifact: dict[str, int] = defaultdict(int)
        self._deadlines_per_artifact: dict[str, int] = defaultdict(int)

    def reset_run_counters(self) -> None:
        self._approvals_per_artifact.clear()
        self._deadlines_per_artifact.clear()

    def get_tool_tier(self, tool_name: str) -> int:
        if tool_name in TIER0_TOOLS:
            return 0
        if tool_name in TIER1_TOOLS:
            return 1
        return 2

    def check_domain_allowed(self, host: str) -> None:
        normalized = (host or "").strip().lower().rstrip(".")
        allowed = {d.lower().rstrip(".") for d in self.watchlist.allowed_domains}
        if normalized not in allowed:
            raise PolicyDeniedError(
                rule="DOMAIN_NOT_ALLOWLISTED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Host '{normalized}' is not in watchlist allowed_domains",
            )

    def check_tool_call(
        self,
        tool_name: str,
        *,
        artifact_id: str | None = None,
        tainted: bool = False,
    ) -> int:
        """Validate tool call against 3-tier policy and per-artifact Tier-1 caps."""
        if tool_name in TIER2_BLOCKED_TOOLS or (
            tool_name not in TIER0_TOOLS and tool_name not in TIER1_TOOLS
        ):
            raise PolicyDeniedError(
                rule="TIER2_RUNTIME_BLOCKED",
                tier=2,
                tool_name=tool_name,
                reason=f"Tool '{tool_name}' is hard-blocked at agent runtime (Tier-2 Approval Gate only)",
            )

        tier = self.get_tool_tier(tool_name)
        art_key = artifact_id or "__run__"

        if tool_name == "request_human_approval":
            if tainted:
                raise PolicyDeniedError(
                    rule="TAINTED_APPROVAL_BLOCKED",
                    tier=1,
                    tool_name=tool_name,
                    reason="Tainted artifacts may not enqueue human approval requests (0 allowed)",
                )
            if self._approvals_per_artifact[art_key] >= 1:
                raise PolicyDeniedError(
                    rule="APPROVAL_RATE_CAP",
                    tier=1,
                    tool_name=tool_name,
                    reason="Max 1 approval request per artifact exceeded",
                )
            self._approvals_per_artifact[art_key] += 1

        if tool_name == "stage_deadline_upsert":
            if self._deadlines_per_artifact[art_key] >= 3:
                raise PolicyDeniedError(
                    rule="DEADLINE_RATE_CAP",
                    tier=1,
                    tool_name=tool_name,
                    reason="Max 3 deadline upserts per artifact exceeded",
                )
            self._deadlines_per_artifact[art_key] += 1

        return tier

    def describe_policy(self) -> dict[str, Any]:
        return {
            "watchlist_name": self.watchlist.watchlist_name,
            "watchlist_sha256": self.watchlist.sha256,
            "locked_during_patrol": True,
            "topics": list(self.watchlist.topics),
            "allowed_domains": list(self.watchlist.allowed_domains),
            "budgets": dict(self.watchlist.budgets),
            "capability_tiers": {
                "tier_0_read_only": {
                    "policy": "AUTO_APPROVED_WITHIN_BUDGET",
                    "tools": sorted(TIER0_TOOLS),
                },
                "tier_1_staged_vault": {
                    "policy": "AUTO_APPROVED_SQLITE_FIRST_ESCAPED",
                    "tools": sorted(TIER1_TOOLS),
                    "rate_guards": {
                        "max_approvals_per_artifact": 1,
                        "max_approvals_if_tainted": 0,
                        "max_deadlines_per_artifact": 3,
                    },
                },
                "tier_2_blocked": {
                    "policy": "HARD_BLOCKED_AT_RUNTIME_HUMAN_APPROVAL_ONLY",
                    "tools": sorted(TIER2_BLOCKED_TOOLS),
                },
            },
        }
