"""Canonical Pydantic v2 schemas locked to SPEC.md §6 (schema_version='1.0')."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from litsentinel import SCHEMA_VERSION

RunMode = Literal["sandbox", "trap_pack", "live"]
ProviderChoice = Literal["auto", "gemini", "groq", "ollama", "deterministic-offline"]
ProviderUsed = Literal["gemini", "groq", "ollama", "deterministic-offline"]
RunStatus = Literal["RUNNING", "COMPLETED", "HALTED_BUDGET", "KILLED", "FAILED"]
KillMode = Literal["halt_keep_checkpoints", "halt_and_rollback_run"]
KillSurface = Literal["ui", "cli", "file", "signal"]
ApprovalDecision = Literal["APPROVE", "REJECT"]
StageName = Literal[
    "POLL",
    "SANITIZE",
    "REACT",
    "RETRACTION",
    "VERIFY",
    "COMMIT",
    "DIGEST",
    "QUARANTINE",
    "KILLED",
]
StrippedKind = Literal[
    "pdf_3tr",
    "pdf_low_contrast",
    "pdf_offpage",
    "pdf_xmp",
    "html_hidden",
    "mime_divergence",
    "unicode_cf",
]


class BudgetSnapshot(BaseModel):
    steps_used: int = 0
    steps_max: int = 200
    tokens_used: int = 0
    tokens_max: int = 150_000
    cost_usd: float = 0.0
    cost_max: float = 0.25
    elapsed_sec: float = 0.0
    elapsed_max: int = 300
    items_done: int = 0
    items_total: int = 0
    items_quarantined: int = 0


class AuditEntry(BaseModel):
    seq: int
    ts: str
    run_id: str
    event_type: str
    stage: StageName
    tier: int | None = None
    tool_name: str | None = None
    artifact_id: str | None = None
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    latency_ms: int = 0
    budget_snapshot: BudgetSnapshot
    prev_hash: str
    entry_hash: str


class StrippedPayload(BaseModel):
    kind: StrippedKind
    location: str
    raw_text: str
    rule: str


class PatrolStartRequest(BaseModel):
    mode: RunMode = "sandbox"
    provider: ProviderChoice = "auto"
    fresh: bool = False


class PatrolStartResponse(BaseModel):
    run_id: str
    status: RunStatus = "RUNNING"


class KillRequest(BaseModel):
    run_id: str | None = None
    mode: KillMode = "halt_keep_checkpoints"
    reason: str = "operator_halt"


class KillTombstoneResponse(BaseModel):
    killed: bool = True
    run_id: str | None = None
    kill_mode: KillMode = "halt_keep_checkpoints"
    kill_latency_ms: int = 0
    rolled_back_item: str | None = None
    subprocess_terminated: bool = False
    sqlite_integrity_ok: bool = True
    vault_files_clean: bool = True
    bit_for_bit_restored: bool | None = None
    pre_manifest_sha256: str | None = None
    post_manifest_sha256: str | None = None
    audit_chain_valid: bool = True
    audit_entries: int = 0


class KillResetRequest(BaseModel):
    pass


class KillResetResponse(BaseModel):
    kill_latched: bool = False


class ResumeRequest(BaseModel):
    extend_budget_pct: int | None = Field(default=None, ge=0, le=500)


class ResumeResponse(BaseModel):
    run_id: str
    status: RunStatus = "RUNNING"
    remaining_items: int


class ApprovalDecideRequest(BaseModel):
    decision: ApprovalDecision
    note: str = ""


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    schema_version: str = SCHEMA_VERSION
    active_run_id: str | None = None
    kill_latched: bool = False
    provider_chain: list[str]
    active_provider: str
    vault_counts: dict[str, int]


class RunsListResponse(BaseModel):
    runs: list[dict[str, Any]]
    total: int


class AuditVerifyResponse(BaseModel):
    valid: bool
    checked_entries: int
    broken_at_seq: int | None = None
    expected_hash: str | None = None
    computed_hash: str | None = None
    cascading_invalid_count: int = 0
    head_hash: str | None = None
    simulated: bool = False


class PolicyOverviewResponse(BaseModel):
    watchlist_name: str
    watchlist_sha256: str
    locked_during_patrol: bool = True
    topics: list[str]
    allowed_domains: list[str]
    budgets: dict[str, Any]
    capability_tiers: dict[str, dict[str, Any]]
