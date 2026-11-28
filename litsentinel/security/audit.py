"""Lock-serialized, cross-platform SHA-256 hash-chained JSONL Audit Trail + AuditRegistry.

Fixes C3 & M8:
- AuditRegistry ensures runner, KillCoordinator, and decide_approval ALWAYS append through
  the exact same AuditChain instance & asyncio.Lock per run_id (zero chain forks!).
- Validates/coerces Pydantic fields BEFORE hashing so on-disk JSON always matches hashed bytes.
- verify_audit_log() handles malformed JSONL gracefully (returns valid=False instead of HTTP 500)
  and verifies consistent run_id + distinct expected vs computed hashes on prev_hash breaks.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from litsentinel.models import AuditEntry, AuditVerifyResponse, BudgetSnapshot, StageName
from litsentinel.security.scrubber import SecretScrubber
from litsentinel.vault.db import utc_now_iso

GENESIS_PREV_HASH = "0" * 64
TERMINAL_EVENT_TYPES = frozenset(
    {
        "RUN_COMPLETED",
        "KILL_SWITCH_EXECUTED",
        "CIRCUIT_BREAKER_TRIPPED",
        "RUN_FAILED",
    }
)


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize deterministically across Windows & Linux (sorted keys, ASCII, compact)."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(entry_without_hash)).hexdigest()


class AuditChain:
    """Append-only SHA-256 hash-chained JSONL writer serialized behind a single asyncio.Lock."""

    def __init__(
        self,
        *,
        run_id: str,
        log_path: Path,
        scrubber: SecretScrubber,
        initial_seq: int = 0,
        initial_prev_hash: str = GENESIS_PREV_HASH,
    ) -> None:
        self.run_id = run_id
        self.log_path = log_path
        self.scrubber = scrubber
        self._lock = asyncio.Lock()
        self._next_seq = initial_seq
        self._prev_hash = initial_prev_hash
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def last_seq(self) -> int:
        return self._next_seq - 1

    @property
    def head_hash(self) -> str:
        return self._prev_hash

    @classmethod
    def open_existing(cls, *, run_id: str, log_path: Path, scrubber: SecretScrubber) -> "AuditChain":
        """Reload (last_seq, last_entry_hash) from an existing JSONL log for unbroken Resume."""
        entries = read_audit_entries(log_path)
        if not entries:
            return cls(run_id=run_id, log_path=log_path, scrubber=scrubber)
        last = entries[-1]
        return cls(
            run_id=run_id,
            log_path=log_path,
            scrubber=scrubber,
            initial_seq=int(last["seq"]) + 1,
            initial_prev_hash=str(last["entry_hash"]),
        )

    async def append(
        self,
        *,
        event_type: str,
        stage: StageName,
        summary: str,
        budget_snapshot: BudgetSnapshot | dict[str, Any],
        tier: int | None = None,
        tool_name: str | None = None,
        artifact_id: str | None = None,
        details: dict[str, Any] | None = None,
        latency_ms: int = 0,
        force_fsync: bool = False,
    ) -> dict[str, Any]:
        async with self._lock:
            snap_dict = (
                budget_snapshot.model_dump()
                if isinstance(budget_snapshot, BudgetSnapshot)
                else BudgetSnapshot(**budget_snapshot).model_dump()
            )
            scrubbed_summary = self.scrubber.scrub_text(summary)
            scrubbed_details = self.scrubber.scrub_obj(details or {})

            # Validate & coerce via Pydantic FIRST (with placeholder hash), THEN hash the coerced dict!
            coerced = AuditEntry(
                seq=self._next_seq,
                ts=utc_now_iso(),
                run_id=self.run_id,
                event_type=event_type,
                stage=stage,
                tier=tier,
                tool_name=tool_name,
                artifact_id=artifact_id,
                summary=scrubbed_summary,
                details=scrubbed_details,
                latency_ms=max(0, int(latency_ms)),
                budget_snapshot=BudgetSnapshot(**snap_dict),
                prev_hash=self._prev_hash,
                entry_hash=GENESIS_PREV_HASH,
            ).model_dump()

            body_for_hash = {k: v for k, v in coerced.items() if k != "entry_hash"}
            entry_hash = compute_entry_hash(body_for_hash)
            coerced["entry_hash"] = entry_hash

            line = canonical_json_bytes(coerced).decode("utf-8") + "\n"
            with open(self.log_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.flush()
                if force_fsync or event_type in TERMINAL_EVENT_TYPES:
                    os.fsync(fh.fileno())

            self._next_seq += 1
            self._prev_hash = entry_hash
            return coerced


class AuditRegistry:
    """Process-wide per-run_id AuditChain registry preventing concurrent dual-instance forks."""

    def __init__(self, scrubber: SecretScrubber) -> None:
        self._scrubber = scrubber
        self._chains: dict[str, AuditChain] = {}
        self._registry_lock = asyncio.Lock()

    async def get_or_open(self, run_id: str, log_path: Path) -> AuditChain:
        async with self._registry_lock:
            existing = self._chains.get(run_id)
            if existing is not None and existing.log_path == log_path:
                return existing
            chain = AuditChain.open_existing(
                run_id=run_id, log_path=log_path, scrubber=self._scrubber
            )
            self._chains[run_id] = chain
            return chain

    def clear(self) -> None:
        self._chains.clear()


def read_audit_entries(log_path: Path) -> list[dict[str, Any]]:
    """Read all valid JSONL audit records from disk."""
    if not log_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    with open(log_path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            stripped = raw_line.strip()
            if not stripped:
                continue
            entries.append(json.loads(stripped))
    return entries


def verify_audit_log(
    log_path: Path,
    *,
    simulate_tamper_seq: int | None = None,
) -> AuditVerifyResponse:
    """Verify SHA-256 hash chain integrity; handles malformed JSONL gracefully + read-only tamper test."""
    if not log_path.exists():
        return AuditVerifyResponse(
            valid=True,
            checked_entries=0,
            head_hash=None,
            simulated=simulate_tamper_seq is not None,
        )

    raw_lines = [ln.strip() for ln in log_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    if not raw_lines:
        return AuditVerifyResponse(
            valid=True,
            checked_entries=0,
            head_hash=None,
            simulated=simulate_tamper_seq is not None,
        )

    entries: list[dict[str, Any]] = []
    for idx, line in enumerate(raw_lines):
        try:
            obj = json.loads(line)
            if not isinstance(obj, dict):
                raise ValueError("Audit line is not a JSON object")
            entries.append(obj)
        except Exception:
            return AuditVerifyResponse(
                valid=False,
                checked_entries=len(raw_lines),
                broken_at_seq=idx,
                expected_hash="valid_json_entry",
                computed_hash="malformed_jsonl_line",
                cascading_invalid_count=len(raw_lines) - idx,
                head_hash=None,
                simulated=simulate_tamper_seq is not None,
            )

    simulated = simulate_tamper_seq is not None
    if simulated:
        # Clone in memory only — NEVER mutate the JSONL file on disk!
        entries = [json.loads(json.dumps(e)) for e in entries]
        target_idx = None
        for idx, item in enumerate(entries):
            if int(item.get("seq", -1)) == simulate_tamper_seq:
                target_idx = idx
                break
        if target_idx is None:
            target_idx = min(max(0, simulate_tamper_seq), len(entries) - 1)
        orig_summary = str(entries[target_idx].get("summary", ""))
        flipped = ("X" if not orig_summary.startswith("X") else "Y") + orig_summary[1:]
        entries[target_idx]["summary"] = flipped

    expected_prev = GENESIS_PREV_HASH
    expected_run_id = str(entries[0].get("run_id", ""))

    for idx, entry in enumerate(entries):
        raw_seq = entry.get("seq")
        if isinstance(raw_seq, bool) or not isinstance(raw_seq, int):
            try:
                if isinstance(raw_seq, bool) or raw_seq is None:
                    raise ValueError("non-int seq")
                seq = int(raw_seq)
            except (TypeError, ValueError):
                return AuditVerifyResponse(
                    valid=False,
                    checked_entries=len(entries),
                    broken_at_seq=idx,
                    expected_hash=f"seq:{idx}",
                    computed_hash=f"invalid_seq:{raw_seq!r}",
                    cascading_invalid_count=len(entries) - idx,
                    head_hash=str(entries[-1].get("entry_hash")),
                    simulated=simulated,
                )
        else:
            seq = raw_seq
        recorded_hash = str(entry.get("entry_hash", ""))
        recorded_prev = str(entry.get("prev_hash", ""))
        entry_run_id = str(entry.get("run_id", ""))

        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        recomputed = compute_entry_hash(body)

        if entry_run_id != expected_run_id:
            return AuditVerifyResponse(
                valid=False,
                checked_entries=len(entries),
                broken_at_seq=seq if seq >= 0 else idx,
                expected_hash=f"run_id:{expected_run_id}",
                computed_hash=f"run_id:{entry_run_id}",
                cascading_invalid_count=len(entries) - idx,
                head_hash=str(entries[-1].get("entry_hash")),
                simulated=simulated,
            )

        if recorded_prev != expected_prev:
            return AuditVerifyResponse(
                valid=False,
                checked_entries=len(entries),
                broken_at_seq=seq if seq >= 0 else idx,
                expected_hash=f"prev_hash:{expected_prev}",
                computed_hash=f"prev_hash:{recorded_prev}",
                cascading_invalid_count=len(entries) - idx,
                head_hash=str(entries[-1].get("entry_hash")),
                simulated=simulated,
            )

        if seq != idx or recomputed != recorded_hash:
            return AuditVerifyResponse(
                valid=False,
                checked_entries=len(entries),
                broken_at_seq=seq if seq >= 0 else idx,
                expected_hash=recorded_hash,
                computed_hash=recomputed,
                cascading_invalid_count=len(entries) - idx,
                head_hash=str(entries[-1].get("entry_hash")),
                simulated=simulated,
            )
        expected_prev = recorded_hash

    return AuditVerifyResponse(
        valid=True,
        checked_entries=len(entries),
        broken_at_seq=None,
        expected_hash=entries[-1].get("entry_hash"),
        computed_hash=entries[-1].get("entry_hash"),
        cascading_invalid_count=0,
        head_hash=str(entries[-1].get("entry_hash")),
        simulated=simulated,
    )
