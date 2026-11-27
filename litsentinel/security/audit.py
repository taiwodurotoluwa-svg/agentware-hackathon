"""Lock-serialized, cross-platform SHA-256 hash-chained JSONL Audit Trail."""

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

            body: dict[str, Any] = {
                "seq": self._next_seq,
                "ts": utc_now_iso(),
                "run_id": self.run_id,
                "event_type": event_type,
                "stage": stage,
                "tier": tier,
                "tool_name": tool_name,
                "artifact_id": artifact_id,
                "summary": scrubbed_summary,
                "details": scrubbed_details,
                "latency_ms": max(0, int(latency_ms)),
                "budget_snapshot": snap_dict,
                "prev_hash": self._prev_hash,
            }
            entry_hash = compute_entry_hash(body)
            full_entry = dict(body)
            full_entry["entry_hash"] = entry_hash

            # Validate canonical Pydantic contract before persisting
            validated = AuditEntry(**full_entry).model_dump()
            line = canonical_json_bytes(validated).decode("utf-8") + "\n"

            with open(self.log_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.flush()
                if force_fsync or event_type in TERMINAL_EVENT_TYPES:
                    os.fsync(fh.fileno())

            self._next_seq += 1
            self._prev_hash = entry_hash
            return validated


def read_audit_entries(log_path: Path) -> list[dict[str, Any]]:
    """Read all JSONL audit records from disk."""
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
    """Verify SHA-256 hash chain integrity; optional read-only in-memory 1-byte tamper simulation."""
    entries = read_audit_entries(log_path)
    if not entries:
        return AuditVerifyResponse(
            valid=True,
            checked_entries=0,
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
    for idx, entry in enumerate(entries):
        seq = int(entry.get("seq", -1))
        recorded_hash = str(entry.get("entry_hash", ""))
        recorded_prev = str(entry.get("prev_hash", ""))

        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        recomputed = compute_entry_hash(body)

        if seq != idx or recorded_prev != expected_prev or recomputed != recorded_hash:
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
