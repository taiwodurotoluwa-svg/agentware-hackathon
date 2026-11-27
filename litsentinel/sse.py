"""Canonical SSE wire-protocol broker (SPEC.md §6.3).

Implements the exact 6 event types:
  snapshot, stage, audit, budget, vault_updated, terminal
with id: <audit_seq> cursor semantics, Last-Event-ID / after_seq replay, and 15s heartbeats.
"""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from litsentinel.security.audit import read_audit_entries

TERMINAL_STATUSES = frozenset({"COMPLETED", "HALTED_BUDGET", "KILLED", "FAILED"})


def format_sse(event: str, data: dict[str, Any], event_id: int | None = None) -> str:
    lines: list[str] = []
    if event_id is not None and event_id >= 0:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append(f"data: {json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True)}")
    return "\n".join(lines) + "\n\n"


class SSEBroker:
    """In-memory pub/sub fan-out for live run SSE streams with reconnect replay."""

    def __init__(self, heartbeat_sec: float = 15.0) -> None:
        self.heartbeat_sec = heartbeat_sec
        self._subscribers: dict[str, list[asyncio.Queue[tuple[str, dict[str, Any], int | None]]]] = (
            defaultdict(list)
        )
        self._snapshots: dict[str, dict[str, Any]] = {}
        self._last_audit_seq: dict[str, int] = defaultdict(lambda: -1)
        self._terminal_payloads: dict[str, dict[str, Any]] = {}

    def init_run_state(
        self,
        run_id: str,
        *,
        run_status: str,
        current_stage: str,
        provider_used: str,
        budget: dict[str, Any],
        counts: dict[str, int],
        last_audit_seq: int = -1,
    ) -> None:
        self._terminal_payloads.pop(run_id, None)
        self._last_audit_seq[run_id] = last_audit_seq
        self._snapshots[run_id] = {
            "run_id": run_id,
            "run_status": run_status,
            "current_stage": current_stage,
            "provider_used": provider_used,
            "budget": budget,
            "counts": counts,
        }

    def update_snapshot(self, run_id: str, **updates: Any) -> None:
        snap = self._snapshots.setdefault(
            run_id,
            {
                "run_id": run_id,
                "run_status": "RUNNING",
                "current_stage": "POLL",
                "provider_used": "deterministic-offline",
                "budget": {},
                "counts": {},
            },
        )
        snap.update(updates)

    def get_snapshot(self, run_id: str, fallback: dict[str, Any] | None = None) -> dict[str, Any]:
        if run_id in self._snapshots:
            return dict(self._snapshots[run_id])
        return dict(fallback or {"run_id": run_id, "run_status": "UNKNOWN", "current_stage": "POLL"})

    def publish(self, run_id: str, event: str, data: dict[str, Any], *, audit_seq: int | None = None) -> None:
        if event == "audit" and audit_seq is not None:
            self._last_audit_seq[run_id] = audit_seq
            cursor_id: int | None = audit_seq
        else:
            last = self._last_audit_seq.get(run_id, -1)
            cursor_id = last if last >= 0 else None

        if event == "stage" and "stage" in data:
            self.update_snapshot(run_id, current_stage=data["stage"])
        elif event == "budget":
            self.update_snapshot(run_id, budget=data)
        elif event == "terminal":
            self.update_snapshot(run_id, run_status=data.get("status", "COMPLETED"))
            self._terminal_payloads[run_id] = data

        dead: list[asyncio.Queue[Any]] = []
        for queue in self._subscribers.get(run_id, []):
            try:
                queue.put_nowait((event, data, cursor_id))
            except asyncio.QueueFull:
                dead.append(queue)
        for q in dead:
            if q in self._subscribers[run_id]:
                self._subscribers[run_id].remove(q)

    async def stream(
        self,
        *,
        run_id: str,
        after_seq: int,
        audit_log_path: Path,
        fallback_snapshot: dict[str, Any],
    ) -> AsyncIterator[str]:
        """Yield snapshot, replay missed audit entries (> after_seq), then stream live events."""
        queue: asyncio.Queue[tuple[str, dict[str, Any], int | None]] = asyncio.Queue(maxsize=512)
        self._subscribers[run_id].append(queue)
        try:
            # 1. Initial snapshot always carries latest stage, budget, and counts
            snap = self.get_snapshot(run_id, fallback=fallback_snapshot)
            last_seq_replayed = after_seq
            yield format_sse("snapshot", snap, event_id=None)

            # 2. Replay persisted audit entries with seq > after_seq
            persisted = read_audit_entries(audit_log_path)
            for entry in persisted:
                seq = int(entry.get("seq", -1))
                if seq > after_seq:
                    yield format_sse("audit", entry, event_id=seq)
                    last_seq_replayed = max(last_seq_replayed, seq)

            # 3. If run already reached terminal state, emit terminal immediately and exit
            if run_id in self._terminal_payloads:
                term = self._terminal_payloads[run_id]
                yield format_sse("terminal", term, event_id=last_seq_replayed if last_seq_replayed >= 0 else None)
                return
            if snap.get("run_status") in TERMINAL_STATUSES:
                yield format_sse(
                    "terminal",
                    {"status": snap["run_status"], "summary": snap, "tombstone": None},
                    event_id=last_seq_replayed if last_seq_replayed >= 0 else None,
                )
                return

            # 4. Stream live events with 15s keepalive heartbeat
            while True:
                try:
                    event, data, cursor_id = await asyncio.wait_for(queue.get(), timeout=self.heartbeat_sec)
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
                    continue

                if event == "audit":
                    seq = int(data.get("seq", -1))
                    if seq <= last_seq_replayed:
                        continue
                    last_seq_replayed = seq
                    yield format_sse("audit", data, event_id=seq)
                else:
                    yield format_sse(event, data, event_id=cursor_id)
                    if event == "terminal":
                        return
        finally:
            if queue in self._subscribers.get(run_id, []):
                self._subscribers[run_id].remove(queue)
