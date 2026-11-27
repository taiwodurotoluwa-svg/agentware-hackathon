"""Canonical SSE wire-protocol broker (SPEC.md §6.3, hardened for M1 & M5).

Fixes M1 & M5:
- Scrubs EVERY SSE payload via SecretScrubber before publishing.
- Refreshes live snapshot.counts via counts_fn on connect and vault_updated.
- Drains any persisted entries written during initial replay before emitting terminal
  (eliminates dropped RUN_COMPLETED / KILL_SWITCH_EXECUTED audit events).
- Signals slow-subscriber streams to close cleanly on QueueFull so EventSource reconnects via Last-Event-ID.
"""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

from litsentinel.security.audit import read_audit_entries
from litsentinel.security.scrubber import SecretScrubber

TERMINAL_STATUSES = frozenset({"COMPLETED", "HALTED_BUDGET", "KILLED", "FAILED"})
_CLOSE_SENTINEL = ("__close__", {}, None)


def format_sse(event: str, data: dict[str, Any], event_id: int | None = None) -> str:
    lines: list[str] = []
    if event_id is not None and event_id >= 0:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append(f"data: {json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True)}")
    return "\n".join(lines) + "\n\n"


class SSEBroker:
    """In-memory pub/sub fan-out for live run SSE streams with scrub + reconnect replay."""

    def __init__(
        self,
        *,
        scrubber: SecretScrubber | None = None,
        counts_fn: Callable[[], dict[str, int]] | None = None,
        heartbeat_sec: float = 15.0,
    ) -> None:
        self.scrubber = scrubber or SecretScrubber()
        self.counts_fn = counts_fn
        self.heartbeat_sec = heartbeat_sec
        self._subscribers: dict[str, list[asyncio.Queue[tuple[str, dict[str, Any], int | None]]]] = (
            defaultdict(list)
        )
        self._snapshots: dict[str, dict[str, Any]] = {}
        self._last_audit_seq: dict[str, int] = defaultdict(lambda: -1)
        self._terminal_payloads: dict[str, dict[str, Any]] = {}

    def clear(self) -> None:
        """Clear cached run snapshots, cursors, and terminal payloads on sandbox reset (M2)."""
        self._snapshots.clear()
        self._last_audit_seq.clear()
        self._terminal_payloads.clear()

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
        self._snapshots[run_id] = self.scrubber.scrub_obj(
            {
                "run_id": run_id,
                "run_status": run_status,
                "current_stage": current_stage,
                "provider_used": provider_used,
                "budget": budget,
                "counts": counts,
            }
        )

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
        snap.update(self.scrubber.scrub_obj(updates))

    def get_snapshot(self, run_id: str, fallback: dict[str, Any] | None = None) -> dict[str, Any]:
        snap = dict(self._snapshots.get(run_id) or fallback or {"run_id": run_id, "run_status": "UNKNOWN", "current_stage": "POLL"})
        if self.counts_fn is not None:
            try:
                snap["counts"] = self.counts_fn()
            except Exception:
                pass
        return self.scrubber.scrub_obj(snap)

    def publish(self, run_id: str, event: str, data: dict[str, Any], *, audit_seq: int | None = None) -> None:
        clean_data = self.scrubber.scrub_obj(data)

        if event == "audit" and audit_seq is not None:
            self._last_audit_seq[run_id] = audit_seq
            cursor_id: int | None = audit_seq
        else:
            last = self._last_audit_seq.get(run_id, -1)
            cursor_id = last if last >= 0 else None

        if event == "stage" and "stage" in clean_data:
            self.update_snapshot(run_id, current_stage=clean_data["stage"])
        elif event == "budget":
            self.update_snapshot(run_id, budget=clean_data)
        elif event == "vault_updated" and self.counts_fn is not None:
            try:
                self.update_snapshot(run_id, counts=self.counts_fn())
            except Exception:
                pass
        elif event == "terminal":
            self.update_snapshot(run_id, run_status=clean_data.get("status", "COMPLETED"))
            self._terminal_payloads[run_id] = clean_data

        overflowed: list[asyncio.Queue[Any]] = []
        for queue in list(self._subscribers.get(run_id, [])):
            try:
                queue.put_nowait((event, clean_data, cursor_id))
            except asyncio.QueueFull:
                overflowed.append(queue)

        # Drain slow subscribers immediately and push ONLY _CLOSE_SENTINEL so EventSource
        # reconnects cleanly via Last-Event-ID with ZERO gapped delivery (M4!)
        for q in overflowed:
            if q in self._subscribers.get(run_id, []):
                self._subscribers[run_id].remove(q)
            try:
                while not q.empty():
                    q.get_nowait()
                q.put_nowait(_CLOSE_SENTINEL)
            except Exception:
                pass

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
            # 1. Initial snapshot always carries latest stage, budget, and live counts
            snap = self.get_snapshot(run_id, fallback=fallback_snapshot)
            last_seq_replayed = after_seq
            yield format_sse("snapshot", snap, event_id=None)

            # 2. Replay persisted audit entries with seq > after_seq
            for entry in read_audit_entries(audit_log_path):
                seq = int(entry.get("seq", -1))
                if seq > after_seq:
                    yield format_sse("audit", self.scrubber.scrub_obj(entry), event_id=seq)
                    last_seq_replayed = max(last_seq_replayed, seq)

            # 3. If run became terminal before/during replay, re-check disk for any final audit
            #    records written during replay before emitting terminal! (M5)
            if run_id in self._terminal_payloads or snap.get("run_status") in TERMINAL_STATUSES:
                for entry in read_audit_entries(audit_log_path):
                    seq = int(entry.get("seq", -1))
                    if seq > last_seq_replayed:
                        yield format_sse("audit", self.scrubber.scrub_obj(entry), event_id=seq)
                        last_seq_replayed = seq

                term = self._terminal_payloads.get(run_id) or {
                    "status": snap["run_status"],
                    "summary": snap,
                    "tombstone": None,
                }
                yield format_sse("terminal", term, event_id=last_seq_replayed if last_seq_replayed >= 0 else None)
                return

            # 4. Stream live events with 15s keepalive heartbeat
            while True:
                try:
                    event, data, cursor_id = await asyncio.wait_for(queue.get(), timeout=self.heartbeat_sec)
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
                    continue

                if event == "__close__":
                    return

                if event == "audit":
                    seq = int(data.get("seq", -1))
                    if seq <= last_seq_replayed:
                        continue
                    last_seq_replayed = seq
                    yield format_sse("audit", data, event_id=seq)
                else:
                    if event == "terminal":
                        # Drain any final audit entry persisted just before terminal
                        for entry in read_audit_entries(audit_log_path):
                            seq = int(entry.get("seq", -1))
                            if seq > last_seq_replayed:
                                yield format_sse("audit", self.scrubber.scrub_obj(entry), event_id=seq)
                                last_seq_replayed = seq
                        yield format_sse(
                            "terminal",
                            data,
                            event_id=last_seq_replayed if last_seq_replayed >= 0 else cursor_id,
                        )
                        return
                    yield format_sse(event, data, event_id=cursor_id)
        finally:
            subs = self._subscribers.get(run_id)
            if subs is not None:
                if queue in subs:
                    subs.remove(queue)
                if not subs:
                    self._subscribers.pop(run_id, None)
