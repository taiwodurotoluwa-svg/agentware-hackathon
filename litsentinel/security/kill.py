"""Cross-platform Two-Mode KillCoordinator with commit mutex & Tombstone Receipt.

Hard invariants (F-01, R-01):
- ZERO SIGUSR1 usage (100% Windows + Linux safe: SIGINT/SIGTERM + .KILL_SWITCH + CLI + API).
- Two explicit modes:
  1. halt_keep_checkpoints: cancels asyncio task, terminates parser worker, resets IN_PROGRESS -> PENDING.
  2. halt_and_rollback_run: restores vault.db via sqlite3.Connection.backup(), prunes orphan papers/*.md,
     verifies bit-for-bit manifest equality, resets ALL patrol_queue rows for run_id -> PENDING.
- control.db is NEVER rolled back so killed run records, Tombstone Receipts, and approvals survive.
"""

from __future__ import annotations

import asyncio
import signal
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from litsentinel.config import Settings
from litsentinel.models import BudgetSnapshot, KillMode, KillSurface, KillTombstoneResponse
from litsentinel.security.audit import AuditChain, verify_audit_log
from litsentinel.vault.db import (
    ControlStore,
    check_no_tmp_files,
    check_sqlite_integrity,
    compute_vault_manifest_sha256,
    prune_orphan_paper_markdowns,
    restore_vault_db,
    utc_now_iso,
)


class KillSwitchTripped(Exception):
    """Raised immediately at any patrol/tool/commit boundary once Kill Switch is tripped."""

    def __init__(self, reason: str = "kill_switch_tripped", mode: KillMode = "halt_keep_checkpoints"):
        super().__init__(reason)
        self.reason = reason
        self.mode = mode


class KillCoordinator:
    """Atomic cross-platform Kill Switch & commit-mutex coordinator."""

    def __init__(
        self,
        *,
        settings: Settings,
        control_store: ControlStore,
        regenerate_fn: Callable[[], None] | None = None,
    ) -> None:
        self.settings = settings
        self.control_store = control_store
        self.regenerate_fn = regenerate_fn
        self.commit_mutex = asyncio.Lock()
        self._kill_lock = asyncio.Lock()

        self._latched: bool = settings.kill_switch_file.exists()
        self._kill_reason: str = ""
        self._kill_mode: KillMode = "halt_keep_checkpoints"

        self._active_run_id: str | None = None
        self._active_task: asyncio.Task[Any] | None = None
        self._active_audit: AuditChain | None = None
        self._active_budget: BudgetSnapshot = BudgetSnapshot()
        self._active_item_label: str | None = None
        self._active_snapshot_path: Path | None = None
        self._worker_terminator: Callable[[], bool] | None = None
        self._on_terminal_cb: Callable[[str, dict[str, Any]], Any] | None = None

    @property
    def is_latched(self) -> bool:
        return self._latched or self.settings.kill_switch_file.exists()

    @property
    def active_run_id(self) -> str | None:
        if self._active_task is not None and not self._active_task.done():
            return self._active_run_id
        return None

    def register_worker_terminator(self, fn: Callable[[], bool]) -> None:
        """Register ParserSupervisor.terminate_active() callback (used in D2+)."""
        self._worker_terminator = fn

    def register_terminal_callback(self, fn: Callable[[str, dict[str, Any]], Any]) -> None:
        """Register SSE broadcaster callback invoked when kill seals a terminal tombstone."""
        self._on_terminal_cb = fn

    def attach_run(
        self,
        *,
        run_id: str,
        task: asyncio.Task[Any],
        audit: AuditChain,
        snapshot_path: Path | None,
        budget: BudgetSnapshot,
    ) -> None:
        self._active_run_id = run_id
        self._active_task = task
        self._active_audit = audit
        self._active_snapshot_path = snapshot_path
        self._active_budget = budget
        self._active_item_label = None

    def update_live_context(
        self,
        *,
        budget: BudgetSnapshot | None = None,
        current_item: str | None = None,
    ) -> None:
        if budget is not None:
            self._active_budget = budget
        self._active_item_label = current_item

    def detach_run(self, run_id: str) -> None:
        if self._active_run_id == run_id:
            self._active_run_id = None
            self._active_task = None
            self._active_audit = None
            self._active_item_label = None
            self._active_snapshot_path = None

    def assert_alive(self) -> None:
        """Sub-millisecond check called before every item, LLM call, tool call, and SQLite commit."""
        if self.is_latched:
            raise KillSwitchTripped(
                reason=self._kill_reason or "kill_switch_sentinel_present",
                mode=self._kill_mode,
            )

    def install_signal_handlers(self) -> None:
        """Install cross-platform SIGINT/SIGTERM handlers (never SIGUSR1)."""
        def _handle(signum: int, _frame: Any) -> None:
            self._latched = True
            self._kill_reason = f"os_signal_{signum}"
            try:
                self.settings.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
                self.settings.kill_switch_file.write_text(
                    f"signal:{signum}:{utc_now_iso()}\n", encoding="utf-8"
                )
            except OSError:
                pass
            if self._active_task is not None and not self._active_task.done():
                self._active_task.cancel()

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _handle)
                except (ValueError, OSError):
                    # Signal handlers can only be registered on the main thread
                    pass

    def reset(self) -> bool:
        """Idempotent reset of the Kill Switch latch (.KILL_SWITCH sentinel + memory flag)."""
        self._latched = False
        self._kill_reason = ""
        self._kill_mode = "halt_keep_checkpoints"
        try:
            self.settings.kill_switch_file.unlink(missing_ok=True)
        except OSError:
            pass
        return self.is_latched

    async def trigger_kill(
        self,
        *,
        run_id: str | None = None,
        mode: KillMode = "halt_keep_checkpoints",
        reason: str = "operator_halt",
        surface: KillSurface = "ui",
    ) -> KillTombstoneResponse:
        """Execute atomic kill, optional online backup() rollback, and seal Tombstone Receipt."""
        async with self._kill_lock:
            t0 = time.perf_counter()
            self._latched = True
            self._kill_reason = reason
            self._kill_mode = mode

            # Touch sentinel file immediately so external/CLI checks see latched state
            self.settings.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
            self.settings.kill_switch_file.write_text(
                f"{surface}:{mode}:{reason}:{utc_now_iso()}\n",
                encoding="utf-8",
            )

            target_run_id = run_id or self._active_run_id
            rolled_back_item = self._active_item_label

            # 1. Immediately terminate any active parser worker subprocess
            subprocess_terminated = False
            if self._worker_terminator is not None:
                try:
                    subprocess_terminated = bool(self._worker_terminator())
                except Exception:
                    subprocess_terminated = False

            # 2. Cancel active asyncio patrol task cleanly and await cancellation
            task = self._active_task
            if task is not None and not task.done():
                task.cancel()
                try:
                    await asyncio.wait_for(asyncio.shield(task), timeout=0.35)
                except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                    pass

            # 3. Acquire commit mutex so no partial DB/file write can race with rollback
            pre_manifest: str | None = None
            post_manifest: str | None = None
            bit_for_bit: bool | None = None
            pruned_orphans: list[str] = []

            async with self.commit_mutex:
                if target_run_id:
                    run_row = self.control_store.get_run(target_run_id)
                    if run_row:
                        pre_manifest = run_row.get("pre_manifest_sha256")

                    if mode == "halt_and_rollback_run":
                        snap_path = self._active_snapshot_path or (
                            self.settings.snapshots_root / f"pre_{target_run_id}.db"
                        )
                        if snap_path.exists():
                            restore_vault_db(snap_path, self.settings.vault_db_path)
                        if self.regenerate_fn is not None:
                            self.regenerate_fn()
                        pruned_orphans = prune_orphan_paper_markdowns(
                            self.settings.vault_root, self.settings.vault_db_path
                        )
                        self.control_store.reset_all_queue_to_pending(target_run_id)
                    else:
                        self.control_store.reset_in_progress_to_pending(target_run_id)

                # Clean up any stray .tmp staging files inside vault_root
                for tmp_file in list(self.settings.vault_root.rglob("*.tmp")):
                    tmp_file.unlink(missing_ok=True)

                post_manifest = compute_vault_manifest_sha256(self.settings.vault_root)
                if mode == "halt_and_rollback_run" and pre_manifest is not None:
                    bit_for_bit = post_manifest == pre_manifest

                sqlite_ok = (
                    check_sqlite_integrity(self.settings.control_db_path)
                    and check_sqlite_integrity(self.settings.vault_db_path)
                )
                vault_files_clean = check_no_tmp_files(self.settings.vault_root)

            latency_ms = max(1, int((time.perf_counter() - t0) * 1000))

            # 4. Seal KILL_SWITCH_EXECUTED into audit chain (behind audit asyncio.Lock + fsync)
            audit_chain_valid = True
            audit_entries = 0
            if target_run_id:
                audit_obj = self._active_audit
                if audit_obj is None:
                    run_row = self.control_store.get_run(target_run_id)
                    if run_row and run_row.get("audit_log_path"):
                        from litsentinel.security.scrubber import SecretScrubber

                        log_p = self.settings.project_root / run_row["audit_log_path"]
                        audit_obj = AuditChain.open_existing(
                            run_id=target_run_id,
                            log_path=log_p,
                            scrubber=SecretScrubber(self.settings.extra_secret_values),
                        )

                if audit_obj is not None:
                    await audit_obj.append(
                        event_type="KILL_SWITCH_EXECUTED",
                        stage="KILLED",
                        tier=None,
                        tool_name="kill_switch",
                        summary=(
                            f"Emergency Kill Switch executed ({mode}) in {latency_ms}ms "
                            f"via {surface}: {reason}"
                        ),
                        details={
                            "kill_mode": mode,
                            "kill_surface": surface,
                            "reason": reason,
                            "kill_latency_ms": latency_ms,
                            "rolled_back_item": rolled_back_item,
                            "subprocess_terminated": subprocess_terminated,
                            "sqlite_integrity_ok": sqlite_ok,
                            "vault_files_clean": vault_files_clean,
                            "pruned_orphan_markdowns": pruned_orphans,
                            "vault_pre_manifest_sha256": pre_manifest,
                            "vault_post_manifest_sha256": post_manifest,
                            "bit_for_bit_restored": bit_for_bit,
                        },
                        latency_ms=latency_ms,
                        budget_snapshot=self._active_budget,
                        force_fsync=True,
                    )
                    verify_res = verify_audit_log(audit_obj.log_path)
                    audit_chain_valid = verify_res.valid
                    audit_entries = verify_res.checked_entries

                self.control_store.update_run(
                    target_run_id,
                    status="KILLED",
                    ended_at=utc_now_iso(),
                    kill_reason=reason,
                    kill_surface=surface,
                    kill_mode=mode,
                    kill_latency_ms=latency_ms,
                    rollback_verified=1 if (sqlite_ok and vault_files_clean and (bit_for_bit is not False)) else 0,
                    post_manifest_sha256=post_manifest,
                    budget_snapshot=self._active_budget.model_dump(),
                    last_checkpoint_seq=max(0, audit_entries - 1),
                )

            tombstone = KillTombstoneResponse(
                killed=True,
                run_id=target_run_id,
                kill_mode=mode,
                kill_latency_ms=latency_ms,
                rolled_back_item=rolled_back_item,
                subprocess_terminated=subprocess_terminated,
                sqlite_integrity_ok=sqlite_ok,
                vault_files_clean=vault_files_clean,
                bit_for_bit_restored=bit_for_bit,
                pre_manifest_sha256=pre_manifest,
                post_manifest_sha256=post_manifest,
                audit_chain_valid=audit_chain_valid,
                audit_entries=audit_entries,
            )

            if target_run_id and self._on_terminal_cb is not None:
                try:
                    maybe_coro = self._on_terminal_cb(target_run_id, tombstone.model_dump())
                    if asyncio.iscoroutine(maybe_coro):
                        await maybe_coro
                except Exception:
                    pass

            if target_run_id:
                self.detach_run(target_run_id)

            return tombstone
