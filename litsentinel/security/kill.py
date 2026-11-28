"""Cross-platform Two-Mode KillCoordinator with commit mutex, external kill sealing & Tombstone Receipt.

Hard invariants (F-01, R-01, C2, C3, C7, M4):
- ZERO SIGUSR1 usage (100% Windows + Linux safe: SIGINT/SIGTERM + .KILL_SWITCH + CLI + API).
- External kills (.KILL_SWITCH file touched directly or OS signal) invoke finalize_external_kill()
  so runs NEVER strand in RUNNING without Tombstone, audit seal, queue reset, or SSE terminal.
- Rejects killing unknown (404), already-COMPLETED/FAILED (409), or mismatched active run_ids (409).
- Shares AuditRegistry so concurrent kill/approval appends NEVER fork the SHA-256 chain.
- On halt_and_rollback_run: resets items_done/items_quarantined to 0 and marks pending approvals
  SUPERSEDED_ROLLBACK so resuming a rolled-back run never double-counts or collides.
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
from litsentinel.security.audit import AuditChain, AuditRegistry, verify_audit_log
from litsentinel.security.scrubber import SecretScrubber
from litsentinel.vault.db import (
    ControlStore,
    check_no_tmp_files,
    check_sqlite_integrity,
    compute_vault_manifest_sha256,
    prune_orphan_paper_markdowns,
    prune_orphan_quarantine_files,
    restore_vault_db,
    utc_now_iso,
)


class KillSwitchTripped(Exception):
    """Raised immediately at any patrol/tool/commit boundary once Kill Switch is tripped."""

    def __init__(
        self,
        reason: str = "kill_switch_tripped",
        mode: KillMode = "halt_keep_checkpoints",
        surface: KillSurface = "file",
    ):
        super().__init__(reason)
        self.reason = reason
        self.mode = mode
        self.surface = surface


class KillTargetNotFoundError(Exception):
    pass


class KillTargetConflictError(Exception):
    pass


class KillCoordinator:
    """Atomic cross-platform Kill Switch & commit-mutex coordinator."""

    def __init__(
        self,
        *,
        settings: Settings,
        control_store: ControlStore,
        audit_registry: AuditRegistry,
        scrubber: SecretScrubber | None = None,
        regenerate_fn: Callable[[], None] | None = None,
    ) -> None:
        self.settings = settings
        self.control_store = control_store
        self.audit_registry = audit_registry
        self.scrubber = scrubber or SecretScrubber()
        self.regenerate_fn = regenerate_fn
        self.commit_mutex = asyncio.Lock()
        self._kill_lock = asyncio.Lock()

        self._latched: bool = settings.kill_switch_file.exists()
        self._kill_in_progress: bool = False
        self._kill_reason: str = ""
        self._kill_mode: KillMode = "halt_keep_checkpoints"
        self._kill_surface: KillSurface = "file"
        self._prev_signal_handlers: dict[int, Any] = {}

        self._active_run_id: str | None = None
        self._active_task: asyncio.Task[Any] | None = None
        self._active_audit: AuditChain | None = None
        self._active_budget: BudgetSnapshot = BudgetSnapshot()
        self._active_llm_calls_used: int = 0
        self._active_item_label: str | None = None
        self._active_snapshot_path: Path | None = None
        self._worker_terminator: Callable[[], bool] | None = None
        self._on_terminal_cb: Callable[[str, dict[str, Any]], Any] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._sentinel_watcher_task: asyncio.Task[None] | None = None

    @property
    def is_latched(self) -> bool:
        return self._latched or self.settings.kill_switch_file.exists()

    @property
    def is_killing(self) -> bool:
        return self._kill_in_progress

    @property
    def active_run_id(self) -> str | None:
        if self._active_task is not None and not self._active_task.done():
            return self._active_run_id
        return None

    def register_worker_terminator(self, fn: Callable[[], bool]) -> None:
        self._worker_terminator = fn

    def register_terminal_callback(self, fn: Callable[[str, dict[str, Any]], Any]) -> None:
        self._on_terminal_cb = fn

    def _parse_kill_sentinel(self) -> tuple[KillSurface, KillMode, str]:
        """Parse optional `surface:mode:reason:...` payload inside vault/.KILL_SWITCH."""
        surface: KillSurface = "file"
        mode: KillMode = "halt_keep_checkpoints"
        reason = "kill_switch_sentinel_file"
        try:
            raw = self.settings.kill_switch_file.read_text(encoding="utf-8", errors="replace")[:256].strip()
        except OSError:
            return surface, mode, reason
        if not raw:
            return surface, mode, reason
        first_line = raw.splitlines()[0].strip()
        parts = first_line.split(":", 3)
        if len(parts) >= 2 and parts[0] in {"ui", "cli", "signal", "file"}:
            surface = parts[0]  # type: ignore[assignment]
            if parts[1] == "halt_and_rollback_run":
                mode = "halt_and_rollback_run"
            elif parts[1] == "halt_keep_checkpoints":
                mode = "halt_keep_checkpoints"
            if len(parts) >= 3 and parts[2].strip():
                reason = self.scrubber.scrub_text(parts[2].strip())[:160]
            return surface, mode, reason
        if "halt_and_rollback_run" in first_line:
            mode = "halt_and_rollback_run"
        return surface, mode, reason

    async def _watch_sentinel_file(self, run_id: str) -> None:
        """25ms background sentinel watcher so direct .KILL_SWITCH touches interrupt slow PDF/LLM calls (<500ms, Blocker #5)."""
        try:
            while (
                self._active_run_id == run_id
                and self._active_task is not None
                and not self._active_task.done()
            ):
                if not self._kill_in_progress and not self._latched and self.settings.kill_switch_file.exists():
                    surface, mode, reason = self._parse_kill_sentinel()
                    self._latched = True
                    self._kill_surface = surface
                    self._kill_mode = mode
                    self._kill_reason = reason
                    self._terminate_worker_safe()
                    task = self._active_task
                    if task is not None and not task.done():
                        task.cancel()
                    return
                await asyncio.sleep(0.025)
        except asyncio.CancelledError:
            return

    def attach_run(
        self,
        *,
        run_id: str,
        task: asyncio.Task[Any],
        audit: AuditChain,
        snapshot_path: Path | None,
        budget: BudgetSnapshot,
        llm_calls_used: int = 0,
    ) -> None:
        if self._sentinel_watcher_task is not None and not self._sentinel_watcher_task.done():
            self._sentinel_watcher_task.cancel()
        self._active_run_id = run_id
        self._active_task = task
        self._active_audit = audit
        self._active_snapshot_path = snapshot_path
        self._active_budget = budget
        self._active_llm_calls_used = llm_calls_used
        self._active_item_label = None
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
            self._sentinel_watcher_task = loop.create_task(self._watch_sentinel_file(run_id))
        except RuntimeError:
            self._sentinel_watcher_task = None

    def update_live_context(
        self,
        *,
        budget: BudgetSnapshot | None = None,
        current_item: str | None = None,
        llm_calls_used: int | None = None,
    ) -> None:
        if budget is not None:
            self._active_budget = budget
        if llm_calls_used is not None:
            self._active_llm_calls_used = llm_calls_used
        self._active_item_label = current_item

    def _clear_active_state(self, run_id: str | None) -> None:
        """Unconditionally clear live run tracking state once patrol or kill finalization completes."""
        if run_id is not None and self._active_run_id != run_id:
            return
        watcher = self._sentinel_watcher_task
        self._sentinel_watcher_task = None
        if watcher is not None and not watcher.done():
            try:
                if watcher is not asyncio.current_task():
                    watcher.cancel()
            except RuntimeError:
                watcher.cancel()
        self._active_run_id = None
        self._active_task = None
        self._active_audit = None
        self._active_budget = BudgetSnapshot()
        self._active_llm_calls_used = 0
        self._active_item_label = None
        self._active_snapshot_path = None

    def detach_run(self, run_id: str) -> None:
        """Detach active run on normal completion; preserve live context while kill finalization owns it (Blocker-3!)."""
        if self._kill_in_progress:
            return
        self._clear_active_state(run_id)

    def assert_alive(self) -> None:
        """Sub-millisecond check called before every item, LLM call, tool call, and SQLite commit."""
        if self._latched:
            raise KillSwitchTripped(
                reason=self._kill_reason or "kill_switch_latched",
                mode=self._kill_mode,
                surface=self._kill_surface,
            )
        if self.settings.kill_switch_file.exists():
            surface, file_mode, reason = self._parse_kill_sentinel()
            self._latched = True
            self._kill_surface = surface
            self._kill_reason = reason
            self._kill_mode = file_mode
            raise KillSwitchTripped(
                reason=reason,
                mode=file_mode,
                surface=surface,
            )

    def install_signal_handlers(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Install cross-platform SIGINT/SIGTERM handlers chained to Uvicorn's existing handlers (H1)."""
        if loop is not None:
            self._loop = loop

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is None or sig in self._prev_signal_handlers:
                continue
            try:
                prev_handler = signal.getsignal(sig)
            except (ValueError, OSError):
                continue

            def _make_handler(previous: Any, expected_sig: int) -> Any:
                def _handle(signum: int, frame: Any) -> None:
                    # ONLY latch .KILL_SWITCH and cancel when a patrol is actually RUNNING (H1 & Major #7!)
                    active = self._active_task
                    if active is not None and not active.done():
                        self._latched = True
                        self._kill_mode = "halt_keep_checkpoints"
                        self._kill_surface = "signal"
                        self._kill_reason = f"os_signal_{signum}"
                        try:
                            self.settings.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
                            self.settings.kill_switch_file.write_text(
                                f"signal:halt_keep_checkpoints:os_signal_{signum}:{utc_now_iso()}\n",
                                encoding="utf-8",
                            )
                        except OSError:
                            pass
                        if self._loop is not None and not self._loop.is_closed():
                            self._loop.call_soon_threadsafe(self._terminate_worker_safe)
                            self._loop.call_soon_threadsafe(active.cancel)

                    # Always chain cleanly to previous (e.g. Uvicorn) handler so Ctrl+C / SIGTERM exits!
                    if callable(previous):
                        previous(signum, frame)
                    elif previous == signal.SIG_DFL and expected_sig == getattr(signal, "SIGINT", 2):
                        signal.default_int_handler(signum, frame)

                return _handle

            try:
                signal.signal(sig, _make_handler(prev_handler, sig))
                self._prev_signal_handlers[sig] = prev_handler
            except (ValueError, OSError):
                pass

    def restore_signal_handlers(self) -> None:
        """Restore original OS signal handlers on server shutdown."""
        for sig, prev in list(self._prev_signal_handlers.items()):
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError):
                pass
        self._prev_signal_handlers.clear()

    async def wait_active_task_done(self, timeout: float = 1.0) -> None:
        """Wait briefly during lifespan shutdown so an external signal kill finishes sealing cleanly."""
        task = self._active_task
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass

    def reset(self) -> bool:
        """Idempotent reset of the Kill Switch latch (.KILL_SWITCH sentinel + memory flag)."""
        self._latched = False
        self._kill_reason = ""
        self._kill_mode = "halt_keep_checkpoints"
        self._kill_surface = "file"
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
        """Execute atomic kill from API/CLI, optional backup() rollback, and seal Tombstone Receipt."""
        async with self._kill_lock:
            # Validate explicit run_id BEFORE mutating any state (C7)
            active_id = self.active_run_id
            if run_id is not None:
                run_row = self.control_store.get_run(run_id)
                if not run_row:
                    raise KillTargetNotFoundError(f"Run '{run_id}' not found")
                if active_id is not None and run_id != active_id:
                    raise KillTargetConflictError(
                        f"Cannot kill '{run_id}' while different run '{active_id}' is active"
                    )
                if run_row["status"] != "RUNNING":
                    raise KillTargetConflictError(
                        f"Run '{run_id}' has status '{run_row['status']}' (not RUNNING) and cannot be killed/rolled back"
                    )
                target_run_id: str | None = run_id
            else:
                target_run_id = active_id

            t0 = time.perf_counter()
            was_already_latched = self.is_latched
            safe_reason = self.scrubber.scrub_text(reason)
            self._kill_in_progress = True
            self._latched = True
            self._kill_reason = safe_reason
            self._kill_mode = mode
            self._kill_surface = surface

            try:
                self.settings.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
                self.settings.kill_switch_file.write_text(
                    f"{surface}:{mode}:{safe_reason}:{utc_now_iso()}\n",
                    encoding="utf-8",
                )

                # Cancel active asyncio patrol task cleanly (only when targeting active run)
                task = self._active_task if (target_run_id and target_run_id == active_id) else None
                subprocess_terminated = self._terminate_worker_safe()
                if task is not None and not task.done():
                    task.cancel()
                    try:
                        await asyncio.wait_for(asyncio.shield(task), timeout=0.35)
                    except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                        pass

                return await self._finalize_locked(
                    target_run_id=target_run_id,
                    mode=mode,
                    reason=safe_reason,
                    surface=surface,
                    t0=t0,
                    subprocess_terminated=subprocess_terminated,
                    revert_latch_on_conflict=not was_already_latched,
                    explicit_run_id=(run_id is not None),
                )
            finally:
                if target_run_id:
                    self._clear_active_state(target_run_id)
                elif active_id and (self._active_task is None or self._active_task.done()):
                    self._clear_active_state(active_id)
                self._kill_in_progress = False

    async def finalize_external_kill(
        self,
        *,
        run_id: str,
        surface: KillSurface = "file",
        reason: str = "kill_switch_sentinel_file",
        mode: KillMode = "halt_keep_checkpoints",
    ) -> KillTombstoneResponse | None:
        """Seal Tombstone, audit entry, queue reset, and SSE terminal when killed via file/signal (C2).

        Avoids 350ms priority-inversion deadlock with trigger_kill(): if trigger_kill() already owns
        _kill_lock and set _kill_in_progress, bail out immediately so trigger_kill()'s wait_for(task)
        completes in ~1ms instead of timing out! (Blocker #1)
        """
        while self._kill_lock.locked():
            if self._kill_in_progress:
                return None
            await asyncio.sleep(0.005)
        async with self._kill_lock:
            if self._kill_in_progress:
                return None
            run_row = self.control_store.get_run(run_id)
            if run_row and run_row["status"] in {"KILLED", "COMPLETED", "FAILED", "HALTED_BUDGET"}:
                return None
            t0 = time.perf_counter()
            self._kill_in_progress = True
            self._latched = True
            self._kill_reason = reason
            self._kill_mode = mode
            self._kill_surface = surface
            try:
                subprocess_terminated = self._terminate_worker_safe()
                return await self._finalize_locked(
                    target_run_id=run_id,
                    mode=mode,
                    reason=reason,
                    surface=surface,
                    t0=t0,
                    subprocess_terminated=subprocess_terminated,
                    explicit_run_id=True,
                )
            finally:
                self._clear_active_state(run_id)
                self._kill_in_progress = False

    def _terminate_worker_safe(self) -> bool:
        if self._worker_terminator is None:
            return False
        try:
            return bool(self._worker_terminator())
        except Exception:
            return False

    async def _finalize_locked(
        self,
        *,
        target_run_id: str | None,
        mode: KillMode,
        reason: str,
        surface: KillSurface,
        t0: float,
        subprocess_terminated: bool,
        revert_latch_on_conflict: bool = False,
        explicit_run_id: bool = True,
    ) -> KillTombstoneResponse:
        safe_reason = self.scrubber.scrub_text(reason)
        rolled_back_item = (
            self.scrubber.scrub_text(self._active_item_label) if self._active_item_label else None
        )
        pre_manifest: str | None = None
        post_manifest: str | None = None
        bit_for_bit: bool | None = None
        snapshot_restored: bool = False
        pruned_orphans: list[str] = []
        pruned_quarantine: list[str] = []
        target_budget = self._active_budget
        target_llm_calls_used = self._active_llm_calls_used
        if target_run_id and target_run_id != self._active_run_id:
            existing_row = self.control_store.get_run(target_run_id)
            if existing_row:
                target_llm_calls_used = int(existing_row.get("llm_calls_used", 0))
                if isinstance(existing_row.get("budget_snapshot"), dict) and existing_row["budget_snapshot"]:
                    target_budget = BudgetSnapshot(**existing_row["budget_snapshot"])

        async with self.commit_mutex:
            if target_run_id:
                run_row = self.control_store.get_run(target_run_id)
                # Re-check terminal status INSIDE commit_mutex to eliminate RUN_COMPLETED TOCTOU (H2 & Major #3!)
                if run_row and run_row["status"] in {"COMPLETED", "FAILED", "HALTED_BUDGET"}:
                    if explicit_run_id:
                        if revert_latch_on_conflict:
                            self.reset()
                        raise KillTargetConflictError(
                            f"Run '{target_run_id}' already finished ({run_row['status']}) before kill could execute"
                        )
                    # Global Emergency Stop (run_id=None): keep Kill Switch LATCHED and return global tombstone!
                    target_run_id = None
                    rolled_back_item = None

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
                        snapshot_restored = True
                    if self.regenerate_fn is not None:
                        self.regenerate_fn()
                    pruned_orphans = prune_orphan_paper_markdowns(
                        self.settings.vault_root, self.settings.vault_db_path
                    )
                    pruned_quarantine = prune_orphan_quarantine_files(
                        self.settings.quarantine_root, self.settings.vault_db_path
                    )
                    self.control_store.reset_all_queue_to_pending(target_run_id)
                    self.control_store.supersede_pending_approvals(target_run_id)
                    # Reset item counters so resuming a rolled-back run does not double-count (M4)
                    target_budget.items_done = 0
                    target_budget.items_quarantined = 0
                else:
                    self.control_store.reset_in_progress_to_pending(target_run_id)

            for tmp_file in list(self.settings.vault_root.rglob("*.tmp")):
                tmp_file.unlink(missing_ok=True)

            post_manifest = compute_vault_manifest_sha256(self.settings.vault_root)
            if target_run_id and mode == "halt_and_rollback_run":
                # Blocker #2: NEVER report bit_for_bit_restored=True if pre-run snapshot was missing!
                bit_for_bit = bool(
                    snapshot_restored and pre_manifest is not None and post_manifest == pre_manifest
                )

            sqlite_ok = (
                check_sqlite_integrity(self.settings.control_db_path)
                and check_sqlite_integrity(self.settings.vault_db_path)
            )
            vault_files_clean = check_no_tmp_files(self.settings.vault_root)

        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))

        audit_chain_valid = True
        audit_entries = 0
        if target_run_id:
            run_row = self.control_store.get_run(target_run_id)
            audit_obj = self._active_audit
            if audit_obj is None and run_row and run_row.get("audit_log_path"):
                log_p = self.settings.project_root / run_row["audit_log_path"]
                audit_obj = await self.audit_registry.get_or_open(target_run_id, log_p)

            if audit_obj is not None:
                await audit_obj.append(
                    event_type="KILL_SWITCH_EXECUTED",
                    stage="KILLED",
                    tier=None,
                    tool_name="kill_switch",
                    summary=(
                        f"Emergency Kill Switch executed ({mode}) in {latency_ms}ms "
                        f"via {surface}: {safe_reason}"
                    ),
                    details={
                        "kill_mode": mode,
                        "kill_surface": surface,
                        "reason": safe_reason,
                        "kill_latency_ms": latency_ms,
                        "rolled_back_item": rolled_back_item,
                        "subprocess_terminated": subprocess_terminated,
                        "sqlite_integrity_ok": sqlite_ok,
                        "vault_files_clean": vault_files_clean,
                        "pruned_orphan_markdowns": pruned_orphans,
                        "pruned_orphan_quarantine": pruned_quarantine,
                        "vault_pre_manifest_sha256": pre_manifest,
                        "vault_post_manifest_sha256": post_manifest,
                        "bit_for_bit_restored": bit_for_bit,
                    },
                    latency_ms=latency_ms,
                    budget_snapshot=target_budget,
                    force_fsync=True,
                )
                verify_res = verify_audit_log(audit_obj.log_path)
                audit_chain_valid = verify_res.valid
                audit_entries = verify_res.checked_entries

            rollback_ok = (
                sqlite_ok
                and vault_files_clean
                and (bool(bit_for_bit) if mode == "halt_and_rollback_run" else True)
            )
            self.control_store.update_run(
                target_run_id,
                status="KILLED",
                ended_at=utc_now_iso(),
                items_processed=target_budget.items_done,
                items_quarantined=target_budget.items_quarantined,
                steps_used=target_budget.steps_used,
                llm_calls_used=target_llm_calls_used,
                tokens_used=target_budget.tokens_used,
                cost_usd=target_budget.cost_usd,
                kill_reason=safe_reason,
                kill_surface=surface,
                kill_mode=mode,
                kill_latency_ms=latency_ms,
                rollback_verified=1 if rollback_ok else 0,
                post_manifest_sha256=post_manifest,
                budget_snapshot=target_budget.model_dump(),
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
            self._clear_active_state(target_run_id)

        return tombstone
