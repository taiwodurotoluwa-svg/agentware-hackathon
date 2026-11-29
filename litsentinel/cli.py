"""Full Typer + Rich CLI for LitSentinel (SPEC.md §8.2, docs/duro.md D4 — Pass-2 Audit-Hardened).

Commands:
- `python -m litsentinel demo [--sandbox/--live] [--fresh] [--no-serve]` (`--sandbox` is default!)
- `python -m litsentinel patrol [--mode sandbox|trap_pack|live] [--provider auto|...] [--fresh]`
- `python -m litsentinel kill [--rollback] [--run-id ...] [--reason ...]`
- `python -m litsentinel resume <run_id> [--extend-budget-pct 50] [--reset-kill]`
- `python -m litsentinel replay <run_id>`
- `python -m litsentinel audit verify [path]`
- `python -m litsentinel sync-rw [--csv path]`
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from pathlib import Path

import httpx
import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from litsentinel.agent.patrol_runner import VALID_PATROL_MODES, PatrolRunner
from litsentinel.config import Settings, detect_provider_chain, load_watchlist
from litsentinel.ingest.supervisor import ParserSupervisor
from litsentinel.integrity.oracles import sync_retraction_index_from_csv
from litsentinel.security.audit import AuditRegistry, read_audit_entries, verify_audit_log
from litsentinel.security.kill import KillCoordinator
from litsentinel.security.policy import PolicyDeniedError, PolicyEngine, assert_path_in_jail
from litsentinel.security.scrubber import SecretScrubber
from litsentinel.sim_runner import regenerate_derived_files
from litsentinel.sse import SSEBroker
from litsentinel.vault.db import (
    ControlStore,
    VaultStore,
    init_databases,
    reset_sandbox_storage,
    utc_now_iso,
)

app = typer.Typer(
    name="litsentinel",
    help="LitSentinel — Autonomous Literature-Integrity, Retraction-Radar & Living-Vault Agent",
    no_args_is_help=True,
)
audit_app = typer.Typer(help="Cryptographic SHA-256 audit chain verification commands.")
app.add_typer(audit_app, name="audit")
console = Console()


async def _run_inprocess_patrol(
    *,
    cfg: Settings,
    mode: str,
    provider: str,
    fresh: bool,
    resume_run_id: str | None = None,
    extend_budget_pct: int = 0,
) -> tuple[str, dict]:
    if mode not in VALID_PATROL_MODES:
        raise typer.BadParameter(f"Invalid mode '{mode}'. Expected one of: {', '.join(sorted(VALID_PATROL_MODES))}")

    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    watchlist = load_watchlist(cfg.watchlist_path)
    scrubber = SecretScrubber(cfg.extra_secret_values)
    policy = PolicyEngine(watchlist)
    control_store = ControlStore(cfg.control_db_path)
    vault_store = VaultStore(cfg.vault_db_path)
    audit_registry = AuditRegistry(scrubber)
    sse_broker = SSEBroker(scrubber=scrubber, counts_fn=vault_store.counts)
    supervisor = ParserSupervisor(default_timeout_sec=10.0)
    kill_coord = KillCoordinator(
        settings=cfg,
        control_store=control_store,
        audit_registry=audit_registry,
        scrubber=scrubber,
        regenerate_fn=lambda: regenerate_derived_files(cfg, scrubber),
    )
    kill_coord.register_worker_terminator(supervisor.terminate_active)

    if fresh and resume_run_id is None:
        if mode == "live" or vault_store.has_live_artifacts():
            supervisor.close()
            raise typer.BadParameter("Refusing --fresh when mode=live or vault contains live artifacts")
        kill_coord.reset()
        reset_sandbox_storage(cfg, audit_registry=audit_registry, sse_broker=sse_broker)

    chain, default_prov = detect_provider_chain()
    chosen_provider = default_prov if provider == "auto" else provider
    if chosen_provider not in chain and chosen_provider != "deterministic-offline":
        chosen_provider = "deterministic-offline"

    runner = PatrolRunner(
        settings=cfg,
        watchlist=watchlist,
        control_store=control_store,
        vault_store=vault_store,
        policy=policy,
        kill_coordinator=kill_coord,
        audit_registry=audit_registry,
        scrubber=scrubber,
        sse_broker=sse_broker,
        parser_supervisor=supervisor,
    )
    run_id = resume_run_id or f"patrol_{uuid.uuid4().hex[:10]}"
    try:
        kill_coord.install_signal_handlers(asyncio.get_running_loop())
    except Exception:
        pass
    try:
        await runner.execute_run(
            run_id=run_id,
            mode=mode,
            provider_used=chosen_provider,
            resuming=resume_run_id is not None,
            extend_budget_pct=extend_budget_pct,
        )
        run_row = control_store.get_run(run_id) or {}
        overview = vault_store.get_overview(cfg.vault_root)
        return run_id, {"run": run_row, "counts": overview["counts"], "blast_radius": overview["blast_radius"]}
    finally:
        await kill_coord.wait_active_task_done(timeout=1.0)
        kill_coord.restore_signal_handlers()
        supervisor.close()


def _print_patrol_summary(run_id: str, summary: dict, cfg: Settings) -> None:
    run = summary["run"]
    counts = summary["counts"]
    table = Table(title=f"LitSentinel Patrol Complete — {run_id}")
    table.add_column("Metric", style="bold")
    table.add_column("Value")
    table.add_row("Status", str(run.get("status")))
    table.add_row("Mode / Provider", f"{run.get('mode')} / {run.get('provider_used')}")
    table.add_row("Items Processed", f"{run.get('items_processed')}/{run.get('items_total')}")
    table.add_row("Quarantined Threats", str(counts.get("quarantined", 0)))
    table.add_row("Vault Papers", str(counts.get("papers", 0)))
    table.add_row("Zombie-Citation Alerts", str(counts.get("retraction_alerts", 0)))
    table.add_row("Contradictions", str(counts.get("contradictions", 0)))
    table.add_row("Deadline Conflicts", str(counts.get("deadline_conflicts", 0)))
    verify = verify_audit_log(cfg.audit_root / f"run_{run_id}.jsonl")
    table.add_row("Audit Chain SHA-256", f"{'VALID' if verify.valid else 'BROKEN'} ({verify.checked_entries} links)")
    console.print(table)


@app.command()
def demo(
    sandbox: bool = typer.Option(True, "--sandbox/--live", help="Run in seeded sandbox mode (default: --sandbox)."),
    fresh: bool = typer.Option(False, "--fresh", help="Reset sandbox vault/state cleanly before starting."),
    provider: str = typer.Option("auto", "--provider", help="Provider: auto|gemini|groq|ollama|deterministic-offline"),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host (default 127.0.0.1)."),
    port: int = typer.Option(8000, "--port", help="Bind port (default 8000)."),
    no_serve: bool = typer.Option(False, "--no-serve", help="Run one headless patrol and exit without launching server."),
) -> None:
    """Launch LitSentinel Mission Control (or run a headless demo patrol with --no-serve)."""
    cfg = Settings.from_root()
    cfg.live_server_mode = not sandbox
    mode = "sandbox" if sandbox else "live"

    if fresh:
        if not sandbox:
            raise typer.BadParameter("Refusing --fresh in --live mode")
        cfg.ensure_dirs()
        init_databases(cfg.control_db_path, cfg.vault_db_path)
        vault_store = VaultStore(cfg.vault_db_path)
        if vault_store.has_live_artifacts():
            raise typer.BadParameter("Refusing --fresh when vault contains live-ingested artifacts")
        cfg.kill_switch_file.unlink(missing_ok=True)
        reset_sandbox_storage(cfg)
        console.print("[green]Reset sandbox vault & control state cleanly.[/green]")

    if no_serve:
        run_id, summary = asyncio.run(
            _run_inprocess_patrol(cfg=cfg, mode=mode, provider=provider, fresh=False)
        )
        _print_patrol_summary(run_id, summary, cfg)
        return

    os.environ["LITSENTINEL_LIVE_SERVER"] = "0" if sandbox else "1"
    console.print(f"[bold blue]LitSentinel Mission Control[/bold blue] starting on http://{host}:{port} (mode={mode})")
    uvicorn.run("litsentinel.api:create_app", factory=True, host=host, port=port, reload=False)


@app.command()
def patrol(
    mode: str = typer.Option("sandbox", "--mode", help="Patrol mode: sandbox | trap_pack | live"),
    provider: str = typer.Option("auto", "--provider", help="Provider: auto|gemini|groq|ollama|deterministic-offline"),
    fresh: bool = typer.Option(False, "--fresh", help="Reset sandbox storage before running."),
) -> None:
    """Execute a full unattended autonomous patrol from the CLI."""
    if mode not in VALID_PATROL_MODES:
        raise typer.BadParameter(f"Invalid --mode '{mode}'. Expected one of: {', '.join(sorted(VALID_PATROL_MODES))}")
    cfg = Settings.from_root()
    run_id, summary = asyncio.run(
        _run_inprocess_patrol(cfg=cfg, mode=mode, provider=provider, fresh=fresh)
    )
    _print_patrol_summary(run_id, summary, cfg)


@app.command()
def kill(
    rollback: bool = typer.Option(False, "--rollback", help="Use Mode 2: halt_and_rollback_run (bit-for-bit restore)."),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional explicit run_id to kill."),
    reason: str = typer.Option("cli_operator_halt", "--reason", help="Audit reason for kill."),
    url: str = typer.Option("http://127.0.0.1:8000", "--url", help="Running LitSentinel API base URL."),
) -> None:
    """Trigger the Emergency Kill Switch via local API first (preventing sentinel-before-HTTP race, Audit #11),
    falling back immediately to .KILL_SWITCH sentinel file if unreachable or non-200."""
    cfg = Settings.from_root()
    cfg.ensure_dirs()
    mode = "halt_and_rollback_run" if rollback else "halt_keep_checkpoints"

    try:
        resp = httpx.post(
            f"{url.rstrip('/')}/api/v1/kill",
            headers={"X-LitSentinel-Client": "cli", "Content-Type": "application/json"},
            json={"run_id": run_id, "mode": mode, "reason": reason},
            timeout=2.0,
            trust_env=False,
        )
        if resp.status_code == 200:
            tomb = resp.json()
            console.print("[bold red]EMERGENCY KILL SWITCH EXECUTED[/bold red]")
            console.print_json(json.dumps(tomb, indent=2))
            return
        if 400 <= resp.status_code < 500:
            console.print(f"[red]Kill request rejected (HTTP {resp.status_code}): {resp.text}[/red]")
            raise typer.Exit(code=1)
        cfg.kill_switch_file.write_text(f"cli:{mode}:{reason}:{utc_now_iso()}\n", encoding="utf-8")
        console.print(f"[yellow]API returned HTTP {resp.status_code}: {resp.text} (sentinel .KILL_SWITCH latched).[/yellow]")
    except httpx.HTTPError:
        cfg.kill_switch_file.write_text(f"cli:{mode}:{reason}:{utc_now_iso()}\n", encoding="utf-8")
        console.print(
            f"[bold yellow]Sentinel latched at {cfg.kill_switch_file}[/bold yellow] "
            "(no local HTTP server reachable; active runners will halt on next boundary)."
        )


@app.command()
def resume(
    run_id: str = typer.Argument(..., help="Run ID to resume cleanly from control.db checkpoint."),
    extend_budget_pct: int | None = typer.Option(
        None,
        "--extend-budget-pct",
        help="Optional budget extension % (omit to let HALTED_BUDGET auto-extend by 50%).",
    ),
    reset_kill: bool = typer.Option(True, "--reset-kill/--no-reset-kill", help="Clear .KILL_SWITCH latch before resuming."),
    url: str = typer.Option("http://127.0.0.1:8000", "--url", help="Running LitSentinel API base URL."),
) -> None:
    """Resume a KILLED or HALTED_BUDGET patrol cleanly without overwriting the SHA-256 audit chain."""
    cfg = Settings.from_root()
    resume_payload: dict[str, int] = {}
    if extend_budget_pct is not None:
        resume_payload["extend_budget_pct"] = extend_budget_pct

    try:
        if reset_kill:
            httpx.post(
                f"{url.rstrip('/')}/api/v1/kill/reset",
                headers={"X-LitSentinel-Client": "cli", "Content-Type": "application/json"},
                json={},
                timeout=3.0,
                trust_env=False,
            )
        resp = httpx.post(
            f"{url.rstrip('/')}/api/v1/runs/{run_id}/resume",
            headers={"X-LitSentinel-Client": "cli", "Content-Type": "application/json"},
            json=resume_payload,
            timeout=5.0,
            trust_env=False,
        )
    except httpx.ConnectError:
        # Offline fallback ONLY when no local HTTP daemon is listening (Audit #9!)
        if reset_kill:
            cfg.kill_switch_file.unlink(missing_ok=True)
        elif cfg.kill_switch_file.exists():
            console.print("[red]Kill Switch is latched (.KILL_SWITCH present). Pass --reset-kill to resume.[/red]")
            raise typer.Exit(code=1)

        if not cfg.control_db_path.exists():
            console.print(f"[red]Run '{run_id}' not found (database not initialized).[/red]")
            raise typer.Exit(code=1)
        init_databases(cfg.control_db_path, cfg.vault_db_path)
        control_store = ControlStore(cfg.control_db_path)
        row = control_store.get_run(run_id)
        if not row:
            console.print(f"[red]Run '{run_id}' not found.[/red]")
            raise typer.Exit(code=1)
        if row["status"] not in {"KILLED", "HALTED_BUDGET"}:
            console.print(f"[red]Run '{run_id}' has status '{row['status']}' and cannot be resumed.[/red]")
            raise typer.Exit(code=1)
        resolved_ext = (
            extend_budget_pct
            if extend_budget_pct is not None
            else (50 if row["status"] == "HALTED_BUDGET" else 0)
        )
        rid, summary = asyncio.run(
            _run_inprocess_patrol(
                cfg=cfg,
                mode=str(row["mode"]),
                provider=str(row["provider_used"]),
                fresh=False,
                resume_run_id=run_id,
                extend_budget_pct=resolved_ext,
            )
        )
        _print_patrol_summary(rid, summary, cfg)
        return
    except httpx.HTTPError as exc:
        console.print(f"[red]Failed to communicate with running LitSentinel server: {exc}[/red]")
        raise typer.Exit(code=1)

    if resp.status_code == 200:
        console.print_json(resp.text)
        return

    console.print(f"[red]Server rejected resume (HTTP {resp.status_code}): {resp.text}[/red]")
    raise typer.Exit(code=1)


@app.command()
def replay(
    run_id: str = typer.Argument(..., help="Run ID to replay chronologically from audit/run_<id>.jsonl."),
) -> None:
    """Replay a recorded patrol step-by-step directly from its hash-chained audit JSONL."""
    cfg = Settings.from_root()
    try:
        log_path = assert_path_in_jail(cfg.audit_root / f"run_{run_id}.jsonl", cfg.audit_root)
    except PolicyDeniedError as exc:
        console.print(f"[red]Invalid run_id '{run_id}': {exc}[/red]")
        raise typer.Exit(code=1)
    if not log_path.exists():
        console.print(f"[red]Audit log not found: {log_path}[/red]")
        raise typer.Exit(code=1)

    entries = read_audit_entries(log_path)
    table = Table(title=f"Audit Replay — {run_id} ({len(entries)} events)")
    table.add_column("Seq", justify="right", no_wrap=True)
    table.add_column("Stage", no_wrap=True)
    table.add_column("Event", no_wrap=True)
    table.add_column("Tool")
    table.add_column("Summary")
    table.add_column("Hash", no_wrap=True)
    for e in entries:
        table.add_row(
            str(e.get("seq")),
            str(e.get("stage")),
            str(e.get("event_type")),
            str(e.get("tool_name") or "-"),
            str(e.get("summary") or "")[:90],
            str(e.get("entry_hash") or "")[:10],
        )
    console.print(table)


@audit_app.command("verify")
def audit_verify(
    path: Path | None = typer.Argument(None, help="Path to audit JSONL (defaults to latest audit/run_*.jsonl)."),
    simulate_tamper_seq: int | None = typer.Option(None, "--simulate-tamper-seq", help="Read-only 1-byte tamper test."),
) -> None:
    """Cryptographically verify a SHA-256 hash-chained audit JSONL log."""
    cfg = Settings.from_root()
    target = path
    if target is None:
        logs = sorted(cfg.audit_root.glob("run_*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not logs:
            console.print("[yellow]No audit logs found under audit/run_*.jsonl[/yellow]")
            raise typer.Exit(code=1)
        target = logs[0]

    res = verify_audit_log(target, simulate_tamper_seq=simulate_tamper_seq)
    if res.valid:
        console.print(
            f"[bold green]VALID[/bold green] {target.name} — {res.checked_entries}/{res.checked_entries} "
            f"SHA-256 links verified (head={str(res.head_hash or '')[:12]})"
        )
        return
    console.print(
        f"[bold red]BROKEN[/bold red] {target.name} at seq={res.broken_at_seq} "
        f"(cascading_invalid={res.cascading_invalid_count}, simulated={res.simulated})"
    )
    raise typer.Exit(code=1)


@app.command("sync-rw")
def sync_rw(
    csv_path: Path | None = typer.Option(None, "--csv", help="Optional Retraction Watch CSV file to import."),
) -> None:
    """Build or refresh data/retraction_index.db from curated seed or a local Retraction Watch CSV."""
    cfg = Settings.from_root()
    if csv_path is not None:
        if not csv_path.exists():
            console.print(f"[red]CSV file not found: {csv_path}[/red]")
            raise typer.Exit(code=1)
        count = sync_retraction_index_from_csv(csv_path.read_text(encoding="utf-8", errors="replace"), cfg.retraction_index_path)
        console.print(f"[green]Synced {count} retraction records into {cfg.retraction_index_path}[/green]")
        return

    from litsentinel.integrity.retraction_seed import build_index

    count = build_index(cfg.retraction_index_path)
    console.print(
        f"[green]Built {cfg.retraction_index_path} with {count} records "
        f"({cfg.retraction_index_path.stat().st_size} bytes)[/green]"
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
