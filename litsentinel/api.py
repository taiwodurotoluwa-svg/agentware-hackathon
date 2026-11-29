"""Canonical FastAPI REST + SSE server for LitSentinel (SPEC.md §6.2–§6.3, audit-hardened)."""

from __future__ import annotations

import asyncio
import codecs
import json
import os
import re
import shutil
import uuid
from contextlib import asynccontextmanager
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from litsentinel import SCHEMA_VERSION
from litsentinel.agent.patrol_runner import PatrolRunner
from litsentinel.config import (
    Settings,
    detect_provider_chain,
    load_watchlist,
    to_posix_rel,
)
from litsentinel.fs import atomic_write_bytes, atomic_write_text
from litsentinel.ingest.supervisor import ParserSupervisor
from litsentinel.models import (
    ApprovalDecideRequest,
    AuditVerifyResponse,
    HealthResponse,
    KillRequest,
    KillResetResponse,
    KillTombstoneResponse,
    PatrolStartRequest,
    PatrolStartResponse,
    PolicyOverviewResponse,
    ResumeRequest,
    ResumeResponse,
    RunsListResponse,
)
from litsentinel.security.audit import AuditRegistry, read_audit_entries, verify_audit_log
from litsentinel.security.kill import (
    KillCoordinator,
    KillTargetConflictError,
    KillTargetNotFoundError,
)
from litsentinel.security.policy import (
    WINDOWS_RESERVED_NAMES,
    PolicyDeniedError,
    PolicyEngine,
    assert_path_in_jail,
    sanitize_citekey,
)
from litsentinel.security.scrubber import SecretScrubber
from litsentinel.sim_runner import SimulatedPatrolRunner, regenerate_derived_files
from litsentinel.sse import SSEBroker
from litsentinel.vault.db import (
    ControlStore,
    VaultStore,
    db_session,
    init_databases,
    reset_sandbox_storage,
)

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

ALLOWED_UPLOAD_EXTS: dict[str, str] = {
    ".pdf": "pdf",
    ".eml": "email",
    ".html": "webpage",
    ".htm": "webpage",
    ".txt": "transcript",
    ".md": "transcript",
    ".vtt": "transcript",
    ".srt": "transcript",
    ".json": "transcript",
    ".csv": "transcript",
}
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MB hard cap
SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _sanitize_upload_filename(raw_name: str) -> str:
    """Sanitize uploaded filename and guard against Windows reserved device names (incl. CON.foo.txt, M3)."""
    base = Path(raw_name or "upload.txt").name
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "upload.txt"
    p = Path(cleaned)
    stem = p.stem or "upload"
    ext = p.suffix.lower()
    if stem.split(".", 1)[0].lower() in WINDOWS_RESERVED_NAMES:
        stem = f"file_{stem}"
    return f"{stem[:84]}{ext}"


def _disambiguate_dest(dest_dir: Path, filename: str) -> Path:
    """Avoid silently overwriting existing uploaded files (M7)."""
    candidate = dest_dir / filename
    if not candidate.exists():
        return candidate
    p = Path(filename)
    return dest_dir / f"{p.stem}_{uuid.uuid4().hex[:6]}{p.suffix}"


def _strip_crlf(text: str) -> str:
    return (text or "").replace("\r", " ").replace("\n", " ").strip()


def _validate_upload_magic(ext: str, content: bytes) -> None:
    if ext == ".pdf" and not content.startswith(b"%PDF-"):
        raise HTTPException(status_code=400, detail="Invalid PDF header (missing %PDF- magic bytes)")
    if ext in {".txt", ".md", ".vtt", ".srt", ".json", ".csv", ".html", ".htm"}:
        try:
            # Incremental decoder avoids splitting multi-byte UTF-8 chars across the 4096-byte boundary (2F!)
            decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
            decoder.decode(content[:4096], final=(len(content) <= 4096))
        except UnicodeDecodeError:
            raise HTTPException(status_code=400, detail=f"File with extension {ext} must be valid UTF-8")


def create_app(
    settings: Settings | None = None,
    *,
    step_delay_sec: float | None = None,
    runner_mode: str = "real",
) -> FastAPI:
    cfg = settings or Settings.from_root()
    public_demo = os.getenv("LITSENTINEL_PUBLIC_DEMO", "").strip().lower() in {"1", "true", "yes"}
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)

    watchlist = load_watchlist(cfg.watchlist_path)
    scrubber = SecretScrubber(cfg.extra_secret_values)
    policy = PolicyEngine(watchlist)
    control_store = ControlStore(cfg.control_db_path)
    control_store.reconcile_crashed_runs()  # Reconcile orphaned RUNNING rows on startup
    vault_store = VaultStore(cfg.vault_db_path)
    audit_registry = AuditRegistry(scrubber)
    sse_broker = SSEBroker(scrubber=scrubber, counts_fn=vault_store.counts, heartbeat_sec=15.0)
    parser_supervisor = ParserSupervisor(default_timeout_sec=10.0)
    kill_coordinator = KillCoordinator(
        settings=cfg,
        control_store=control_store,
        audit_registry=audit_registry,
        scrubber=scrubber,
        regenerate_fn=lambda: regenerate_derived_files(cfg, scrubber),
    )
    kill_coordinator.register_worker_terminator(parser_supervisor.terminate_active)
    kill_coordinator.register_terminal_callback(
        lambda rid, tomb: sse_broker.publish(
            rid,
            "terminal",
            {"status": "KILLED", "summary": tomb, "tombstone": tomb},
        )
    )
    # Default unconditionally to real PatrolRunner; only use SimulatedPatrolRunner when explicitly requested (Audit 3.3!)
    if runner_mode == "sim":
        runner: Any = SimulatedPatrolRunner(
            settings=cfg,
            watchlist=watchlist,
            control_store=control_store,
            vault_store=vault_store,
            policy=policy,
            kill_coordinator=kill_coordinator,
            audit_registry=audit_registry,
            scrubber=scrubber,
            sse_broker=sse_broker,
            step_delay_sec=0.25 if step_delay_sec is None else step_delay_sec,
        )
    else:
        runner = PatrolRunner(
            settings=cfg,
            watchlist=watchlist,
            control_store=control_store,
            vault_store=vault_store,
            policy=policy,
            kill_coordinator=kill_coordinator,
            audit_registry=audit_registry,
            scrubber=scrubber,
            sse_broker=sse_broker,
            parser_supervisor=parser_supervisor,
            step_delay_sec=0.0 if step_delay_sec is None else step_delay_sec,
        )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            kill_coordinator.install_signal_handlers(asyncio.get_running_loop())
        except Exception:
            pass
        try:
            yield
        finally:
            await kill_coordinator.wait_active_task_done(timeout=1.0)
            # Cancel and drain any remaining background tasks before closing warm worker (3.5)
            pending_bg = [t for t in list(app.state.background_tasks) if not t.done()]
            for t in pending_bg:
                t.cancel()
            if pending_bg:
                await asyncio.gather(*pending_bg, return_exceptions=True)
            kill_coordinator.restore_signal_handlers()
            parser_supervisor.close()

    app = FastAPI(title="LitSentinel Mission Control API", version=SCHEMA_VERSION, lifespan=lifespan)
    app.state.settings = cfg
    app.state.watchlist = watchlist
    app.state.scrubber = scrubber
    app.state.policy = policy
    app.state.control_store = control_store
    app.state.vault_store = vault_store
    app.state.audit_registry = audit_registry
    app.state.sse_broker = sse_broker
    app.state.parser_supervisor = parser_supervisor
    app.state.kill_coordinator = kill_coordinator
    app.state.runner = runner
    app.state.run_lock = asyncio.Lock()
    app.state.background_tasks: set[asyncio.Task[Any]] = set()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-LitSentinel-Client", "Last-Event-ID"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = STRICT_CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(StarletteHTTPException)
    async def scrubbed_http_exception_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = scrubber.scrub_obj(exc.detail)
        return JSONResponse(status_code=exc.status_code, content={"detail": detail})

    @app.exception_handler(RequestValidationError)
    async def scrubbed_validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Encode raw bytes (e.g. invalid UTF-8 bodies) & live Exception ctx objects safely so 422 NEVER becomes 500 (Low-1!)
        encoded = jsonable_encoder(
            exc.errors(),
            custom_encoder={
                bytes: lambda v: v.decode("utf-8", errors="replace"),
                BaseException: lambda v: str(v),
            },
        )
        detail = scrubber.scrub_obj(encoded)
        return JSONResponse(status_code=422, content={"detail": detail})

    @app.exception_handler(Exception)
    async def scrubbed_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        safe_msg = scrubber.scrub_text(str(exc))
        return JSONResponse(status_code=500, content={"detail": f"Internal error: {safe_msg}"})

    async def require_json_csrf(
        request: Request,
        x_litsentinel_client: str | None = Header(default=None, alias="X-LitSentinel-Client"),
    ) -> str:
        if x_litsentinel_client not in {"ui", "cli"}:
            raise HTTPException(
                status_code=403,
                detail="Missing or invalid X-LitSentinel-Client header (expected 'ui' or 'cli')",
            )
        ctype = (request.headers.get("content-type") or "").lower()
        if not ctype.startswith("application/json"):
            raise HTTPException(
                status_code=415,
                detail="State-mutating JSON endpoints require Content-Type: application/json",
            )
        return x_litsentinel_client

    async def require_upload_csrf(
        x_litsentinel_client: str | None = Header(default=None, alias="X-LitSentinel-Client"),
    ) -> str:
        if x_litsentinel_client not in {"ui", "cli"}:
            raise HTTPException(
                status_code=403,
                detail="Missing or invalid X-LitSentinel-Client header (expected 'ui' or 'cli')",
            )
        return x_litsentinel_client

    async def _reset_sandbox_storage() -> None:
        # Hold commit_mutex (under run_lock) so concurrent /approvals/decide never collides (M2 & Audit 4.3!)
        async with kill_coordinator.commit_mutex:
            reset_sandbox_storage(cfg, audit_registry=audit_registry, sse_broker=sse_broker)

    # ------------------------------------------------------------------
    # Canonical REST Endpoints (SPEC.md §6.2)
    # ------------------------------------------------------------------

    @app.get("/api/v1/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        chain, active_provider = detect_provider_chain()
        active_run = kill_coordinator.active_run_id or control_store.get_active_run_id()
        return HealthResponse(
            status="ok",
            schema_version=SCHEMA_VERSION,
            active_run_id=active_run,
            kill_latched=kill_coordinator.is_latched,
            provider_chain=chain,
            active_provider=active_provider,
            vault_counts=vault_store.counts(),
        )

    @app.get("/api/v1/policy", response_model=PolicyOverviewResponse)
    async def get_policy() -> PolicyOverviewResponse:
        return PolicyOverviewResponse(**policy.describe_policy())

    @app.post("/api/v1/inbox/upload")
    async def upload_inbox_file(
        file: UploadFile = File(...),
        _client: str = Depends(require_upload_csrf),
    ) -> dict[str, Any]:
        safe_name = _sanitize_upload_filename(file.filename or "upload.txt")
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported file extension '{ext}'. Allowed: {sorted(ALLOWED_UPLOAD_EXTS)}",
            )

        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds 20 MB limit")
        if len(content) == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")

        _validate_upload_magic(ext, content)
        # Guard active-run & in-flight kill sequence under app.state.run_lock (3.5 & Blocker-3!)
        async with app.state.run_lock:
            if kill_coordinator.active_run_id is not None or kill_coordinator.is_killing:
                raise HTTPException(status_code=409, detail="Cannot upload while a patrol or kill sequence is active")

            target_inbox = (
                cfg.live_inbox_root
                if (cfg.live_server_mode and cfg.live_inbox_root is not None)
                else cfg.sandbox_inbox_root
            )
            dest_dir = target_inbox / "uploads"
            dest_dir.mkdir(parents=True, exist_ok=True)
            unique_dest = _disambiguate_dest(dest_dir, safe_name)
            dest_path = assert_path_in_jail(unique_dest, target_inbox)
            atomic_write_bytes(dest_path, content)

        return {
            "queued_filename": dest_path.name,
            "size_bytes": len(content),
            "modality": ALLOWED_UPLOAD_EXTS[ext],
        }

    @app.post("/api/v1/patrol/start", response_model=PatrolStartResponse)
    async def patrol_start(
        payload: PatrolStartRequest,
        _client: str = Depends(require_json_csrf),
    ) -> PatrolStartResponse:
        async with app.state.run_lock:
            if kill_coordinator.is_latched:
                raise HTTPException(
                    status_code=423,
                    detail="Kill Switch is latched. Call POST /api/v1/kill/reset before starting a patrol.",
                )
            if kill_coordinator.active_run_id is not None or kill_coordinator.is_killing:
                raise HTTPException(
                    status_code=409,
                    detail=f"Patrol '{kill_coordinator.active_run_id or 'kill_in_progress'}' is already RUNNING or finalizing kill",
                )

            if public_demo and payload.mode == "live":
                raise HTTPException(
                    status_code=403,
                    detail=(
                        "Live mode is disabled on the shared public demo (sandbox and trap_pack only). "
                        "Run LitSentinel locally to use live arXiv/RSS patrols."
                    ),
                )

            if payload.fresh:
                if payload.mode == "live" or cfg.live_server_mode or (
                    not public_demo and vault_store.has_live_artifacts()
                ):
                    raise HTTPException(
                        status_code=409,
                        detail="Cannot use fresh=true in live mode or when vault holds live-ingested artifacts",
                    )
                await _reset_sandbox_storage()

            chain, default_provider = detect_provider_chain()
            chosen_provider = default_provider if payload.provider == "auto" else payload.provider
            if chosen_provider not in chain and chosen_provider != "deterministic-offline":
                chosen_provider = "deterministic-offline"

            run_id = f"patrol_{uuid.uuid4().hex[:10]}"
            ready_fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            task = asyncio.create_task(
                runner.execute_run(
                    run_id=run_id,
                    mode=payload.mode,
                    provider_used=chosen_provider,
                    resuming=False,
                    ready_fut=ready_fut,
                )
            )
            app.state.background_tasks.add(task)
            task.add_done_callback(app.state.background_tasks.discard)
            # Wait on BOTH ready_fut and task so run_lock can NEVER deadlock if task exits early (1E & Pass-2 #10!)
            await asyncio.wait({ready_fut, task}, return_when=asyncio.FIRST_COMPLETED)
            if ready_fut.done():
                ready_fut.result()
            elif task.done() and not task.cancelled() and task.exception() is not None:
                raise task.exception()  # type: ignore[misc]
            else:
                raise HTTPException(status_code=503, detail="Patrol failed to initialize cleanly")
            return PatrolStartResponse(run_id=run_id, status="RUNNING")

    @app.post("/api/v1/kill", response_model=KillTombstoneResponse)
    async def kill_switch(
        payload: KillRequest,
        client: str = Depends(require_json_csrf),
    ) -> KillTombstoneResponse:
        surface = "cli" if client == "cli" else "ui"
        try:
            return await kill_coordinator.trigger_kill(
                run_id=payload.run_id,
                mode=payload.mode,
                reason=payload.reason,
                surface=surface,
            )
        except KillTargetNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except KillTargetConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/api/v1/kill/reset", response_model=KillResetResponse)
    async def kill_reset(
        _client: str = Depends(require_json_csrf),
    ) -> KillResetResponse:
        # Serialize kill/reset under run_lock and block mid-kill/active-run resets (Pass-2 #10!)
        async with app.state.run_lock:
            if kill_coordinator.is_killing or kill_coordinator.active_run_id is not None:
                raise HTTPException(
                    status_code=409,
                    detail="Cannot reset Kill Switch while a patrol or kill sequence is active",
                )
            latched = kill_coordinator.reset()
            return KillResetResponse(kill_latched=latched)

    @app.post("/api/v1/runs/{run_id}/resume", response_model=ResumeResponse)
    async def resume_run(
        run_id: str,
        payload: ResumeRequest | None = None,
        _client: str = Depends(require_json_csrf),
    ) -> ResumeResponse:
        async with app.state.run_lock:
            if kill_coordinator.is_latched:
                raise HTTPException(
                    status_code=423,
                    detail="Kill Switch is latched. Call POST /api/v1/kill/reset before resuming.",
                )
            if kill_coordinator.active_run_id is not None or kill_coordinator.is_killing:
                raise HTTPException(
                    status_code=409,
                    detail=f"Patrol '{kill_coordinator.active_run_id or 'kill_in_progress'}' is already RUNNING or finalizing kill",
                )

            run_row = control_store.get_run(run_id)
            if not run_row:
                raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
            if run_row["status"] not in {"KILLED", "HALTED_BUDGET"}:
                raise HTTPException(
                    status_code=409,
                    detail=f"Run '{run_id}' has status '{run_row['status']}' and cannot be resumed",
                )

            pending = control_store.get_pending_queue(run_id)
            total_queued = control_store.count_queue_items(run_id)
            if not pending and total_queued > 0:
                raise HTTPException(status_code=409, detail=f"Run '{run_id}' has 0 pending items left")

            extend_pct = (
                payload.extend_budget_pct
                if (payload is not None and payload.extend_budget_pct is not None)
                else (50 if run_row["status"] == "HALTED_BUDGET" else 0)
            )
            ready_fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            task = asyncio.create_task(
                runner.execute_run(
                    run_id=run_id,
                    mode=run_row["mode"],
                    provider_used=run_row["provider_used"],
                    resuming=True,
                    extend_budget_pct=extend_pct,
                    ready_fut=ready_fut,
                )
            )
            app.state.background_tasks.add(task)
            task.add_done_callback(app.state.background_tasks.discard)
            await asyncio.wait({ready_fut, task}, return_when=asyncio.FIRST_COMPLETED)
            if ready_fut.done():
                ready_fut.result()
            elif task.done() and not task.cancelled() and task.exception() is not None:
                raise task.exception()  # type: ignore[misc]
            else:
                raise HTTPException(status_code=503, detail="Patrol resume failed to initialize cleanly")
            return ResumeResponse(run_id=run_id, status="RUNNING", remaining_items=len(pending))

    @app.get("/api/v1/runs", response_model=RunsListResponse)
    async def list_runs(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> RunsListResponse:
        runs, total = control_store.list_runs(limit=limit, offset=offset)
        return RunsListResponse(runs=scrubber.scrub_obj(runs), total=total)

    def _jailed_audit_path(run_row: dict[str, Any]) -> Path:
        raw_rel = str(run_row.get("audit_log_path") or "")
        try:
            return assert_path_in_jail(cfg.project_root / raw_rel, cfg.audit_root)
        except PolicyDeniedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/runs/{run_id}/audit")
    async def get_run_audit(run_id: str) -> list[dict[str, Any]]:
        run_row = control_store.get_run(run_id)
        if not run_row:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        log_path = _jailed_audit_path(run_row)
        return scrubber.scrub_obj(read_audit_entries(log_path))

    @app.get("/api/v1/runs/{run_id}/audit/verify", response_model=AuditVerifyResponse)
    async def verify_run_audit(
        run_id: str,
        simulate_tamper_seq: int | None = Query(default=None, ge=0),
    ) -> AuditVerifyResponse:
        run_row = control_store.get_run(run_id)
        if not run_row:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")
        log_path = _jailed_audit_path(run_row)
        return verify_audit_log(log_path, simulate_tamper_seq=simulate_tamper_seq)

    @app.get("/api/v1/runs/{run_id}/stream")
    async def stream_run(
        run_id: str,
        after_seq: int | None = Query(default=None),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        run_row = control_store.get_run(run_id)
        if not run_row:
            raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found")

        cursor = -1
        if after_seq is not None:
            cursor = after_seq
        elif last_event_id is not None:
            try:
                cursor = int(last_event_id.strip())
            except ValueError:
                cursor = -1

        log_path = _jailed_audit_path(run_row)
        fallback_snap = {
            "run_id": run_id,
            "run_status": run_row["status"],
            "current_stage": "KILLED" if run_row["status"] == "KILLED" else "DIGEST",
            "provider_used": run_row["provider_used"],
            "budget": run_row.get("budget_snapshot") or {},
            "counts": vault_store.counts(),
        }
        return StreamingResponse(
            sse_broker.stream(
                run_id=run_id,
                after_seq=cursor,
                audit_log_path=log_path,
                fallback_snapshot=fallback_snap,
            ),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/v1/quarantine")
    async def list_quarantine() -> list[dict[str, Any]]:
        return scrubber.scrub_obj(vault_store.list_quarantined())

    @app.get("/api/v1/quarantine/{artifact_id}")
    async def get_quarantine_detail(artifact_id: str) -> dict[str, Any]:
        detail = vault_store.get_quarantine_detail(artifact_id)
        if not detail:
            raise HTTPException(status_code=404, detail=f"Artifact '{artifact_id}' not found")
        return scrubber.scrub_obj(detail)

    @app.get("/api/v1/vault/overview")
    async def get_vault_overview() -> dict[str, Any]:
        return scrubber.scrub_obj(vault_store.get_overview(cfg.vault_root))

    @app.get("/api/v1/vault/digest/latest")
    async def get_latest_digest() -> dict[str, Any]:
        digest_json = cfg.digest_dir / "latest.json"
        if not digest_json.exists():
            digest_obj: dict[str, Any] = {
                "generated_at": None,
                "counts": vault_store.counts(),
                "integrity_alerts": [],
                "blast_radius": [],
                "contradictions": [],
                "deadlines": [],
                "quarantine_summary": [],
                "sections": [],
                "cost_summary": {"estimated_cost_usd": 0.0, "provider": "deterministic-offline"},
                "raw_markdown": "",
            }
        else:
            digest_obj = json.loads(digest_json.read_text(encoding="utf-8"))
        # Overlay actual spend/provider from control.db:runs at read time without perturbing deterministic manifest on disk (Low-4!)
        latest_runs, _ = control_store.list_runs(limit=1, offset=0)
        if latest_runs:
            lr = latest_runs[0]
            digest_obj["cost_summary"] = {
                "run_id": lr.get("run_id"),
                "provider": lr.get("provider_used") or "deterministic-offline",
                "estimated_cost_usd": float(lr.get("cost_usd") or 0.0),
                "tokens_used": int(lr.get("tokens_used") or 0),
                "llm_calls_used": int(lr.get("llm_calls_used") or 0),
            }
        return scrubber.scrub_obj(digest_obj)

    @app.get("/api/v1/vault/export/{target}")
    async def export_vault_file(target: str) -> Any:
        mapping = {
            "bibtex": (cfg.vault_root / "references.bib", "application/x-bibtex", "references.bib"),
            "ics": (cfg.vault_root / "deadlines.ics", "text/calendar; charset=utf-8", "deadlines.ics"),
            "digest": (cfg.digest_dir / "latest.md", "text/markdown; charset=utf-8", "morning_digest.md"),
        }
        if target not in mapping:
            raise HTTPException(status_code=400, detail="Export target must be one of: bibtex, ics, digest")
        file_path, media_type, download_name = mapping[target]
        if not file_path.exists():
            return PlainTextResponse(
                content="",
                media_type=media_type,
                headers={"Content-Disposition": f'attachment; filename="{download_name}"'},
            )
        return FileResponse(path=file_path, media_type=media_type, filename=download_name)

    @app.get("/api/v1/approvals")
    async def list_approvals() -> list[dict[str, Any]]:
        return scrubber.scrub_obj(control_store.list_approvals())

    @app.post("/api/v1/approvals/{approval_id}/decide")
    async def decide_approval(
        approval_id: str,
        payload: ApprovalDecideRequest,
        _client: str = Depends(require_json_csrf),
    ) -> dict[str, Any]:
        # Guard vault mutations and concurrent decisions behind commit_mutex (C6!)
        async with kill_coordinator.commit_mutex:
            appr = control_store.get_approval(approval_id)
            if not appr:
                raise HTTPException(status_code=404, detail=f"Approval '{approval_id}' not found")
            if appr["status"] != "PENDING":
                raise HTTPException(
                    status_code=409,
                    detail=f"Approval '{approval_id}' already decided ({appr['status']})",
                )

            exec_status = "NONE"
            exec_path_rel: str | None = None

            if payload.decision == "APPROVE":
                tool_name = appr["tool_name"]
                if tool_name == "send_external_email":
                    # Safe concurrently during active patrols: writes only to vault/outbox_approved/ (excluded from Mode 2 manifest).
                    msg = EmailMessage()
                    appr_payload = appr.get("payload") or {}
                    safe_to = scrubber.scrub_text(_strip_crlf(str(appr_payload.get("to", "recipient@example.org"))))
                    safe_subj = scrubber.scrub_text(
                        _strip_crlf(str(appr_payload.get("subject", "LitSentinel Approved Outbox Message")))
                    )
                    safe_body = scrubber.scrub_text(str(appr_payload.get("body", "")))
                    msg["From"] = "litsentinel-outbox@localhost"
                    msg["To"] = safe_to
                    msg["Subject"] = safe_subj
                    msg.set_content(safe_body)
                    safe_out_name = sanitize_citekey(approval_id) + ".eml"
                    out_file = assert_path_in_jail(
                        cfg.outbox_approved_dir / safe_out_name, cfg.outbox_approved_dir
                    )
                    atomic_write_text(out_file, msg.as_string())
                    exec_status = "EXECUTED"
                    exec_path_rel = to_posix_rel(out_file, cfg.project_root)

                elif tool_name == "delete_vault_record":
                    if (
                        kill_coordinator.active_run_id is not None
                        or kill_coordinator.is_killing
                        or app.state.run_lock.locked()
                        or control_store.get_active_run_id() is not None
                    ):
                        raise HTTPException(
                            status_code=409,
                            detail=(
                                f"Cannot execute delete_vault_record while patrol "
                                f"'{kill_coordinator.active_run_id or 'kill_in_progress'}' is RUNNING or finalizing kill "
                                "(would break Mode 2 rollback atomicity)"
                            ),
                        )
                    raw_citekey = str((appr.get("payload") or {}).get("citekey", "")).strip()
                    if not raw_citekey or "/" in raw_citekey or "\\" in raw_citekey or ".." in raw_citekey:
                        raise HTTPException(
                            status_code=400,
                            detail=f"Rejected unsafe citekey in delete_vault_record: {raw_citekey!r}",
                        )
                    target_citekey = sanitize_citekey(raw_citekey)
                    try:
                        src_md = assert_path_in_jail(
                            cfg.papers_dir / f"{target_citekey}.md", cfg.papers_dir
                        )
                    except PolicyDeniedError as exc:
                        raise HTTPException(status_code=400, detail=str(exc)) from exc

                    # Verify paper actually exists in vault.db BEFORE archiving/reporting EXECUTED (Low #2)
                    with db_session(cfg.vault_db_path) as vconn:
                        cur = vconn.execute("DELETE FROM papers WHERE citekey = ?", (target_citekey,))
                        deleted_rows = cur.rowcount
                    if deleted_rows == 0:
                        raise HTTPException(
                            status_code=404,
                            detail=f"Paper '{target_citekey}' not found in vault.db",
                        )

                    # Archive markdown copy with disambiguated filename so repeated deletions never overwrite prior archives
                    archived_rel: str | None = None
                    if src_md.exists():
                        archived_candidate = _disambiguate_dest(cfg.archive_deleted_dir, f"{target_citekey}.md")
                        archived = assert_path_in_jail(archived_candidate, cfg.archive_deleted_dir)
                        shutil.copy2(str(src_md), str(archived))
                        archived_rel = to_posix_rel(archived, cfg.project_root)

                    regenerate_derived_files(cfg, scrubber)
                    exec_status = "EXECUTED"
                    exec_path_rel = archived_rel
                else:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Unsupported approval tool_name: {tool_name!r}",
                    )

            # Append via shared AuditRegistry singleton so concurrent runs/approvals NEVER fork chain (C3!)
            audit_seq: int | None = None
            run_row = control_store.get_run(appr["run_id"])
            if run_row and run_row.get("audit_log_path"):
                log_path = _jailed_audit_path(run_row)
                chain = await audit_registry.get_or_open(appr["run_id"], log_path)
                event_type = "APPROVAL_EXECUTED" if payload.decision == "APPROVE" else "APPROVAL_REJECTED"
                entry = await chain.append(
                    event_type=event_type,
                    stage="COMMIT",
                    tier=2,
                    tool_name=appr["tool_name"],
                    artifact_id=appr.get("artifact_id"),
                    summary=f"Human operator {payload.decision}D {approval_id} ({appr['tool_name']})",
                    details={
                        "approval_id": approval_id,
                        "decision": payload.decision,
                        "note": payload.note,
                        "execution_status": exec_status,
                        "execution_artifact_path": exec_path_rel,
                    },
                    budget_snapshot=run_row.get("budget_snapshot") or {},
                    force_fsync=True,
                )
                audit_seq = int(entry["seq"])
                sse_broker.publish(appr["run_id"], "audit", entry, audit_seq=audit_seq)
                sse_broker.publish(appr["run_id"], "vault_updated", {"sections": ["approvals", "papers"]})

            updated = control_store.resolve_approval(
                approval_id,
                status="APPROVED" if payload.decision == "APPROVE" else "REJECTED",
                decided_by="human_operator",
                decision_note=scrubber.scrub_text(payload.note),
                execution_status=exec_status,
                execution_artifact_path=exec_path_rel,
                audit_seq=audit_seq,
            )
            return scrubber.scrub_obj(updated or {})

    @app.post("/api/v1/sandbox/reset")
    async def sandbox_reset(
        _client: str = Depends(require_json_csrf),
    ) -> dict[str, Any]:
        async with app.state.run_lock:
            if kill_coordinator.active_run_id is not None or kill_coordinator.is_killing:
                raise HTTPException(status_code=409, detail="Cannot reset sandbox while a patrol or kill sequence is active")
            if cfg.live_server_mode or (not public_demo and vault_store.has_live_artifacts()):
                raise HTTPException(
                    status_code=409,
                    detail="Sandbox reset is blocked in live mode or when vault contains live-ingested artifacts",
                )
            kill_coordinator.reset()
            await _reset_sandbox_storage()
            return {"reset": True, "vault_counts": vault_store.counts()}

    # ------------------------------------------------------------------
    # Conditional Static Mount for Peace's Frontend (Zero edits to /frontend)
    # ------------------------------------------------------------------
    if (cfg.frontend_root / "index.html").is_file():
        app.mount("/", StaticFiles(directory=str(cfg.frontend_root), html=True), name="frontend")
    else:
        @app.get("/")
        async def api_root_status() -> dict[str, Any]:
            return {
                "service": "LitSentinel Backend API",
                "schema_version": SCHEMA_VERSION,
                "frontend_mounted": False,
                "openapi_url": "/openapi.json",
                "health_url": "/api/v1/health",
            }

    return app
