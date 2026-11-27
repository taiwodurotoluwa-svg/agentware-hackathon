"""Warm single-worker ParserSupervisor (R-02, crash/race/cancellation hardened).

Architectural & concurrency invariants:
- Maintains ONE warm reusable 'spawn' worker process pre-importing pymupdf/bs4 (eliminates 1-2.5s
  Windows cold-start per item; normal parse <30ms).
- Passes input path and receives output via temp JSON file + lightweight Pipe signal
  (NEVER multiprocessing.Queue for 2 MB payloads -> zero parent Queue.get() deadlock on terminate!).
- Serializes all sync pipe operations on a dedicated single-thread executor + threading.Lock +
  kill_generation epoch so Kill Switch (`terminate_active`) NEVER races startup or causes
  NoneType/handle-closed errors, and asyncio task cancellation NEVER interleaves IPC replies!
- Catches worker EOFError/BrokenPipeError/SIGSEGV and Python worker crashes cleanly as QUARANTINED.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import multiprocessing
import os
import tempfile
import threading
import time
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any


def _worker_main(conn: Connection) -> None:
    """Long-lived isolated worker loop pre-importing PyMuPDF & BeautifulSoup once."""
    import pymupdf  # noqa: F401
    from bs4 import BeautifulSoup  # noqa: F401

    from litsentinel.ingest.sanitizers import parse_artifact_file

    try:
        conn.send({"ready": True, "pid": os.getpid()})
    except (BrokenPipeError, EOFError, OSError):
        return

    while True:
        try:
            req = conn.recv()
        except (EOFError, BrokenPipeError, OSError):
            break

        if not isinstance(req, dict) or req.get("cmd") == "shutdown":
            break

        cmd = req.get("cmd")
        out_path = Path(req["out_path"])
        try:
            if cmd == "sleep_test":
                time.sleep(float(req.get("seconds", 5.0)))
                payload: dict[str, Any] = {"ok": True, "result": {"status": "PROCESSED"}}
            elif cmd == "crash_test":
                # Simulate hard C-level SIGSEGV / OOM death mid-parse (for crash-isolation pytest)
                os._exit(139)
            elif cmd == "exception_test":
                raise RecursionError("simulated deeply nested parser exception")
            else:
                target = Path(req["file_path"])
                modality = req.get("modality")
                result = parse_artifact_file(target, modality=modality)
                payload = {"ok": True, "result": result}
        except Exception as exc:
            payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

        try:
            out_path.write_text(json.dumps(payload, ensure_ascii=True), encoding="utf-8")
            conn.send({"done": True, "out_path": str(out_path)})
        except (BrokenPipeError, EOFError, OSError):
            break


def _quarantined_worker_result(modality: str, code: str, reason: str) -> dict[str, Any]:
    return {
        "status": "QUARANTINED",
        "modality": modality or "unknown",
        "clean_text": "",
        "pages": [],
        "stripped_payloads": [],
        "risk_score": 1.0,
        "tainted": True,
        "rules_triggered": [code],
        "quarantine_reason": reason,
        "metadata": {},
        "error_code": code,
    }


def _safe_unlink(path: Path) -> None:
    """Windows-safe best-effort temp-file cleanup (retries briefly on transient PermissionError)."""
    for attempt in range(4):
        try:
            path.unlink(missing_ok=True)
            return
        except OSError:
            if attempt < 3:
                time.sleep(0.02)


class ParserSupervisor:
    """Manages one warm isolated worker with thread-safe kill_generation, 10s cap & crash isolation."""

    def __init__(self, *, default_timeout_sec: float = 10.0) -> None:
        self.default_timeout_sec = default_timeout_sec
        self._ctx = multiprocessing.get_context("spawn")
        self._state_lock = threading.Lock()
        self._proc: multiprocessing.Process | None = None
        self._parent_conn: Connection | None = None
        self._worker_pid: int | None = None
        self._kill_generation: int = 0
        self._call_lock = asyncio.Lock()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="litsentinel_parser")
        self._closed = False

    @property
    def worker_pid(self) -> int | None:
        with self._state_lock:
            if self._proc is not None and self._proc.is_alive():
                return self._worker_pid
            return None

    def _cleanup_locked(self) -> bool:
        """Must be called while holding self._state_lock."""
        terminated = False
        conn = self._parent_conn
        proc = self._proc
        self._parent_conn = None
        self._proc = None
        self._worker_pid = None

        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

        if proc is not None:
            if proc.is_alive():
                try:
                    proc.terminate()
                    proc.join(0.10)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(0.10)
                except OSError:
                    pass
                terminated = True
            else:
                try:
                    proc.join(0.05)
                except OSError:
                    pass
        return terminated

    def _cleanup_sync(self) -> bool:
        with self._state_lock:
            return self._cleanup_locked()

    def _ensure_started_sync(self, expected_gen: int) -> tuple[multiprocessing.Process, Connection] | None:
        """Ensure warm worker is alive; registers proc BEFORE waiting so Kill Switch never misses startup."""
        with self._state_lock:
            if self._kill_generation != expected_gen:
                return None
            if self._proc is not None and self._proc.is_alive() and self._parent_conn is not None:
                return self._proc, self._parent_conn
            self._cleanup_locked()

            parent_conn, child_conn = self._ctx.Pipe(duplex=True)
            proc = self._ctx.Process(target=_worker_main, args=(child_conn,), daemon=True)
            proc.start()
            child_conn.close()
            # Publish immediately while locked so terminate_active() catches startup kills!
            self._proc = proc
            self._parent_conn = parent_conn
            self._worker_pid = proc.pid

        startup_deadline = time.monotonic() + 15.0
        while time.monotonic() < startup_deadline:
            with self._state_lock:
                if self._kill_generation != expected_gen or self._proc is not proc or self._parent_conn is not parent_conn:
                    return None
                if not proc.is_alive():
                    self._cleanup_locked()
                    return None
            try:
                ready = parent_conn.poll(0.05)
            except (EOFError, BrokenPipeError, OSError, ValueError):
                self._cleanup_sync()
                return None

            if ready:
                try:
                    hello = parent_conn.recv()
                except (EOFError, BrokenPipeError, OSError, ValueError):
                    self._cleanup_sync()
                    return None
                with self._state_lock:
                    if self._kill_generation != expected_gen or self._proc is not proc:
                        self._cleanup_locked()
                        return None
                    self._worker_pid = int(hello.get("pid", proc.pid or 0))
                    return proc, parent_conn

        self._cleanup_sync()
        return None

    def terminate_active(self) -> bool:
        """Hard-kill the worker immediately (KillCoordinator callback; thread-safe, <200ms)."""
        with self._state_lock:
            self._kill_generation += 1
            return self._cleanup_locked()

    def close(self) -> None:
        """Graceful shutdown of the warm worker and single-thread executor."""
        with self._state_lock:
            self._closed = True
            self._kill_generation += 1
            conn = self._parent_conn
            proc = self._proc
            if conn is not None and proc is not None and proc.is_alive():
                try:
                    conn.send({"cmd": "shutdown"})
                    proc.join(0.20)
                except (BrokenPipeError, OSError, ValueError):
                    pass
            self._cleanup_locked()
        self._executor.shutdown(wait=False)

    def _run_request_sync(self, req: dict[str, Any], timeout_sec: float, expected_gen: int) -> dict[str, Any]:
        modality = str(req.get("modality") or "unknown")
        started = self._ensure_started_sync(expected_gen)
        if started is None:
            return _quarantined_worker_result(
                modality, "ERR_WORKER_TERMINATED", "Parser worker terminated or failed during startup"
            )
        proc, conn = started

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", prefix="litsentinel_parse_", delete=False
        ) as tf:
            out_path = Path(tf.name)

        req_payload = dict(req)
        req_payload["out_path"] = str(out_path)
        try:
            try:
                conn.send(req_payload)
            except (BrokenPipeError, EOFError, OSError, ValueError):
                self._cleanup_sync()
                return _quarantined_worker_result(
                    modality, "ERR_WORKER_TERMINATED", "Parser worker pipe broken while dispatching request"
                )

            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                with self._state_lock:
                    if self._kill_generation != expected_gen or self._proc is not proc:
                        return _quarantined_worker_result(
                            modality, "ERR_WORKER_TERMINATED", "Parser worker terminated mid-parse"
                        )
                try:
                    has_msg = conn.poll(0.02)
                except (EOFError, BrokenPipeError, OSError, ValueError):
                    self._cleanup_sync()
                    return _quarantined_worker_result(
                        modality, "ERR_WORKER_TERMINATED", "Parser worker pipe closed mid-parse"
                    )

                if has_msg:
                    try:
                        conn.recv()
                    except (EOFError, BrokenPipeError, OSError, ValueError):
                        self._cleanup_sync()
                        return _quarantined_worker_result(
                            modality, "ERR_WORKER_TERMINATED", "Parser worker crashed (EOF) mid-parse"
                        )
                    try:
                        data = json.loads(out_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError) as exc:
                        self._cleanup_sync()
                        return _quarantined_worker_result(
                            modality, "ERR_PARSER_CRASH", f"Unreadable worker output payload: {exc}"
                        )
                    if not data.get("ok"):
                        return _quarantined_worker_result(
                            modality,
                            "ERR_PARSER_CRASH",
                            f"Parser worker raised exception: {str(data.get('error', 'unknown'))[:300]}",
                        )
                    return dict(data["result"])

                if not proc.is_alive():
                    self._cleanup_sync()
                    return _quarantined_worker_result(
                        modality, "ERR_WORKER_TERMINATED", "Parser worker exited unexpectedly mid-parse"
                    )

            # Timeout exceeded -> hard terminate worker (<200ms) and lazily respawn next time!
            self._cleanup_sync()
            return _quarantined_worker_result(
                modality,
                "ERR_PARSER_TIMEOUT",
                f"Parser exceeded {timeout_sec:.1f}s wall timeout (possible decompression/CPU bomb)",
            )
        finally:
            _safe_unlink(out_path)

    async def _dispatch_async(self, req: dict[str, Any], timeout_sec: float) -> dict[str, Any]:
        """Serialize requests and guarantee cancellation kills/drains worker before unlocking."""
        async with self._call_lock:
            with self._state_lock:
                expected_gen = self._kill_generation
            loop = asyncio.get_running_loop()
            fut = loop.run_in_executor(
                self._executor,
                self._run_request_sync,
                req,
                timeout_sec,
                expected_gen,
            )
            try:
                return await asyncio.shield(fut)
            except asyncio.CancelledError:
                # Immediately terminate worker and wait for sync thread to unwind BEFORE releasing _call_lock!
                self.terminate_active()
                try:
                    await asyncio.wait_for(fut, timeout=1.5)
                except Exception:
                    pass
                raise

    async def parse_file(
        self,
        file_path: Path,
        *,
        modality: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Parse an untrusted artifact file inside the warm isolated worker without blocking asyncio."""
        return await self._dispatch_async(
            {"cmd": "parse", "file_path": str(file_path.resolve()), "modality": modality},
            timeout_sec or self.default_timeout_sec,
        )

    async def run_sleep_test(self, seconds: float, *, timeout_sec: float = 0.25) -> dict[str, Any]:
        """Deterministic helper for pytest to verify timeout termination and lazy respawn."""
        return await self._dispatch_async({"cmd": "sleep_test", "seconds": seconds}, timeout_sec)

    async def run_crash_test(self, *, timeout_sec: float = 2.0) -> dict[str, Any]:
        """Deterministic helper for pytest to verify C-level SIGSEGV/os._exit crash isolation."""
        return await self._dispatch_async({"cmd": "crash_test"}, timeout_sec)

    async def run_exception_test(self, *, timeout_sec: float = 2.0) -> dict[str, Any]:
        """Deterministic helper for pytest to verify Python RecursionError crash isolation."""
        return await self._dispatch_async({"cmd": "exception_test"}, timeout_sec)
