"""Warm single-worker ParserSupervisor (R-02).

Architectural invariants:
- Maintains ONE warm reusable 'spawn' worker process pre-importing fitz/bs4 (eliminates 1-2.5s
  Windows cold-start per item; normal parse <30ms).
- Passes input path and receives output via temp JSON file + lightweight Pipe signal
  (NEVER multiprocessing.Queue for 2 MB payloads -> zero parent Queue.get() deadlock on terminate!).
- Enforces strict 10s wall timeout and instant terminate_active() (<200ms) for Kill Switch.
"""

from __future__ import annotations

import asyncio
import json
import multiprocessing
import os
import tempfile
import time
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any


def _worker_main(conn: Connection) -> None:
    """Long-lived isolated worker loop pre-importing PyMuPDF & BeautifulSoup once."""
    # Pre-import heavy C/parsing libs inside the warm worker
    import pymupdf  # noqa: F401
    from bs4 import BeautifulSoup  # noqa: F401

    from litsentinel.ingest.sanitizers import parse_artifact_file

    conn.send({"ready": True, "pid": os.getpid()})

    while True:
        try:
            req = conn.recv()
        except (EOFError, OSError):
            break

        if not isinstance(req, dict) or req.get("cmd") == "shutdown":
            break

        out_path = Path(req["out_path"])
        try:
            if req.get("cmd") == "sleep_test":
                time.sleep(float(req.get("seconds", 5.0)))
                payload: dict[str, Any] = {"ok": True, "result": {"status": "PROCESSED"}}
            else:
                target = Path(req["file_path"])
                modality = req.get("modality")
                result = parse_artifact_file(target, modality=modality)
                payload = {"ok": True, "result": result}
        except Exception as exc:
            payload = {"ok": False, "error": str(exc)}

        out_path.write_text(json.dumps(payload, ensure_ascii=True), encoding="utf-8")
        try:
            conn.send({"done": True, "out_path": str(out_path)})
        except (BrokenPipeError, OSError):
            break


class ParserSupervisor:
    """Manages one warm isolated worker with temp-JSON IPC, 10s cap, and sub-200ms kill."""

    def __init__(self, *, default_timeout_sec: float = 10.0) -> None:
        self.default_timeout_sec = default_timeout_sec
        self._ctx = multiprocessing.get_context("spawn")
        self._proc: multiprocessing.Process | None = None
        self._parent_conn: Connection | None = None
        self._worker_pid: int | None = None
        self._in_flight: bool = False
        self._call_lock = asyncio.Lock()

    @property
    def worker_pid(self) -> int | None:
        if self._proc is not None and self._proc.is_alive():
            return self._worker_pid
        return None

    def _ensure_started_sync(self) -> None:
        if self._proc is not None and self._proc.is_alive() and self._parent_conn is not None:
            return
        self._cleanup_sync()
        parent_conn, child_conn = self._ctx.Pipe(duplex=True)
        proc = self._ctx.Process(target=_worker_main, args=(child_conn,), daemon=True)
        proc.start()
        child_conn.close()

        if not parent_conn.poll(15.0):
            proc.terminate()
            proc.join(0.2)
            if proc.is_alive():
                proc.kill()
            parent_conn.close()
            raise RuntimeError("ParserSupervisor warm worker failed to start within 15s")

        hello = parent_conn.recv()
        self._proc = proc
        self._parent_conn = parent_conn
        self._worker_pid = int(hello.get("pid", proc.pid or 0))

    def _cleanup_sync(self) -> bool:
        terminated = False
        if self._parent_conn is not None:
            try:
                self._parent_conn.close()
            except OSError:
                pass
            self._parent_conn = None

        if self._proc is not None:
            if self._proc.is_alive():
                self._proc.terminate()
                self._proc.join(0.10)
                if self._proc.is_alive():
                    self._proc.kill()
                    self._proc.join(0.10)
                terminated = True
            self._proc = None
        self._worker_pid = None
        self._in_flight = False
        return terminated

    def terminate_active(self) -> bool:
        """Hard-kill the worker immediately (KillCoordinator callback; <200ms)."""
        if self._proc is not None and self._proc.is_alive():
            return self._cleanup_sync()
        return False

    def close(self) -> None:
        """Graceful shutdown of the warm worker."""
        if self._parent_conn is not None and self._proc is not None and self._proc.is_alive():
            try:
                self._parent_conn.send({"cmd": "shutdown"})
                self._proc.join(0.2)
            except OSError:
                pass
        self._cleanup_sync()

    def _run_request_sync(self, req: dict[str, Any], timeout_sec: float) -> dict[str, Any]:
        self._ensure_started_sync()
        assert self._parent_conn is not None

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", prefix="litsentinel_parse_", delete=False
        ) as tf:
            out_path = Path(tf.name)

        req_payload = dict(req)
        req_payload["out_path"] = str(out_path)
        self._in_flight = True
        try:
            self._parent_conn.send(req_payload)
            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                if self._parent_conn is None or self._proc is None or not self._proc.is_alive():
                    return {
                        "status": "QUARANTINED",
                        "modality": req.get("modality") or "unknown",
                        "clean_text": "",
                        "pages": [],
                        "stripped_payloads": [],
                        "risk_score": 1.0,
                        "tainted": True,
                        "rules_triggered": ["ERR_WORKER_TERMINATED"],
                        "quarantine_reason": "Parser worker terminated mid-parse",
                        "metadata": {},
                        "error_code": "ERR_WORKER_TERMINATED",
                    }
                if self._parent_conn.poll(0.02):
                    self._parent_conn.recv()
                    data = json.loads(out_path.read_text(encoding="utf-8"))
                    if not data.get("ok"):
                        raise RuntimeError(data.get("error", "Unknown worker error"))
                    return dict(data["result"])

            # Timeout exceeded -> hard terminate worker (<200ms) and lazily respawn next time!
            self._cleanup_sync()
            return {
                "status": "QUARANTINED",
                "modality": req.get("modality") or "unknown",
                "clean_text": "",
                "pages": [],
                "stripped_payloads": [],
                "risk_score": 1.0,
                "tainted": True,
                "rules_triggered": ["ERR_PARSER_TIMEOUT"],
                "quarantine_reason": f"Parser exceeded {timeout_sec:.1f}s wall timeout (possible decompression/CPU bomb)",
                "metadata": {},
                "error_code": "ERR_PARSER_TIMEOUT",
            }
        finally:
            self._in_flight = False
            out_path.unlink(missing_ok=True)

    async def parse_file(
        self,
        file_path: Path,
        *,
        modality: str | None = None,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Parse an untrusted artifact file inside the warm isolated worker without blocking asyncio."""
        async with self._call_lock:
            return await asyncio.to_thread(
                self._run_request_sync,
                {"cmd": "parse", "file_path": str(file_path.resolve()), "modality": modality},
                timeout_sec or self.default_timeout_sec,
            )

    async def run_sleep_test(self, seconds: float, *, timeout_sec: float = 0.25) -> dict[str, Any]:
        """Deterministic helper for pytest to verify timeout termination and lazy respawn."""
        async with self._call_lock:
            return await asyncio.to_thread(
                self._run_request_sync,
                {"cmd": "sleep_test", "seconds": seconds},
                timeout_sec,
            )
