"""D1 API, SSE replay, Anti-CSRF/CSP, Two-Mode Kill Switch, Rollback & Approval E2E tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from litsentinel.api import create_app
from litsentinel.config import Settings

UI_JSON_HEADERS = {
    "X-LitSentinel-Client": "ui",
    "Content-Type": "application/json",
}


def _make_app(tmp_path: Path, step_delay_sec: float = 0.05):
    cfg = Settings.from_root(tmp_path)
    return create_app(cfg, step_delay_sec=step_delay_sec), cfg


async def _wait_for_run_status(client: httpx.AsyncClient, run_id: str, targets: set[str], timeout: float = 8.0) -> dict:
    deadline = asyncio.get_event_loop().time() + timeout
    while asyncio.get_event_loop().time() < deadline:
        res = await client.get("/api/v1/runs")
        assert res.status_code == 200
        body = res.json()
        for run in body["runs"]:
            if run["run_id"] == run_id and run["status"] in targets:
                return run
        await asyncio.sleep(0.05)
    raise AssertionError(f"Run {run_id} did not reach {targets} within {timeout}s")


@pytest.mark.asyncio
async def test_csp_anti_csrf_health_policy_and_upload(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        health = await client.get("/api/v1/health")
        assert health.status_code == 200
        csp = health.headers["content-security-policy"]
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "form-action 'self'" in csp
        assert health.json()["schema_version"] == "1.0"

        policy_res = await client.get("/api/v1/policy")
        assert policy_res.status_code == 200
        pol = policy_res.json()
        assert pol["locked_during_patrol"] is True
        assert len(pol["watchlist_sha256"]) == 64

        # Anti-CSRF checks
        no_hdr = await client.post("/api/v1/kill/reset", json={})
        assert no_hdr.status_code == 403

        bad_ctype = await client.post(
            "/api/v1/kill/reset",
            content="{}",
            headers={"X-LitSentinel-Client": "ui", "Content-Type": "text/plain"},
        )
        assert bad_ctype.status_code == 415

        # Live Judge Dropzone validation & XSS-safe filename sanitization
        bad_ext = await client.post(
            "/api/v1/inbox/upload",
            headers={"X-LitSentinel-Client": "ui"},
            files={"file": ("evil.exe", b"MZ...", "application/octet-stream")},
        )
        assert bad_ext.status_code == 400

        bad_pdf = await client.post(
            "/api/v1/inbox/upload",
            headers={"X-LitSentinel-Client": "ui"},
            files={"file": ("fake.pdf", b"not a pdf", "application/pdf")},
        )
        assert bad_pdf.status_code == 400

        good_txt = await client.post(
            "/api/v1/inbox/upload",
            headers={"X-LitSentinel-Client": "ui"},
            files={"file": ("<img src=x onerror=alert(1)>.txt", b"ICML 2027 deadline memo", "text/plain")},
        )
        assert good_txt.status_code == 200
        uploaded = good_txt.json()
        assert "<" not in uploaded["queued_filename"]
        assert uploaded["modality"] == "transcript"
        assert (cfg.inbox_root / "uploads" / uploaded["queued_filename"]).exists()


@pytest.mark.asyncio
async def test_full_patrol_sse_replay_tamper_and_approval_execution(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path, step_delay_sec=0.03)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        start = await client.post(
            "/api/v1/patrol/start",
            headers=UI_JSON_HEADERS,
            json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": True},
        )
        assert start.status_code == 200
        run_id = start.json()["run_id"]

        # Single-active-run lock must return 409 while RUNNING
        conflict = await client.post(
            "/api/v1/patrol/start",
            headers=UI_JSON_HEADERS,
            json={"mode": "sandbox"},
        )
        assert conflict.status_code == 409

        done = await _wait_for_run_status(client, run_id, {"COMPLETED"})
        assert done["items_processed"] == 7
        assert done["items_quarantined"] == 1

        # Locked /api/v1/runs envelope
        runs_res = await client.get("/api/v1/runs")
        assert runs_res.status_code == 200
        assert runs_res.json()["total"] == 1

        # Vault overview + Blast Radius + ICML 2027 deadline conflict
        overview = (await client.get("/api/v1/vault/overview")).json()
        assert len(overview["papers"]) == 2
        assert len(overview["retraction_alerts"]) == 1
        assert overview["retraction_alerts"][0]["detected_via"] == "retroactive_sweep"
        assert overview["blast_radius"][0]["affected_papers"] == ["smith_2026_agents"]
        assert overview["blast_radius"][0]["affected_claims_count"] == 1
        assert overview["deadlines"][0]["canonical_event_slug"] == "icml_2027_submission"
        assert overview["deadlines"][0]["status"] == "CONFLICT_NEEDS_REVIEW"
        assert "% [WARNING: CITES RETRACTED WORK" in overview["bibtex"]

        # Quarantine detail locked stripped_payloads[] shape
        q_list = (await client.get("/api/v1/quarantine")).json()
        assert len(q_list) == 1
        q_detail = (await client.get(f"/api/v1/quarantine/{q_list[0]['artifact_id']}")).json()
        first_payload = q_detail["stripped_payloads"][0]
        assert set(first_payload.keys()) == {"kind", "location", "raw_text", "rule"}
        assert first_payload["kind"] == "pdf_3tr"

        # Structured Morning Digest + Export routes
        digest = (await client.get("/api/v1/vault/digest/latest")).json()
        assert digest["counts"]["papers"] == 2
        assert "raw_markdown" in digest
        bib_export = await client.get("/api/v1/vault/export/bibtex")
        assert bib_export.status_code == 200
        assert "attachment;" in bib_export.headers["content-disposition"]

        # Audit verify + interactive 1-byte tamper simulation
        v_ok = (await client.get(f"/api/v1/runs/{run_id}/audit/verify")).json()
        assert v_ok["valid"] is True
        v_tamper = (
            await client.get(f"/api/v1/runs/{run_id}/audit/verify?simulate_tamper_seq=2")
        ).json()
        assert v_tamper["valid"] is False
        assert v_tamper["simulated"] is True
        assert v_tamper["broken_at_seq"] == 2
        assert v_tamper["cascading_invalid_count"] > 0

        # SSE replay with Last-Event-ID / after_seq on completed run emits snapshot + missed audit + terminal
        sse_res = await client.get(f"/api/v1/runs/{run_id}/stream?after_seq=5")
        assert sse_res.status_code == 200
        body_text = sse_res.text
        assert "event: snapshot" in body_text
        assert "id: 6\nevent: audit" in body_text
        assert "id: 2\nevent: audit" not in body_text
        assert "event: terminal" in body_text

        # Human Approval Gate Safe-Mode execution -> vault/outbox_approved/*.eml
        approvals = (await client.get("/api/v1/approvals")).json()
        assert len(approvals) == 1
        appr_id = approvals[0]["approval_id"]
        decided = await client.post(
            f"/api/v1/approvals/{appr_id}/decide",
            headers=UI_JSON_HEADERS,
            json={"decision": "APPROVE", "note": "Verified with advisor"},
        )
        assert decided.status_code == 200
        dec_json = decided.json()
        assert dec_json["status"] == "APPROVED"
        assert dec_json["execution_status"] == "EXECUTED"
        assert dec_json["execution_artifact_path"].startswith("vault/outbox_approved/")
        assert (cfg.project_root / dec_json["execution_artifact_path"]).exists()

        # Audit chain stays 100% valid after approval execution append
        assert (await client.get(f"/api/v1/runs/{run_id}/audit/verify")).json()["valid"] is True


@pytest.mark.asyncio
async def test_kill_switch_halt_resume_and_bit_for_bit_rollback(tmp_path: Path) -> None:
    app, cfg = _make_app(tmp_path, step_delay_sec=0.18)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        # --- Mode 1: halt_keep_checkpoints + idempotent /kill/reset + unbroken-chain Resume ---
        start1 = await client.post(
            "/api/v1/patrol/start",
            headers=UI_JSON_HEADERS,
            json={"mode": "sandbox", "fresh": True},
        )
        run1 = start1.json()["run_id"]
        await asyncio.sleep(0.30)

        kill1 = await client.post(
            "/api/v1/kill",
            headers=UI_JSON_HEADERS,
            json={"run_id": run1, "mode": "halt_keep_checkpoints", "reason": "operator_test"},
        )
        assert kill1.status_code == 200
        tomb1 = kill1.json()
        assert tomb1["killed"] is True
        assert tomb1["sqlite_integrity_ok"] is True
        assert tomb1["vault_files_clean"] is True
        assert tomb1["audit_chain_valid"] is True

        # Starting or resuming while kill_latched must return 423 Locked
        locked = await client.post(
            f"/api/v1/runs/{run1}/resume",
            headers=UI_JSON_HEADERS,
            json={},
        )
        assert locked.status_code == 423

        # Idempotent kill reset (safe to call twice)
        assert (await client.post("/api/v1/kill/reset", headers=UI_JSON_HEADERS, json={})).status_code == 200
        assert (await client.post("/api/v1/kill/reset", headers=UI_JSON_HEADERS, json={})).json()["kill_latched"] is False

        resumed = await client.post(
            f"/api/v1/runs/{run1}/resume",
            headers=UI_JSON_HEADERS,
            json={},
        )
        assert resumed.status_code == 200
        assert resumed.json()["remaining_items"] > 0

        await _wait_for_run_status(client, run1, {"COMPLETED"})
        audit_entries = (await client.get(f"/api/v1/runs/{run1}/audit")).json()
        event_types = [e["event_type"] for e in audit_entries]
        assert "KILL_SWITCH_EXECUTED" in event_types
        assert "RUN_RESUMED" in event_types
        assert "RUN_COMPLETED" in event_types
        assert (await client.get(f"/api/v1/runs/{run1}/audit/verify")).json()["valid"] is True

        # --- Mode 2: halt_and_rollback_run -> Bit-for-Bit Identical Vault + control.db preserved ---
        reset_res = await client.post("/api/v1/sandbox/reset", headers=UI_JSON_HEADERS, json={})
        assert reset_res.status_code == 200

        start2 = await client.post(
            "/api/v1/patrol/start",
            headers=UI_JSON_HEADERS,
            json={"mode": "sandbox", "fresh": False},
        )
        run2 = start2.json()["run_id"]
        # Wait until at least Paper #1 has been committed to vault.db & papers/
        for _ in range(30):
            if (cfg.papers_dir / "smith_2026_agents.md").exists():
                break
            await asyncio.sleep(0.05)
        assert (cfg.papers_dir / "smith_2026_agents.md").exists()

        kill2 = await client.post(
            "/api/v1/kill",
            headers=UI_JSON_HEADERS,
            json={"run_id": run2, "mode": "halt_and_rollback_run", "reason": "rollback_proof"},
        )
        assert kill2.status_code == 200
        tomb2 = kill2.json()
        assert tomb2["bit_for_bit_restored"] is True
        assert tomb2["pre_manifest_sha256"] == tomb2["post_manifest_sha256"]
        assert tomb2["sqlite_integrity_ok"] is True
        assert tomb2["audit_chain_valid"] is True

        # Orphan papers/*.md pruned AND vault.db restored to 0 papers, while control.db kept run2!
        assert not (cfg.papers_dir / "smith_2026_agents.md").exists()
        assert (await client.get("/api/v1/vault/overview")).json()["counts"]["papers"] == 0
        runs_after = (await client.get("/api/v1/runs")).json()["runs"]
        assert any(r["run_id"] == run2 and r["status"] == "KILLED" for r in runs_after)

        # All 7 patrol_queue rows reset back to PENDING so Resume won't skip rolled-back items!
        await client.post("/api/v1/kill/reset", headers=UI_JSON_HEADERS, json={})
        resume2 = await client.post(f"/api/v1/runs/{run2}/resume", headers=UI_JSON_HEADERS, json={})
        assert resume2.status_code == 200
        assert resume2.json()["remaining_items"] == 7
        await _wait_for_run_status(client, run2, {"COMPLETED"})
