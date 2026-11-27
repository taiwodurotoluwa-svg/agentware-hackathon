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
    return create_app(cfg, step_delay_sec=step_delay_sec, runner_mode="sim"), cfg


async def _wait_for_run_status(client: httpx.AsyncClient, run_id: str, targets: set[str], timeout: float = 8.0) -> dict:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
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
        done2 = await _wait_for_run_status(client, run2, {"COMPLETED"})
        assert done2["items_processed"] == done2["items_total"] == 7


@pytest.mark.asyncio
async def test_non_empty_vault_bit_for_bit_rollback_and_resume_no_double_count(tmp_path: Path) -> None:
    """Regression #1 (C1 & M4): bit-for-bit rollback on a NON-EMPTY vault + clean resume counts."""
    from litsentinel.vault.db import compute_vault_manifest_sha256, db_session, utc_now_iso

    app, cfg = _make_app(tmp_path, step_delay_sec=0.14)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        # 1. Complete Run 1 so vault has papers, alerts, deadlines, digest/latest.json, references.bib
        r1 = (
            await client.post(
                "/api/v1/patrol/start",
                headers=UI_JSON_HEADERS,
                json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": True},
            )
        ).json()["run_id"]
        await _wait_for_run_status(client, r1, {"COMPLETED"})
        assert (cfg.digest_dir / "latest.json").exists()
        assert (cfg.vault_root / "deadlines.md").exists()
        pre_run2_manifest = compute_vault_manifest_sha256(cfg.vault_root)

        # 2. Start Run 2 on the NON-EMPTY vault (fresh=False)
        r2 = (
            await client.post(
                "/api/v1/patrol/start",
                headers=UI_JSON_HEADERS,
                json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": False},
            )
        ).json()["run_id"]
        await asyncio.sleep(0.22)

        # Simulate a brand-new mid-run commit (new paper + new markdown file) before rolling back
        async with app.state.kill_coordinator.commit_mutex:
            with db_session(cfg.vault_db_path) as conn:
                conn.execute(
                    """
                    INSERT INTO artifacts (
                        artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at
                    ) VALUES ('art_mid_run2', ?, 'pdf', 'watch_folder', 'mid.pdf', 'mid_sha_999', 'PROCESSED', ?)
                    """,
                    (r2, utc_now_iso()),
                )
                conn.execute(
                    """
                    INSERT INTO papers (
                        paper_id, artifact_id, citekey, title, added_at
                    ) VALUES ('pap_mid_run2', 'art_mid_run2', 'midrun_2026_temp', 'Mid Run Paper', ?)
                    """,
                    (utc_now_iso(),),
                )
            (cfg.papers_dir / "midrun_2026_temp.md").write_text("# mid run temp\n", encoding="utf-8")

        assert compute_vault_manifest_sha256(cfg.vault_root) != pre_run2_manifest

        # 3. Kill Run 2 with Mode 2 (halt_and_rollback_run) on NON-EMPTY vault!
        kill_res = await client.post(
            "/api/v1/kill",
            headers=UI_JSON_HEADERS,
            json={"run_id": r2, "mode": "halt_and_rollback_run", "reason": "non_empty_rollback_test"},
        )
        assert kill_res.status_code == 200
        tomb = kill_res.json()
        assert tomb["bit_for_bit_restored"] is True
        assert tomb["pre_manifest_sha256"] == pre_run2_manifest
        assert tomb["post_manifest_sha256"] == pre_run2_manifest
        assert tomb["sqlite_integrity_ok"] is True
        assert tomb["audit_chain_valid"] is True
        assert not (cfg.papers_dir / "midrun_2026_temp.md").exists()
        assert (cfg.papers_dir / "smith_2026_agents.md").exists()
        assert (cfg.digest_dir / "latest.json").exists()

        # Verify rollback_verified = True in control.db
        runs_map = {r["run_id"]: r for r in (await client.get("/api/v1/runs")).json()["runs"]}
        assert runs_map[r2]["rollback_verified"] is True

        # 4. Reset & Resume Run 2 -> items_processed must equal items_total (7/7, NOT 8/7!)
        await client.post("/api/v1/kill/reset", headers=UI_JSON_HEADERS, json={})
        res = await client.post(f"/api/v1/runs/{r2}/resume", headers=UI_JSON_HEADERS, json={})
        assert res.status_code == 200
        assert res.json()["remaining_items"] == 7
        done2 = await _wait_for_run_status(client, r2, {"COMPLETED"})
        assert done2["items_processed"] == done2["items_total"] == 7
        assert (await client.get(f"/api/v1/runs/{r2}/audit/verify")).json()["valid"] is True


@pytest.mark.asyncio
async def test_external_kill_switch_file_seals_run_audit_queue_and_sse(tmp_path: Path) -> None:
    """Regression #2 (C2): touching vault/.KILL_SWITCH directly seals KILLED, audit, queue & SSE."""
    app, cfg = _make_app(tmp_path, step_delay_sec=0.14)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        start = await client.post(
            "/api/v1/patrol/start",
            headers=UI_JSON_HEADERS,
            json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": True},
        )
        run_id = start.json()["run_id"]

        received_events: list[str] = []

        async def _consume_sse() -> None:
            async with client.stream("GET", f"/api/v1/runs/{run_id}/stream") as resp:
                assert resp.status_code == 200
                async for line in resp.aiter_lines():
                    if line.startswith("event: "):
                        received_events.append(line.split("event: ", 1)[1].strip())

        sse_task = asyncio.create_task(_consume_sse())
        await asyncio.sleep(0.18)

        # Touch .KILL_SWITCH directly on disk — NO POST /api/v1/kill!
        cfg.kill_switch_file.write_text("external_file_kill\n", encoding="utf-8")

        killed_run = await _wait_for_run_status(client, run_id, {"KILLED"}, timeout=5.0)
        await asyncio.wait_for(sse_task, timeout=5.0)

        assert killed_run["status"] == "KILLED"
        assert killed_run["kill_surface"] == "file"

        health = (await client.get("/api/v1/health")).json()
        assert health["active_run_id"] is None
        assert health["kill_latched"] is True

        # No queue rows stranded in IN_PROGRESS
        from litsentinel.vault.db import db_session

        with db_session(cfg.control_db_path) as conn:
            stuck = conn.execute(
                "SELECT COUNT(*) FROM patrol_queue WHERE run_id = ? AND status = 'IN_PROGRESS'",
                (run_id,),
            ).fetchone()[0]
        assert stuck == 0

        # Audit log sealed with KILL_SWITCH_EXECUTED and valid chain
        audit_entries = (await client.get(f"/api/v1/runs/{run_id}/audit")).json()
        assert any(e["event_type"] == "KILL_SWITCH_EXECUTED" for e in audit_entries)
        assert (await client.get(f"/api/v1/runs/{run_id}/audit/verify")).json()["valid"] is True

        # Live SSE received snapshot, audit, and terminal cleanly
        assert "snapshot" in received_events
        assert "audit" in received_events
        assert "terminal" in received_events


@pytest.mark.asyncio
async def test_concurrent_audit_chain_approvals_during_active_run(tmp_path: Path) -> None:
    """Regression #3 (C3): concurrent /approvals/{id}/decide during active run never forks SHA-256 chain."""
    app, cfg = _make_app(tmp_path, step_delay_sec=0.10)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        start = await client.post(
            "/api/v1/patrol/start",
            headers=UI_JSON_HEADERS,
            json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": True},
        )
        run_id = start.json()["run_id"]

        # Create 3 pending approvals tied to the currently RUNNING patrol
        appr_ids = [f"appr_conc_{i}" for i in range(3)]
        for aid in appr_ids:
            app.state.control_store.create_approval(
                approval_id=aid,
                run_id=run_id,
                artifact_id=None,
                tool_name="send_external_email",
                proposed_action=f"Concurrent draft {aid}",
                payload={"to": "editor@example.org", "subject": f"Test {aid}", "body": "Body"},
                rationale="Concurrency audit test",
                tier=2,
            )

        # Decide all 3 concurrently WHILE the patrol runner is actively appending to the same audit log!
        responses = await asyncio.gather(
            *[
                client.post(
                    f"/api/v1/approvals/{aid}/decide",
                    headers=UI_JSON_HEADERS,
                    json={"decision": "APPROVE", "note": f"Approved {aid}"},
                )
                for aid in appr_ids
            ]
        )
        assert all(r.status_code == 200 for r in responses)

        await _wait_for_run_status(client, run_id, {"COMPLETED"})
        audit_entries = (await client.get(f"/api/v1/runs/{run_id}/audit")).json()
        assert [e["seq"] for e in audit_entries] == list(range(len(audit_entries)))
        verify = (await client.get(f"/api/v1/runs/{run_id}/audit/verify")).json()
        assert verify["valid"] is True
        assert verify["checked_entries"] == len(audit_entries)


@pytest.mark.asyncio
async def test_delete_vault_record_approval_cascade_and_traversal_block(tmp_path: Path) -> None:
    """Regression #5 (C6): delete_vault_record archives .md, cascades SQLite FKs, and blocks traversal."""
    from litsentinel.vault.db import check_sqlite_integrity, db_session

    app, cfg = _make_app(tmp_path, step_delay_sec=0.02)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        run_id = (
            await client.post(
                "/api/v1/patrol/start",
                headers=UI_JSON_HEADERS,
                json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": True},
            )
        ).json()["run_id"]
        await _wait_for_run_status(client, run_id, {"COMPLETED"})
        assert (cfg.papers_dir / "smith_2026_agents.md").exists()

        # 1. Unsafe traversal citekey MUST be rejected with 400
        app.state.control_store.create_approval(
            approval_id="appr_del_evil",
            run_id=run_id,
            artifact_id=None,
            tool_name="delete_vault_record",
            proposed_action="Evil traversal delete",
            payload={"citekey": "../evil"},
            rationale="Adversarial test",
            tier=2,
        )
        evil_res = await client.post(
            "/api/v1/approvals/appr_del_evil/decide",
            headers=UI_JSON_HEADERS,
            json={"decision": "APPROVE", "note": "Should fail"},
        )
        assert evil_res.status_code == 400

        # 2. Valid citekey with dependent claims/references/alerts MUST cascade cleanly
        app.state.control_store.create_approval(
            approval_id="appr_del_smith",
            run_id=run_id,
            artifact_id=None,
            tool_name="delete_vault_record",
            proposed_action="Remove smith_2026_agents",
            payload={"citekey": "smith_2026_agents"},
            rationale="Operator-approved removal",
            tier=2,
        )
        ok_res = await client.post(
            "/api/v1/approvals/appr_del_smith/decide",
            headers=UI_JSON_HEADERS,
            json={"decision": "APPROVE", "note": "Confirmed deletion"},
        )
        assert ok_res.status_code == 200
        body = ok_res.json()
        assert body["execution_status"] == "EXECUTED"
        assert body["execution_artifact_path"] == "vault/archive_deleted/smith_2026_agents.md"
        assert (cfg.archive_deleted_dir / "smith_2026_agents.md").exists()
        assert not (cfg.papers_dir / "smith_2026_agents.md").exists()

        # Verify SQLite cascade removed paper + dependent rows cleanly and integrity holds
        with db_session(cfg.vault_db_path) as conn:
            assert conn.execute("SELECT COUNT(*) FROM papers WHERE citekey = 'smith_2026_agents'").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM claims WHERE paper_id = 'pap_smith_2026'").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM paper_references WHERE paper_id = 'pap_smith_2026'").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM cited_retraction_alerts WHERE paper_id = 'pap_smith_2026'").fetchone()[0] == 0
        assert check_sqlite_integrity(cfg.vault_db_path)
        overview = (await client.get("/api/v1/vault/overview")).json()
        assert "smith_2026_agents" not in overview["bibtex"]


@pytest.mark.asyncio
async def test_live_sse_stream_all_six_canonical_events(tmp_path: Path) -> None:
    """Regression #6 (M5): live SSE stream on RUNNING patrol emits all 6 event types + RUN_COMPLETED."""
    app, _cfg = _make_app(tmp_path, step_delay_sec=0.05)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        run_id = (
            await client.post(
                "/api/v1/patrol/start",
                headers=UI_JSON_HEADERS,
                json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": True},
            )
        ).json()["run_id"]

        seen_events: list[str] = []
        raw_chunks: list[str] = []
        async with client.stream("GET", f"/api/v1/runs/{run_id}/stream") as resp:
            assert resp.status_code == 200
            async for line in resp.aiter_lines():
                raw_chunks.append(line)
                if line.startswith("event: "):
                    seen_events.append(line.split("event: ", 1)[1].strip())

        for expected_event in ("snapshot", "stage", "audit", "budget", "vault_updated", "terminal"):
            assert expected_event in seen_events, f"Missing SSE event '{expected_event}' in {seen_events}"
        full_stream = "\n".join(raw_chunks)
        assert "RUN_COMPLETED" in full_stream
        assert seen_events[-1] == "terminal"


@pytest.mark.asyncio
async def test_live_artifact_fresh_guard_kill_guards_and_upload_safety(tmp_path: Path) -> None:
    """Regressions #7 (M3), #8 (C7), M7 (Windows reserved/duplicate upload), and M1 (error scrub)."""
    from litsentinel.vault.db import db_session, utc_now_iso

    cfg = Settings.from_root(tmp_path)
    cfg.extra_secret_values = ["UltraSecretRuntimeKey_998877"]
    app = create_app(cfg, step_delay_sec=0.02, runner_mode="sim")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        # 1. Windows reserved upload name (incl. multi-dot CON.foo.txt, M3) + collision disambiguation (M7)
        res_con = await client.post(
            "/api/v1/inbox/upload",
            headers={"X-LitSentinel-Client": "ui"},
            files={"file": ("CON.txt", b"first memo", "text/plain")},
        )
        assert res_con.status_code == 200
        name1 = res_con.json()["queued_filename"]
        assert name1.lower() == "file_con.txt"

        res_multidot = await client.post(
            "/api/v1/inbox/upload",
            headers={"X-LitSentinel-Client": "ui"},
            files={"file": ("CON.foo.txt", b"multidot memo", "text/plain")},
        )
        assert res_multidot.status_code == 200
        assert res_multidot.json()["queued_filename"].lower().startswith("file_con.foo")

        # 2F: Valid UTF-8 file with multi-byte char (— = 3 bytes) straddling byte 4095..4097 MUST pass!
        utf8_boundary = (b"a" * 4095) + "—boundary ok".encode("utf-8")
        res_utf8 = await client.post(
            "/api/v1/inbox/upload",
            headers={"X-LitSentinel-Client": "ui"},
            files={"file": ("utf8_edge.txt", utf8_boundary, "text/plain")},
        )
        assert res_utf8.status_code == 200

        res_dup = await client.post(
            "/api/v1/inbox/upload",
            headers={"X-LitSentinel-Client": "ui"},
            files={"file": ("CON.txt", b"second memo", "text/plain")},
        )
        assert res_dup.status_code == 200
        name2 = res_dup.json()["queued_filename"]
        assert name2 != name1
        assert (cfg.inbox_root / "uploads" / name1).read_bytes() == b"first memo"
        assert (cfg.inbox_root / "uploads" / name2).read_bytes() == b"second memo"

        # 2. HTTPException detail scrubbing (M1)
        secret_404 = await client.get("/api/v1/quarantine/UltraSecretRuntimeKey_998877")
        assert secret_404.status_code == 404
        assert "UltraSecretRuntimeKey_998877" not in secret_404.text
        assert "[REDACTED_SECRET]" in secret_404.text

        # 3. Complete a run, then verify POST /api/v1/kill guards (Regression #8 / C7)
        run1 = (
            await client.post(
                "/api/v1/patrol/start",
                headers=UI_JSON_HEADERS,
                json={"mode": "sandbox", "provider": "deterministic-offline", "fresh": True},
            )
        ).json()["run_id"]
        await _wait_for_run_status(client, run1, {"COMPLETED"})

        kill_unknown = await client.post(
            "/api/v1/kill",
            headers=UI_JSON_HEADERS,
            json={"run_id": "patrol_nonexistent", "mode": "halt_keep_checkpoints", "reason": "test"},
        )
        assert kill_unknown.status_code == 404

        kill_completed = await client.post(
            "/api/v1/kill",
            headers=UI_JSON_HEADERS,
            json={"run_id": run1, "mode": "halt_and_rollback_run", "reason": "should_reject"},
        )
        assert kill_completed.status_code == 409
        # Vault and COMPLETED run status MUST be untouched
        assert (await client.get("/api/v1/vault/overview")).json()["counts"]["papers"] == 2
        runs_map = {r["run_id"]: r for r in (await client.get("/api/v1/runs")).json()["runs"]}
        assert runs_map[run1]["status"] == "COMPLETED"

        # 4. Live-artifact protection on fresh=True AND /sandbox/reset (Regression #7 / M3)
        with db_session(cfg.vault_db_path) as conn:
            conn.execute(
                """
                INSERT INTO artifacts (
                    artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at
                ) VALUES ('art_live_arxiv', ?, 'pdf', 'arxiv', 'https://arxiv.org/abs/2601.99999', 'live_sha_1', 'PROCESSED', ?)
                """,
                (run1, utc_now_iso()),
            )

        fresh_blocked = await client.post(
            "/api/v1/patrol/start",
            headers=UI_JSON_HEADERS,
            json={"mode": "sandbox", "fresh": True},
        )
        assert fresh_blocked.status_code == 409

        reset_blocked = await client.post("/api/v1/sandbox/reset", headers=UI_JSON_HEADERS, json={})
        assert reset_blocked.status_code == 409
