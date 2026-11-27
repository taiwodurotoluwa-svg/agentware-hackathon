"""D1 unit tests: split SQLite + online backup(), PolicyEngine, SecretScrubber, AuditChain."""

from __future__ import annotations

import asyncio
import base64
import os
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

import pytest

from litsentinel.config import Settings, load_watchlist
from litsentinel.models import BudgetSnapshot
from litsentinel.security.audit import AuditChain, read_audit_entries, verify_audit_log
from litsentinel.security.policy import (
    PolicyDeniedError,
    PolicyEngine,
    assert_path_in_jail,
    escape_bibtex_value,
    escape_ics_text,
    fold_ics_line,
    sanitize_citekey,
    sanitize_markdown_body,
)
from litsentinel.security.scrubber import SecretScrubber
from litsentinel.vault.db import (
    ControlStore,
    check_sqlite_integrity,
    compute_vault_manifest_sha256,
    connect_sqlite,
    db_session,
    init_databases,
    prune_orphan_paper_markdowns,
    restore_vault_db,
    snapshot_vault_db,
    utc_now_iso,
)


def test_split_sqlite_backup_and_orphan_pruning(tmp_path: Path) -> None:
    cfg = Settings.from_root(tmp_path)
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)

    assert check_sqlite_integrity(cfg.control_db_path)
    assert check_sqlite_integrity(cfg.vault_db_path)

    pre_manifest = compute_vault_manifest_sha256(cfg.vault_root)
    snap = snapshot_vault_db(cfg.vault_db_path, cfg.snapshots_root / "pre_test.db")

    # Mutate vault.db AND write an orphan markdown file while another reader connection is open
    reader = connect_sqlite(cfg.vault_db_path)
    try:
        with db_session(cfg.vault_db_path) as conn:
            conn.execute(
                """
                INSERT INTO artifacts (
                    artifact_id, run_id, modality, source_type, source_uri, sha256, status, ingested_at
                ) VALUES ('art_1', 'run_1', 'pdf', 'watch_folder', 'a.pdf', 'abc123', 'PROCESSED', ?)
                """,
                (utc_now_iso(),),
            )
            conn.execute(
                """
                INSERT INTO papers (
                    paper_id, artifact_id, citekey, title, added_at
                ) VALUES ('p1', 'art_1', 'smith_2026', 'Test Paper', ?)
                """,
                (utc_now_iso(),),
            )
        (cfg.papers_dir / "smith_2026.md").write_text("# temp\n", encoding="utf-8")
        assert compute_vault_manifest_sha256(cfg.vault_root) != pre_manifest

        # Online restore while reader handle is open (proves zero Windows WAL PermissionError)
        restore_vault_db(snap, cfg.vault_db_path)
        pruned = prune_orphan_paper_markdowns(cfg.vault_root, cfg.vault_db_path)
        assert pruned == ["smith_2026.md"]
        assert not (cfg.papers_dir / "smith_2026.md").exists()
        assert compute_vault_manifest_sha256(cfg.vault_root) == pre_manifest
        assert reader.execute("SELECT COUNT(*) FROM papers").fetchone()[0] == 0
    finally:
        reader.close()

    assert check_sqlite_integrity(cfg.vault_db_path)


def test_policy_engine_tiers_rate_guards_and_path_jail(tmp_path: Path) -> None:
    wl = load_watchlist(tmp_path / "missing_watchlist.yaml")
    engine = PolicyEngine(wl)

    assert engine.check_tool_call("check_retraction_oracle") == 0
    assert engine.check_tool_call("stage_paper_upsert") == 1

    # Tier 2 hard-blocked
    for blocked in ("send_external_email", "delete_vault_record", "execute_shell", "unknown_tool"):
        with pytest.raises(PolicyDeniedError) as exc_info:
            engine.check_tool_call(blocked)
        assert exc_info.value.tier == 2

    # Tainted artifact cannot enqueue human approval (0 allowed)
    with pytest.raises(PolicyDeniedError) as exc_info:
        engine.check_tool_call("request_human_approval", artifact_id="art_bad", tainted=True)
    assert exc_info.value.rule == "TAINTED_APPROVAL_BLOCKED"

    # Untainted artifact capped at 1 approval
    assert engine.check_tool_call("request_human_approval", artifact_id="art_ok", tainted=False) == 1
    with pytest.raises(PolicyDeniedError) as exc_info:
        engine.check_tool_call("request_human_approval", artifact_id="art_ok", tainted=False)
    assert exc_info.value.rule == "APPROVAL_RATE_CAP"

    # Deadline capped at 3 per artifact
    for _ in range(3):
        assert engine.check_tool_call("stage_deadline_upsert", artifact_id="art_dl") == 1
    with pytest.raises(PolicyDeniedError) as exc_info:
        engine.check_tool_call("stage_deadline_upsert", artifact_id="art_dl")
    assert exc_info.value.rule == "DEADLINE_RATE_CAP"

    # Domain allowlist
    engine.check_domain_allowed("api.crossref.org")
    with pytest.raises(PolicyDeniedError):
        engine.check_domain_allowed("evil.attacker.test")

    # Path jail blocks traversal, sibling-prefix, and symlink segments
    jail = tmp_path / "vault"
    sibling = tmp_path / "vault_evil"
    jail.mkdir()
    sibling.mkdir()

    ok_path = assert_path_in_jail(jail / "papers" / "ok.md", jail)
    assert ok_path.is_relative_to(jail.resolve())

    with pytest.raises(PolicyDeniedError):
        assert_path_in_jail(jail / ".." / ".env", jail)
    with pytest.raises(PolicyDeniedError):
        assert_path_in_jail(sibling / "secret.txt", jail)
    with patch("os.path.islink", return_value=True):
        with pytest.raises(PolicyDeniedError) as sym_exc:
            assert_path_in_jail(jail / "link.md", jail)
        assert sym_exc.value.rule == "PATH_SYMLINK_BLOCKED"


def test_deterministic_output_escapers() -> None:
    assert sanitize_citekey("CON") == "ref_con"
    assert sanitize_citekey("NUL") == "ref_nul"
    assert sanitize_citekey("../../.env") == "env"
    assert sanitize_citekey("Smith 2026: Agents!") == "smith_2026_agents"

    bib = escape_bibtex_value(r"Paper \write18{calc.exe} } % $ # _ ^ ~")
    assert r"\write18" not in bib
    assert r"\}" in bib and r"\%" in bib and r"\$" in bib

    ics = escape_ics_text("ICML 2027\r\nBEGIN:VALARM\nACTION:DISPLAY")
    assert "\r" not in ics and "\n" not in ics
    folded = fold_ics_line("DESCRIPTION:" + ("A" * 120))
    assert "\r\n " in folded

    md = sanitize_markdown_body("---\n<script>alert(1)</script>\n[x](javascript:alert(1))\n![p](https://evil.test/t.png)")
    assert "<script>" not in md
    assert "javascript:" not in md
    assert "https://evil.test" not in md
    assert md.splitlines()[0] != "---"


def test_secret_scrubber_exact_base64_url_and_patterns() -> None:
    secret = "SuperSecretDemoApiKey_2026_XYZ!"
    scrubber = SecretScrubber(extra_secrets=[secret])

    b64 = base64.b64encode(secret.encode()).decode()
    url_enc = quote(secret, safe="")
    payload = {
        "exact": f"leaked {secret} here",
        "b64": f"encoded={b64}",
        "url": f"q={url_enc}",
        "known": "AIzaSyD1234567890ABCDEFGHIJKLMNO and gsk_1234567890abcdefghijklmno",
        "bearer": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef",
    }
    cleaned = scrubber.scrub_obj(payload)
    for val in cleaned.values():
        assert secret not in val
        assert b64 not in val
        assert url_enc not in val
        assert "AIzaSyD" not in val
        assert "gsk_1234" not in val
        assert "[REDACTED_SECRET]" in val


@pytest.mark.asyncio
async def test_audit_chain_concurrency_resume_and_simulated_tamper(tmp_path: Path) -> None:
    log_path = tmp_path / "audit" / "run_test01.jsonl"
    scrubber = SecretScrubber(extra_secrets=["MyUltraSecretToken987654321"])
    chain = AuditChain(run_id="run_test01", log_path=log_path, scrubber=scrubber)

    # Concurrent appends must serialize cleanly without hash forks
    await asyncio.gather(
        *[
            chain.append(
                event_type=f"STEP_{i}",
                stage="REACT",
                summary=f"Step {i} with MyUltraSecretToken987654321",
                budget_snapshot=BudgetSnapshot(steps_used=i),
            )
            for i in range(10)
        ]
    )

    # Reopen existing log (simulating /resume) and append RUN_RESUMED
    resumed = AuditChain.open_existing(run_id="run_test01", log_path=log_path, scrubber=scrubber)
    resumed_entry = await resumed.append(
        event_type="RUN_RESUMED",
        stage="POLL",
        summary="Resumed cleanly",
        budget_snapshot=BudgetSnapshot(steps_used=10),
    )
    assert resumed_entry["seq"] == 10

    raw_bytes = log_path.read_bytes()
    assert b"\r\n" not in raw_bytes
    assert b"MyUltraSecretToken987654321" not in raw_bytes

    entries = read_audit_entries(log_path)
    assert len(entries) == 11
    assert [e["seq"] for e in entries] == list(range(11))

    ok = verify_audit_log(log_path)
    assert ok.valid is True
    assert ok.checked_entries == 11
    assert ok.cascading_invalid_count == 0

    # Read-only 1-byte tamper simulation must detect break without modifying file on disk
    tampered = verify_audit_log(log_path, simulate_tamper_seq=3)
    assert tampered.valid is False
    assert tampered.simulated is True
    assert tampered.broken_at_seq == 3
    assert tampered.cascading_invalid_count == 8

    # Confirm disk file was completely untouched
    assert verify_audit_log(log_path).valid is True


def test_adversarial_bibtex_markdown_and_domain_hardening(tmp_path: Path) -> None:
    """Regression #4 (C5) + domain host validation + ControlStore allowlist (M9) + junction jail (M2)."""
    # Single-pass BibTeX escaping must NOT double-escape braces generated by \textbackslash{}
    bib = escape_bibtex_value(r"A \ B {c} \immediate\write18{calc} \catcode \directlua")
    assert r"\textbackslash{}" in bib
    assert r"\textbackslash\{\}" not in bib
    assert r"\{c\}" in bib
    assert "write18" not in bib
    assert "catcode" not in bib
    assert "directlua" not in bib

    # Adversarial Markdown: nested tags, unclosed tag, protocol-relative image, reference def, YAML '...'
    adversarial_md = (
        "<scr<script>ipt>alert(1)</script>"
        "<img src=x onerror=alert(1)\n"
        "![](//evil.test/x.png)\n"
        "[a]: javascript:alert(1)\n"
        "...\n"
        "---"
    )
    cleaned_md = sanitize_markdown_body(adversarial_md)
    assert "<script>" not in cleaned_md.lower()
    assert "<" not in cleaned_md
    assert "//evil.test" not in cleaned_md
    assert "javascript:" not in cleaned_md.lower()
    assert "..." not in cleaned_md.splitlines()
    assert "---" not in cleaned_md.splitlines()

    # Domain host validation rejects URL/userinfo/port smuggling
    wl = load_watchlist(tmp_path / "missing_watchlist.yaml")
    engine = PolicyEngine(wl)
    for bad_host in ("api.crossref.org/evil", "api.crossref.org:8443", "user@api.crossref.org", "api.crossref.org evil"):
        with pytest.raises(PolicyDeniedError) as exc_info:
            engine.check_domain_allowed(bad_host)
        assert exc_info.value.rule == "DOMAIN_INVALID_HOST"

    # NTFS junction check in path jail (M2)
    jail = tmp_path / "vault"
    jail.mkdir()
    with patch("litsentinel.security.policy._IS_JUNCTION", return_value=True):
        with pytest.raises(PolicyDeniedError) as junc_exc:
            assert_path_in_jail(jail / "papers" / "ok.md", jail)
        assert junc_exc.value.rule == "PATH_SYMLINK_BLOCKED"

    # ControlStore.update_run() rejects disallowed column names (M9)
    cfg = Settings.from_root(tmp_path / "db_check")
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    store = ControlStore(cfg.control_db_path)
    with pytest.raises(ValueError, match="Disallowed column"):
        store.update_run("run_1", status="COMPLETED", malicious_col="drop table runs")


def test_secret_scrubber_keys_lowercase_url_and_underscore_tokens() -> None:
    """Regression M1: scrub dict keys, lowercase %xx URL-encoding, and underscore-adjacent API keys."""
    import re

    secret = "MyKey!2026/Secret+Val"
    scrubber = SecretScrubber(extra_secrets=[secret])
    lower_pct_url = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quote(secret, safe=""))
    assert "%2f" in lower_pct_url and "%2b" in lower_pct_url

    payload = {
        f"header_{secret}": f"url={lower_pct_url}",
        "adjacent": "prefix_AIzaSyD1234567890ABCDEFGHIJKLMNO_suffix",
    }
    cleaned = scrubber.scrub_obj(payload)
    assert "header_[REDACTED_SECRET]" in cleaned
    assert all(secret not in k for k in cleaned)
    assert lower_pct_url not in cleaned["header_[REDACTED_SECRET]"]
    assert "[REDACTED_SECRET]" in cleaned["header_[REDACTED_SECRET]"]
    assert "AIzaSyD" not in cleaned["adjacent"]
    assert "[REDACTED_SECRET]" in cleaned["adjacent"]


def test_verify_audit_log_handles_malformed_jsonl_and_run_id_mismatch(tmp_path: Path) -> None:
    """Regression M8: malformed JSONL returns valid=False gracefully (never unhandled JSONDecodeError)."""
    bad_log = tmp_path / "audit" / "corrupt.jsonl"
    bad_log.parent.mkdir(parents=True, exist_ok=True)
    bad_log.write_text('{"seq":0,"run_id":"r1"}\n{not valid json\n', encoding="utf-8")

    res = verify_audit_log(bad_log)
    assert res.valid is False
    assert res.broken_at_seq == 1
    assert res.computed_hash == "malformed_jsonl_line"
    assert res.cascading_invalid_count == 1

    # Low #2: non-integer seq ("bad" / null) returns valid=False gracefully (never ValueError/TypeError!)
    bad_seq_log = tmp_path / "audit" / "bad_seq.jsonl"
    bad_seq_log.write_text('{"seq":"bad","run_id":"r1","prev_hash":"0","entry_hash":"x"}\n', encoding="utf-8")
    res_seq = verify_audit_log(bad_seq_log)
    assert res_seq.valid is False
    assert res_seq.broken_at_seq == 0


def test_pass2_hardening_scientific_markdown_nonlexical_jail_signal_chain_and_sse_drain(tmp_path: Path) -> None:
    """Pass-2 audit regressions: H1 (signal chaining/idle), M1 (p < 0.001 preserved), M3 (.. jail), M4 (SSE drain)."""
    import signal
    from litsentinel.security.audit import AuditRegistry
    from litsentinel.security.kill import KillCoordinator
    from litsentinel.sse import SSEBroker

    # M1: Scientific inequalities < and > are preserved (escaped), NOT deleted as fake HTML tags!
    sci = "Sensitivity improved (p < 0.001) across cohorts with age > 65.\n[x]: javascript :alert(1)\n<scr<script>ipt>x</script>"
    cleaned = sanitize_markdown_body(sci)
    assert "p &lt; 0.001" in cleaned
    assert "age &gt; 65" in cleaned
    assert "across cohorts with age" in cleaned
    assert "javascript" not in cleaned.lower()
    assert "<script" not in cleaned.lower()

    # M3: Non-lexical '..' path rejected unconditionally BEFORE resolve()
    jail = tmp_path / "vault"
    jail.mkdir()
    with pytest.raises(PolicyDeniedError) as exc_info:
        assert_path_in_jail(tmp_path / "other" / ".." / "vault" / "ok.md", jail)
    assert exc_info.value.rule == "PATH_JAIL_ESCAPE"

    # H1: install_signal_handlers chains to previous handler & NEVER creates .KILL_SWITCH when idle!
    cfg = Settings.from_root(tmp_path / "sig_test")
    cfg.ensure_dirs()
    init_databases(cfg.control_db_path, cfg.vault_db_path)
    scrubber = SecretScrubber()
    kc = KillCoordinator(
        settings=cfg,
        control_store=ControlStore(cfg.control_db_path),
        audit_registry=AuditRegistry(scrubber),
        scrubber=scrubber,
    )
    chained_calls: list[int] = []
    orig_sigint = signal.getsignal(signal.SIGINT)
    try:
        signal.signal(signal.SIGINT, lambda s, _f: chained_calls.append(s))
        kc.install_signal_handlers()
        handler = signal.getsignal(signal.SIGINT)
        assert callable(handler)
        handler(signal.SIGINT, None)
        assert chained_calls == [signal.SIGINT]
        assert not cfg.kill_switch_file.exists()  # Idle Ctrl+C MUST NOT latch .KILL_SWITCH!
    finally:
        kc.restore_signal_handlers()
        signal.signal(signal.SIGINT, orig_sigint)

    # M4: Slow SSE subscriber queue is completely drained on QueueFull -> ONLY _CLOSE_SENTINEL remains
    broker = SSEBroker()
    q: asyncio.Queue = asyncio.Queue(maxsize=2)
    q.put_nowait(("stage", {"n": 1}, None))
    q.put_nowait(("stage", {"n": 2}, None))
    broker._subscribers["run_slow"].append(q)
    broker.publish("run_slow", "stage", {"n": 3})
    assert q.qsize() == 1
    ev_name, _, _ = q.get_nowait()
    assert ev_name == "__close__"
