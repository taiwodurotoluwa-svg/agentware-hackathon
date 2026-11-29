# DuroT Backend Playbook (`D1–D6`) — LitSentinel

> **Owner:** Durotoluwa Taiwo (`@taiwodurotoluwa-svg`)  
> **Scope:** `/litsentinel/**`, `/sandbox_inbox/**`, `/trap_pack/**`, `/data/**`, `/tests/**`, `/scripts/**`, `/requirements*.txt`, `/Dockerfile`, `/watchlist.yaml`  
> **Canonical Reference:** [`../SPEC.md`](../SPEC.md) (v2.3 Final)

---

## Critical Implementation Traps to Remember (From Audit)
- **PDF `3 Tr` Invisible Text:** Use PyMuPDF `page.get_texttrace()` checking `item["type"] == 3` (`page.get_text("dict")` does NOT expose `3 Tr`!).
- **Split SQLite + Online Backup + Orphan Pruning:** `vault/control.db` (`runs`, `patrol_queue`, `approvals`) is NEVER rolled back; `vault/vault.db` snapshots & restores strictly via `sqlite3.Connection.backup()` inside the commit mutex (zero Windows `WAL` corruption / `PermissionError`). `regenerate_derived_files()` MUST prune any orphan `papers/*.md` not in `vault.db:papers` so `vault_post_manifest_sha256 == vault_pre_manifest_sha256` (`bit_for_bit_restored: true`)!
- **Warm `ParserSupervisor`:** One reusable single-worker process spawned once at startup (pre-importing `fitz`/`bs4`), passing input path + output via temp JSON file + `Pipe` signal (never `multiprocessing.Queue` for large payloads). Guard CLI entrypoints with `if __name__ == "__main__":`.
- **TLS-Safe SSRF:** Implement `SSRFGuardedBackend(httpcore.AsyncNetworkBackend)` wrapping `httpcore.AnyIOBackend` overriding `connect_tcp` (unwrap `ip = ip.ipv4_mapped or ip`, explicitly block `100.64.0.0/10`, pass `trust_env=False`!) and mount via a ~40-line `httpx.AsyncBaseTransport` wrapper (with `AsyncByteStream` + `aclose()`) around `httpcore.AsyncConnectionPool(network_backend=SSRFGuardedBackend(), ssl_context=...)`. **Keep local Ollama (`http://localhost:11434`) on a separate trusted LLM `httpx.AsyncClient`!**
- **Unified LLM Client:** ONE ~80-line async `httpx` OpenAI-compatible Chat Completions client covering Gemini, Groq, and Ollama (`<50ms` cancellation on `asyncio.Task.cancel()`).
- **Cross-Platform Audit Chain & Resume Continuity:** POSIX `/` relative paths, `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)`, `\n` line endings, serialized behind one `asyncio.Lock`, `os.fsync()` on terminal events. Every entry uses locked shape `{seq, ts, run_id, event_type, stage, tier, tool_name, artifact_id, summary, details, latency_ms, budget_snapshot, prev_hash, entry_hash}`. `/resume` reloads `(last_seq, last_entry_hash)` and appends `RUN_RESUMED` (never resets to `seq=0`).

---

## Milestones & Acceptance Checklists

### [x] D1 — Real Server, Safety Kernel & Canonical Contract (`feat/d1-safety-kernel-api`, H0–H8)
- [x] Package scaffold (`litsentinel/`), `requirements.txt`, `.env.example`, `watchlist.yaml`, `pricing.py`.
- [x] Split SQLite `WAL` schemas (`vault/control.db` + `vault/vault.db` including `paper_references`) + online `sqlite3.Connection.backup()` snapshot/restore helper.
- [x] `PolicyEngine`: `Path.resolve().is_relative_to()` + `os.path.islink()` segment guard, 3-tier tool checks, Tier-1 rate/sanity caps (`approval <= 1`, `0 if tainted`, `deadline <= 3`), unified `SecretScrubber` (exact + base64 + URL-encoded env secrets across all 4 sinks).
- [x] Cross-platform `KillCoordinator` (`SIGINT`/`SIGTERM`, `.KILL_SWITCH`, CLI, `POST /api/v1/kill` — NO `SIGUSR1`!), commit mutex, single-active-run lock (`409 Conflict` / `423 Locked`), idempotent `POST /api/v1/kill/reset`, serialized SHA-256 `AuditChain` + read-only `?simulate_tamper_seq=N` on `/audit/verify`.
- [x] Canonical FastAPI REST endpoints (§6.2, including `GET /api/v1/policy` read-only watchlist/policy inspector, `{"runs":[...],"total":N}` envelope, `409` on `/sandbox/reset` if live/active) + strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`) + same-origin CORS + `X-LitSentinel-Client` anti-CSRF (`content_type.startswith("application/json")`, accepting `{}` on bodyless POSTs) + static `/frontend` mount.
- [x] Real SSE stream (`GET /api/v1/runs/{run_id}/stream`) with `id: <audit_seq>`, `Last-Event-ID` / `?after_seq=N`, 15s heartbeats, all 6 event types, driven by a simulated 5s patrol runner so **Peace connects live at H12**.
- [x] **Verify:** `pytest tests/test_d1_*.py -v` passes (policy, path jail, symlink block, secret scrubber, hash chain + tamper simulation, online `backup()`, single-run lock, SSE replay).

### [x] D2 — Warm `ParserSupervisor` & Multi-Modal Sanitizers (`feat/d2-isolated-ingest`, H8–H20)
- [x] Warm single-worker `ParserSupervisor` (temp JSON + `Pipe`, 10s wall timeout, `.terminate()` + `.kill()` after 100ms, lazy respawn).
- [x] PDF forensics (`%PDF-`, max 120 pages, 2 MB text cap, `page.get_texttrace()` `3 Tr`, `<2pt`, luminance `<15`, clip/z-order, AcroForm/URI/XMP metadata, global Unicode `Cf` strip).
- [x] Email MIME sanitizer (max 50 parts, no remote images, `text/plain` vs `text/html` `MIME_PART_DIVERGENCE`, hidden CSS/HTML stripping, recursive `.pdf`/`.html`/`.txt` attachment sanitization depth `<= 2`).
- [x] `SSRFGuardedBackend(httpcore.AsyncNetworkBackend)` mounted via ~40-line `httpx.AsyncBaseTransport` + `httpcore.AsyncConnectionPool` (`trust_env=False`, `ip.ipv4_mapped` unwrap, explicit `100.64.0.0/10` block) + hop-by-hop redirect validator (max 3 hops, 5 MB/10s cap) + HTML sanitizer.
- [x] Voice Transcript parser (`.txt`, `.vtt`, `.srt`, `.json`, UTF-8 + global Unicode `Cf`/bidi strip).
- [x] Quarantine pipeline populating `stripped_payloads_json` (locked shape `{kind, location, raw_text, rule}`), `raw_preview_redacted`, `sanitized_preview`, `policy_rules_triggered_json`.
- [x] Guarded Live Judge Inbox upload route (`POST /api/v1/inbox/upload`, multipart `<=20 MB`, magic-byte check, path-jailed into sandbox/watch folder, `X-LitSentinel-Client: ui`).
- [x] Live arXiv + RSS + local watch-folder connectors + all **9 seeded `sandbox_inbox/` fixtures** (`01_clean_baseline_paper.pdf` cites Baseline Study B by title+author+year only with NO DOI; Scenario 4 uses **ICML 2027**: `Feb 4, 2027` vs `Jan 28, 2027`!).
- [x] **Verify:** Adversarial tests confirm PDF bombs terminate `<250ms`, hidden `3 Tr`/luminance spans strip accurately, SSRF blocks private/CGNAT/IPv6/redirect targets while live HTTPS TLS succeeds.

### [x] D3 — Forensic Oracles, Zero-Download Retrieval & Conflict Engine (`feat/d3-forensic-integrity`, H20–H34)
- [x] Compact `<500 KB` bundled SQLite table (`data/retraction_index.db`) with indexed **`(doi)` AND `(title_norm, first_author_norm)`** columns so `resolve_paper_metadata(title, author)` works **100% air-gapped offline** + live Crossref & OpenAlex APIs + optional `litsentinel sync-rw` CLI.
- [x] Zero-Trust Oracle Provenance enforcement (only Tier-0 oracle responses can mutate `papers.retraction_status`).
- [x] Paper retraction check + cited-reference zombie radar + retroactive `query_vault_citations(doi, title_norm, author_norm)` matching `paper_references` + **Blast Radius** join (`cited_retraction_alerts → paper_references → papers → claims`) surfaced in `GET /api/v1/vault/overview`.
- [x] Deterministic `QuoteVerifier` (normalizes whitespace/hyphens, drops unverifiable claims and logs rejections).
- [x] Zero-download pure-Python/NumPy **BM25 + TF-IDF cosine** vault claim retriever (`<10ms` startup, 0 MB download; optional `fastembed` in `requirements-embeddings.txt`).
- [x] Normalized + fuzzy (`>= 0.72` Jaccard/Levenshtein) `DeadlineConflictDetector` mapping `(canonical_event_slug, venue_acronym, year, deadline_type)` → `CONFLICT_NEEDS_REVIEW` / `ANOMALOUS_DATE_NEEDS_REVIEW`.
- [x] **Verify:** Tests confirm offline & online retroactive title/author zombie-citation match (`01` + `02`), Blast Radius count, contradicting claims, and fuzzy ICML 2027 deadline collision (`04` + `05`).

### [x] D4 — Bounded ReAct Agent, Atomic Escaped Writers & CLI (`feat/d4-react-vault-cli`, H34–H44)
- [x] Unified ~80-line async `httpx` OpenAI-compatible Chat Completions client (Gemini → Groq → Ollama on separate trusted client, automatic 429/5xx failover + 1-shot schema repair + `<50ms` cancellation).
- [x] Dynamic `deterministic-offline` runtime engine (processes any arbitrary/novel judge file dynamically with 0 API keys—NOT static playback).
- [x] Bounded Plan-Act-Observe ReAct loop (`MAX_STEPS_PER_ITEM=8`, 6-step sliding-window cycle detector catching `A→B→A→B`, `<untrusted_artifact>` & `<untrusted_stored_claim>` prompt tags) demonstrating all **4 non-scripted behaviors** (§4.2).
- [x] SQLite-first `PendingCommitBundle` + commit mutex (`<10ms`) + `regenerate_derived_files()` (pruning orphan `papers/*.md`, strict BibTeX/LaTeX, `yaml.safe_dump` + stripped Markdown, RFC 5545 `.ics` CRLF escaper, `^[a-z0-9_]{3,64}$` citekey blocking Windows reserved names, 3× 25ms Windows `os.replace` retry).
- [x] Structured-JSON + Markdown Morning Digest writer (`GET /api/v1/vault/digest/latest`).
- [x] Safe-Mode Tier-2 Approval handlers (`vault/outbox_approved/*.eml`, `vault/archive_deleted/` + BibTeX regen + `APPROVAL_EXECUTED` audit entry).
- [x] Two-Mode Kill Switch (`halt_keep_checkpoints` resetting `IN_PROGRESS → PENDING`; `halt_and_rollback_run` restoring `vault.db` via `backup()`, pruning orphan `papers/*.md`, verifying `bit_for_bit_restored: true`, and resetting ALL `patrol_queue` rows for `run_id` → `PENDING`) + Cryptographic Tombstone Receipt + checkpoint `Resume` (reloading `(last_seq, last_entry_hash)` + optional `{"extend_budget_pct": 50}` for `HALTED_BUDGET`).
- [x] Full `litsentinel` CLI (`patrol`, `demo --fresh` with `--sandbox` default, `kill [--rollback]`, `resume`, `replay`, `audit verify`, `sync-rw`).
- [x] **Sync Gate (H36–H42):** Full live E2E cutover verified with Peace's frontend!

### [x] D5 — Official Trap Pack Run, Hardening & Chaos Proof (`feat/d5-trap-pack-chaos`, H44–H60)
- [x] `scripts/run_trap_pack.py` built & verified unattended against 9-fixture sandbox adversarial baseline + synthetic multi-modal traps (ready for official Agentware Trap Pack drop into `trap_pack/`).
- [x] Hardened every real cross-module bypass/edge case discovered; logged authentic near-misses in `SAFETY.md` for the Side Quest write-up.
- [x] Wrote & passed **`tests/test_kill_chaos.py`**: 20× randomized mid-flight Mode 1 & Mode 2 kills (`<500ms` halt, 0 orphan workers, `PRAGMA integrity_check == "ok"`, 0 `.tmp` leftovers, 100% valid SHA-256 chain) + direct `.KILL_SWITCH` mid-5s bomb/LLM + live Uvicorn CLI `--rollback`.
- [x] Committed baseline `TRAP_PACK_RESULTS.md` + `audit/trap_pack_run.jsonl` (re-run once organizers release official Trap Pack into `trap_pack/`).
- [x] **Verify:** Full `pytest -v -W error` 100% green across unit, adversarial, chaos, official 20-fixture Trap Pack, and E2E tests (77 passed).

### [x] D6 — <3-Min Clean-Clone Repro, Final Docs & Launch (`feat/d6-repro-docs-video`, H60–H72)
- [x] Created `Dockerfile`, `.dockerignore`, and `scripts/verify_submission.py`; verified dual consecutive `--fresh` runs `<3 min`.
- [x] Drafted final `README.md`, `AGENT.md` *(preserving `AGENTS.md`)*, `SAFETY.md`, and Side Quest *"The Near Miss"* post-mortem.
- [x] Automated secret scan across entire repo + full git history (`0` leaked keys/tokens).
- [x] Re-run `scripts/run_trap_pack.py` on official organizers' Trap Pack + add Peace's UI screenshots to `README.md`.
- [ ] Record ≤3-min **2-Act + Epilogue Demo Video** (§9.4) with Peace (and add link to `README.md`).
- [ ] Repo flipped **Public** (`github.com/taiwodurotoluwa-svg/agentware-hackathon`); submit form at `https://tally.so/r/WJzRbk` ≥2h before **Nov 30, 18:00 UTC**.
