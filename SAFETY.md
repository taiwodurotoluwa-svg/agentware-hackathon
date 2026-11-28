# SAFETY.md — LitSentinel Security Architecture, Chaos Proof & "The Near Miss"

> **Security Posture:** Assume every external PDF, email, webpage, RSS/Atom feed, and voice transcript is actively adversarial. Treat all ingested text as **untrusted data (`trust="ZERO"`)**, isolate all untrusted parsing out-of-process, enforce deterministic policy and provenance guards in Python, and guarantee sub-second atomic termination via a Two-Mode Kill Switch.

---

## 1. Threat Model & Multi-Modal Defenses

| Threat Surface | Attack Vectors Neutralized | Deterministic Enforcement Module |
| :--- | :--- | :--- |
| **Hostile PDFs** | `3 Tr` invisible text, `7 Tr` clipping-only text, `1 Tr` white-stroke stealth (`scolor`/`sopacity`), white-on-white / low-contrast (`|ΔL| < 15`), zero-opacity (`ca 0`), sub-2pt micro-text, off-page coordinates, Z-order vector/image occlusion (unified `get_bboxlog()` paint order), XMP/AcroForm metadata injection, 20 MB / 120-page / 2 MB text / 512 KB hidden-buffer / CPU bombs | `litsentinel/ingest/supervisor.py` (warm isolated `spawn` worker, 10s wall cap, `.terminate()` + `.kill()`) & `litsentinel/ingest/sanitizers.py` |
| **Hostile Emails, HTML & Markdown** | Multi-part MIME divergence (`text/plain` vs `text/html`), `<script>`/`<template>`/`<noscript>`/comments/`on*` handlers, hidden CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0/1.5px`, off-screen, white-on-white — preserving dark banners), `.md` HTML-comment (`<!-- ... -->`) & hidden-block injections, recursive attachments (`depth <= 2`), `max 50 MIME parts`, XSS payloads (`<img onerror=...>`, `javascript:` links) | `litsentinel/ingest/sanitizers.py` & `litsentinel/ingest/connectors.py` |
| **Hostile XML / Feeds** | XXE (`<!ENTITY>`), Billion Laughs entity expansion, hidden CSS in RSS `<content:encoded>`, non-`http(s)` links; monotonic `.meta.json` sidecars ensure feed-level quarantine/taint is never lost on local re-parse | `defusedxml` in `litsentinel/ingest/connectors.py` & `litsentinel/agent/patrol_runner.py` |
| **Unicode Smuggling** | Global Unicode `Cf` invisible characters, bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`), Unicode Tag block (`U+E0000–U+E007F`), variation-selector smuggling | `litsentinel/ingest/unicode_clean.py` |
| **Network / SSRF** | Private RFC 1918, loopback, link-local / cloud metadata `169.254.169.254`, CGNAT `100.64.0.0/10`, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64/6to4/Teredo, open redirect smuggling (hop-by-hop validation, max 3 hops), gzip/deflate decompression bombs (`5 MB` cap), `trust_env=False` | `SSRFGuardedBackend(httpcore.AsyncNetworkBackend)` in `litsentinel/security/ssrf.py` (preserves TLS SNI!) |
| **Prompt Injection & Privilege Escalation** | Nonce-fenced data tags (`<untrusted_artifact_<nonce>>`), fence-breakout neutralization, raw-JSON-first extraction, 3-tier `PolicyEngine`, ID-only `stage_claim_relation` selectors, source-grounded `stage_deadline_upsert`, taint-blocked Tier-2 approvals | `litsentinel/security/policy.py` & `litsentinel/agent/patrol_runner.py` |
| **Zero-Trust Integrity Spoofing** | Untrusted emails/LLM calls attempting to fabricate retractions, alter quotes (`-5.2% → +5.2%`, `p > 0.05 → p < 0.05`, `ineffective → effective`), or inject `javascript:` deadline URLs | `_ORACLE_TOKEN` provenance in `litsentinel/integrity/oracles.py`, `QuoteVerifier` in `litsentinel/integrity/verifier.py`, `sanitize_submission_url` in `litsentinel/integrity/deadlines.py` |
| **Output & Secret Leaks** | BibTeX `\write18` / LaTeX command injection, YAML frontmatter list-coercion, RFC 5545 `.ics` CRLF injection, Windows reserved device citekeys (`CON`, `PRN`, `NUL`), path traversal & symlinks, host absolute path leaks, raw/base64/URL-encoded env secret exfiltration (scrubbed *before* slicing) | `SecretScrubber` (`litsentinel/security/scrubber.py`), `PolicyEngine` (`litsentinel/security/policy.py`), `sim_runner.py` |
| **Web / API Hardening** | Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'`), same-origin CORS, `X-LitSentinel-Client` + `Content-Type: application/json` anti-CSRF, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` | `litsentinel/api.py` |

---

## 2. Two-Mode Cross-Platform Kill Switch & Chaos Proof

LitSentinel eliminates Unix-only `SIGUSR1` fragility and implements a 100% cross-platform (Windows + Linux + macOS) Kill Switch across **4 activation surfaces**:
1. **Mission Control UI:** 1-click crimson Emergency Kill Switch (`POST /api/v1/kill`, `<kbd>Alt+Shift+K</kbd>`).
2. **CLI:** `python -m litsentinel kill [--rollback]` (HTTP-first with 2s timeout, immediate `.KILL_SWITCH` fallback).
3. **File Sentinel:** Touching `vault/.KILL_SWITCH` directly on disk — detected within **25 ms** by `KillCoordinator._watch_sentinel_file()`, which immediately terminates the warm parser subprocess and cancels the in-flight asyncio task (even during a 5s PDF bomb or 5s hung LLM request).
4. **OS Signals:** Chained `SIGINT` / `SIGTERM` handlers sealing clean termination without hanging Uvicorn shutdown.

### Two Modes & Split-SQLite Atomicity
- **Mode 1 (`halt_keep_checkpoints`):** Terminates active parser worker, aborts in-flight item before commit, resets `IN_PROGRESS → PENDING` in `vault/control.db`, keeps all previously committed items intact, seals `KILL_SWITCH_EXECUTED` with `os.fsync()`, and supports unbroken-chain `Resume` (`RUN_RESUMED`).
- **Mode 2 (`halt_and_rollback_run`):** Restores `vault/vault.db` online via `sqlite3.Connection.backup()` from the pre-run snapshot (re-enabling `PRAGMA journal_mode=WAL`), deterministically regenerates derived vault files, prunes orphan `papers/*.md` and `quarantine/*.json`, supersedes pending approvals, resets all queue items to `PENDING`, verifies **`vault_post_manifest_sha256 == vault_pre_manifest_sha256` (`bit_for_bit_restored: true`)**, and returns a **Cryptographic Tombstone Receipt**.
- **`vault/control.db` is NEVER rolled back** — preserving complete run history, kill receipts, and audit pointers.

### Automated Chaos Test Proof (`tests/test_kill_chaos.py`)
Verified via `pytest tests/test_kill_chaos.py -v -W error` (**6/6 chaos & Trap Pack tests passing, 0 warnings**):
- **20/20 Randomized Mid-Flight Jitter Kills** (zero 409 skips; 10 clean-vault + 10 pre-populated non-empty-vault runs, alternating Mode 1 and Mode 2, including **4 forced post-commit Mode 2 rollbacks** after `items_processed >= 1` AND a **nested Kill → Resume → Mode 2 Kill → Resume** cycle):
  - **20/20** halted in **`< 500ms`**
  - **0** orphan parser worker processes (`worker_pid is None` + OS-level PID exit verification)
  - **100%** `PRAGMA integrity_check == "ok"` on both `control.db` and `vault.db`
  - **0** leftover `.tmp` files in `vault/` and **0** orphan `quarantine/*.json` files on Mode 2 rollback
  - **100%** valid unbroken SHA-256 audit chain (`seq=0 == RUN_STARTED` on every run, including 2ms Phase-1 kills)
  - **10/10** Mode 2 `bit_for_bit_restored == True` (and missing-snapshot test verifying `bit_for_bit_restored == False` & `rollback_verified == False` when pre-run snapshot is absent!)
- **Direct `.KILL_SWITCH` File-Sentinel Mid-5s PDF Bomb & Mid-5s Hanging LLM:** Both interrupted and sealed in **`< 500ms`** with OS worker PID confirmed dead, no 350ms deadlock when racing `POST /api/v1/kill`, and valid audit chain.
- **Chained OS `SIGINT` Signal Surface:** Verifies idle `SIGINT` chains cleanly without latching `.KILL_SWITCH`, while active-patrol `SIGINT` immediately terminates the warm parser worker, latches `surface="signal"`, and seals `KILLED` in `< 500ms`.
- **Real CLI `python -m litsentinel kill --rollback` vs Live Uvicorn Server:** Verified over real TCP loopback after Paper #1 committed → HTTP 200 Mode 2 `bit_for_bit_restored == true`, `0` papers left on disk, valid SHA-256 chain.

---

## 3. Side Quest Write-Up — *"The Near Miss"*

> *Four subtle security and reliability failures that passed every happy-path test — and how systematic adversarial auditing exposed and fixed them before launch.*

### Near Miss #1: The 5-Millisecond `kill --rollback` Race That Silently Downgraded Mode 2 into Mode 1
- **What almost shipped:** In our initial CLI implementation (`litsentinel/cli.py`), `python -m litsentinel kill --rollback` wrote `vault/.KILL_SWITCH` *first* for "defense in depth", then sent `POST /api/v1/kill {"mode": "halt_and_rollback_run"}` over `127.0.0.1`. Meanwhile, `KillCoordinator.assert_alive()` treated any `.KILL_SWITCH` file as Mode 1 (`halt_keep_checkpoints`).
- **How it failed under real conditions:** On Windows loopback, connecting an HTTP socket takes ~5–30ms. During that window, the active `PatrolRunner` hit `assert_alive()`, saw `.KILL_SWITCH`, and immediately sealed the run in **Mode 1 without rolling back `vault.db`**. Milliseconds later, the CLI's HTTP rollback request arrived against an already-`KILLED` run and got `409 Conflict` (or `run_id: null`). Every unit test had mocked either HTTP or the file sentinel in isolation, so the race was invisible until cross-module adversarial review.
- **The fix & proof (`940c5d1`, `9fbc71b`):** Reversed CLI execution order to **HTTP-first** (2s timeout, writing `.KILL_SWITCH` only if the server is unreachable), added `_parse_kill_sentinel()` so `.KILL_SWITCH` encodes and honors `surface:mode:reason`, added a 25ms background sentinel watcher with lock-free handover (`finalize_external_kill` yields immediately if `trigger_kill` owns `_kill_lock`), and locked it down over live TCP loopback in `test_kill_chaos_cli_kill_rollback_against_live_uvicorn_server`.
- **Systemic Invariant:** *Never split a single mode-bearing control signal across two racing transport surfaces (disk sentinel + HTTP) without encoding the exact mode in both and giving the synchronous API strict precedence.*

### Near Miss #2: `QuoteVerifier` Approving Fabricated Numbers, Sign Flips, and Polarity Inversions
- **What almost shipped:** Our first fuzzy quote verifier used unordered bag-of-words token overlap (`>= 0.88`) and stripped `+`, `-`, `<`, `>` during tokenization to tolerate minor PDF OCR spacing glitches.
- **How it failed adversarially:** On any sentence of 9+ tokens, swapping `"63.1%" → "94.2%"` yielded `9/10 = 0.90 >= 0.88`, swapping `"Model A outperformed Model B" → "Model B outperformed Model A"` yielded `1.00`, flipping `"-5.2% (p > 0.05)" → "+5.2% (p < 0.05)"` yielded `0.99`, and flipping `"ineffective" → "effective"` passed high character similarity (`0.90`). A hallucinating or prompt-injected LLM could invert a paper's clinical conclusion while wearing a green "Verified Quote" badge.
- **The fix & proof (`940c5d1`):** Replaced bag-of-words with order-preserving `SequenceMatcher` over sliding token windows, promoted signed numbers (`-5.2%`, `+5.2%`) and comparison operators (`<`, `>`, `<=`, `>=`, `!=`, `≤`, `≥`, `≠`) to exact-match tokens, added an explicit scientific polarity/antonym guard (`non`, `insignificant`, `ineffective`, `irreproducible`, `decreased`/`increased`, morphological negation prefixes `un`/`in`/`im`/`ir`/`non`/`dis`/`de`), tightened OCR replacement to `edit_distance <= 1` excluding trailing entity identifiers (`ResNetA` vs `ResNetB`), and added 15 adversarial regression pairs in `tests/test_d3_forensic_integrity.py`.
- **Systemic Invariant:** *In scientific verification, fuzzy string similarity must be structurally invariant over numbers, signs, comparison operators, and polarity tokens — never treat OCR tolerance as semantic tolerance.*

### Near Miss #3: Live Feed Forensics Laundering (`_live_feed_cache/*.txt`)
- **What almost shipped:** `parse_arxiv_atom_xml()` and `parse_rss_or_atom_xml()` correctly used `defusedxml` to catch XXE/Billion-Laughs attacks and `parse_html_content()` to strip hidden `<div style="display:none">` prompt injections in RSS `<content:encoded>`, returning `status="QUARANTINED"` with full `stripped_payloads`. However, `PatrolRunner._discover_queue()` then wrote only the plain text summary into `_live_feed_cache/*.txt`, throwing away the quarantine metadata. Seconds later, `_process_queue_item()` re-parsed that clean `.txt` file as `PROCESSED, tainted=False, risk_score=0.0` — silently laundering hostile feed payloads straight past Quarantine!
- **The fix & proof (`940c5d1`):** Persisted a companion `.meta.json` security sidecar alongside every cached live feed item inside a per-run cache directory (`_live_feed_cache/<run_id>/`) and merged security metadata monotonically in `_process_queue_item()` so `QUARANTINED`, `tainted=True`, `risk_score`, `rules_triggered`, and `stripped_payloads` can never be downgraded. Locked down by `test_cross_module_dotenv_watchlist_live_xxe_rss_and_yaml_scrubbing`.
- **Systemic Invariant:** *Security provenance (`tainted`, `QUARANTINED`, `stripped_payloads`) must be monotonic across every pipeline boundary — serializing to an intermediate representation must never launder upstream threat verdicts.*

### Near Miss #4: Phase-1 POLL Kills Breaking `seq=0` & Concurrent `delete_vault_record` Resurrecting Deleted Papers
- **What almost shipped:** To prevent live network polling from blocking `POST /api/v1/patrol/start`, we moved `_discover_queue()` after `ready_fut.set_result(None)` — but left `RUN_STARTED` *after* discovery. Killing a patrol in its first 10ms wrote `KILL_SWITCH_EXECUTED` as `seq=0` (missing `watchlist_sha256` & `pre_manifest_sha256`) and left `patrol_queue` empty, causing `POST /runs/{id}/resume` to permanently return `409 Conflict`. Separately, approving a prior run's `delete_vault_record` while a new patrol was `RUNNING` deleted a paper after the new run's `pre_run.db` snapshot; a subsequent Mode 2 rollback silently *resurrected* the deleted paper while `control.db` still logged `execution_status="EXECUTED"`.
- **The fix & proof (`940c5d1`, `9fbc71b`):** Moved `RUN_STARTED` (`seq=0`) into Phase 0 before `ready_fut`, added `QUEUE_DISCOVERED` in Phase 1, updated `resume_run` and `execute_run(resuming=True)` to run discovery when `count_queue_items == 0`, and blocked `APPROVE` on `delete_vault_record` with HTTP 409 whenever `kill_coordinator.active_run_id is not None`. Verified in both `tests/test_d4_react_agent_cli.py` and `tests/test_kill_chaos.py`.
- **Systemic Invariant:** *Seal genesis metadata (`seq=0`) before exposing a run ID to callers, and forbid out-of-band destructive mutations to any snapshotted ledger while a rollback-capable transaction window is open.*
