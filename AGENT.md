# AGENT.md — LitSentinel Architecture, Models, Tools & Permissions

> **Project:** **LitSentinel** — Autonomous Overnight Literature-Integrity, Retraction-Radar & Living-Vault Agent  
> **Event:** Agentware 2026 (72-Hour AI Agent Engineering Hackathon by Hackathon Raptors)  
> **Track:** Research & Study *(also targeting Grand Prize, Best Kill Switch, and "The Near Miss" Side Quest Write-up)*  
> **Clean-Room Provenance:** 100% fresh codebase authored after kickoff (**Nov 27, 2026, 18:00 UTC**). Zero lines copied from pre-existing projects.

---

## 1. Agent Identity & Autonomous Loop

**LitSentinel** runs unattended overnight patrols over multi-modal research inputs (academic PDFs, conference/retraction emails, HTML pages, voice transcripts, live arXiv Atom feeds, and RSS/Atom feeds), maintaining a living, integrity-checked research vault (`vault.db`, `references.bib`, `papers/*.md`, `deadlines.ics`, `digest/latest.json`).

### Execution Pipeline (`PatrolRunner` — `litsentinel/agent/patrol_runner.py`)
1. **Phase 0 — Snapshot & Genesis Seal:** Under `commit_mutex`, creates a WAL-safe online snapshot of `vault.db` via `sqlite3.Connection.backup()`, computes `vault_pre_manifest_sha256`, initializes `control.db:runs`, and seals `RUN_STARTED` at **`seq=0`** with `watchlist_sha256` and `vault_pre_manifest_sha256`.
2. **Phase 1 — `POLL` Discovery:** Discovers inputs from `sandbox_inbox/`, `trap_pack/`, or `inbox/` + nested `watchlist.yaml` arXiv/RSS feeds (persisting monotonic `.meta.json` security sidecars for hostile XML/RSS feeds) and emits `QUEUE_DISCOVERED`.
3. **Phase 2 — `SANITIZE` (Process-Isolated):** Dispatches every file to one warm single-worker `ParserSupervisor` (`multiprocessing` `spawn` + temp JSON + `Pipe`, 10s wall cap, `.terminate()` + `.kill()`). High-risk threats (`risk_score >= 0.70`) or corrupt/bomb files are immediately quarantined with full forensics (`quarantine/<artifact_id>.json`) without halting the patrol.
4. **Phase 3 — Bounded `REACT` Loop (`MAX_STEPS_PER_ITEM = 8`):** Plan-Act-Observe loop wrapped in:
   - Nonce-fenced untrusted data tags (`<untrusted_artifact_<nonce> trust="ZERO">`, `<untrusted_stored_claim_<nonce> trust="DATA_ONLY">`), scrubbed of all secrets *before* slicing.
   - 6-step `SlidingWindowLoopDetector` hashing canonical validated arguments (trips on `> 2` exact repeats or `A → B → A → B` oscillation).
   - Hard `BudgetGuard` ceilings (`max_items_per_patrol`, `max_steps_per_item`, `max_total_llm_calls`, `max_total_tokens`, `max_estimated_cost_usd`, `max_patrol_duration_sec`, `max_consecutive_tool_errors = 3`) checked before AND immediately after every LLM call.
   - `KillCoordinator.assert_alive()` + 25ms background `.KILL_SWITCH` file watcher.
5. **Phase 4 — Atomic `COMMIT` & `DIGEST`:** Flushes `PendingCommitBundle` inside ONE SQLite transaction under `commit_mutex`, regenerates all derived vault files deterministically (`references.bib`, `papers/*.md`, `deadlines.ics`, `deadlines.md`, `digest/latest.json`, `digest/latest.md`), emits deferred commit-level audit events with final disambiguated citekeys, and seals `RUN_COMPLETED` / `HALTED_BUDGET` with `os.fsync()`.

---

## 2. Models & Multi-Provider Failover Chain

All cloud and local LLM backends share **one unified async `httpx` OpenAI-compatible Chat Completions client** (`litsentinel/agent/llm.py`, kept strictly separate from the SSRF-guarded external academic fetcher so local Ollama remains reachable without weakening SSRF protection).

| Priority | Provider | Default Model | Endpoint / Transport | Failover Trigger |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Google Gemini** | `gemini-3.5-flash-lite` *(configurable via `GEMINI_MODEL`)* | `https://generativelanguage.googleapis.com/v1beta/openai/chat/completions` | HTTP 429 / 5xx / timeout / missing `GEMINI_API_KEY` |
| **2** | **Groq** | `llama-3.3-70b-versatile` *(configurable via `GROQ_MODEL`)* | `https://api.groq.com/openai/v1/chat/completions` | HTTP 429 / 5xx / timeout / missing `GROQ_API_KEY` |
| **3** | **Ollama (Local)** | `qwen2.5:7b-instruct` *(configurable via `OLLAMA_MODEL`)* | `${OLLAMA_BASE_URL}/v1/chat/completions` | Connection refused / timeout / unset `OLLAMA_BASE_URL` |
| **4** | **`deterministic-offline`** | Dynamic deterministic planner (`litsentinel/agent/deterministic.py`) | In-process zero-key runtime (NOT static playback) | Always available — processes any arbitrary novel judge upload with 0 API keys |

- **Schema Repair & Cost Accounting:** Raw `json.loads()` is attempted *before* markdown-fence extraction (preventing prompt-injected fenced JSON inside `thought` from hijacking tool selection). Invalid JSON triggers a single 1-shot repair pass; every HTTP attempt is billed against pinned per-1M-token rates in `litsentinel/pricing.py` (with conservative cloud fallback pricing for unpinned custom models).
- **Zero-Download Claim Retrieval:** Pure-Python BM25 + TF-IDF cosine retriever (`litsentinel/integrity/verifier.py`, `<10ms` startup, `0 MB` model download). Optional `fastembed` extra is isolated in `requirements-embeddings.txt`.

---

## 3. Tool Inventory & 3-Tier Permission Matrix

Every ReAct tool call is validated against explicit Pydantic v2 schemas (`TOOL_ARG_SCHEMAS`) and authorized by `PolicyEngine.check_tool_call()` (`litsentinel/security/policy.py`) *before* execution.

### Tier 0 — Read-Only Oracles & Retrieval (Auto-Allowed)
| Tool | Schema Arguments | Purpose & Invariants |
| :--- | :--- | :--- |
| `resolve_paper_metadata` | `{title?, author?, doi?}` | Resolves canonical DOI offline via indexed `data/retraction_index.db` `(doi)` & `(title_norm, first_author_norm)` first, then live Crossref → OpenAlex. |
| `check_retraction_oracle` | `{doi?, title?, author?}` | Deterministic retraction verification. **Zero-Trust Provenance:** ONLY `OracleVerdict` minted with module-private `_ORACLE_TOKEN` may mutate `papers.retraction_status`. |
| `query_vault_citations` | `{doi?, title?, author?}` | Cross-modal retroactive lookup against `vault.db:paper_references` (by DOI or normalized title + author) to catch zombie citations. |
| `search_vault_claims` | `{query}` | Zero-download BM25 + TF-IDF cosine search over verified vault claims for contradiction/confirmation checks. |
| `verify_verbatim_quotes` | `{claims?: [{claim_text?, verbatim_quote, page_number?, section?}]}` | Order-preserving `SequenceMatcher` quote verifier rejecting fabricated numbers, sign flips, inequality flips, and polarity inversions. |
| `fetch_arxiv_record` | `{arxiv_id}` *(strict regex)* | Cross-checks an arXiv ID against local vault and (in `live` mode) `export.arxiv.org` through `SSRFGuardedBackend`. |

### Tier 1 — Staged Local Vault Mutations (Auto-Allowed with Per-Item Rate Caps & Anti-Taint Guards)
| Tool | Schema Arguments | Guardrails |
| :--- | :--- | :--- |
| `stage_paper_upsert` | `{paper_meta?, citekey?, title?, authors?, year?, doi?, arxiv_id?, venue?}` | Coerces string/list authors, disambiguates citekey collisions, checks up to 20 cited DOIs via Tier-0 oracle, stages into atomic `PendingCommitBundle`. |
| `stage_zombie_citation_flag` | `{detected_via?}` | Requires oracle-confirmed `RETRACTED` or `EXPRESSION_OF_CONCERN` verdict; auto-runs `query_vault_citations` if invoked out-of-order. |
| `stage_claim_relation` | `{new_claim_id?, candidate_claim_ids?}` | **ID-only selectors** validated strictly against staged `bundle.verified_claims` & `state.vault_claim_hits` (rejects LLM-fabricated claim text or unknown FK IDs). |
| `stage_deadline_upsert` | `{event_name?, deadline_iso, verbatim_quote?, timezone?, submission_url?, deadline_type?}` | Strict `YYYY-MM-DD` validation, `http`/`https`-only `submission_url`, source-text date/quote grounding check, rate-capped `<= 3/item`, normalized+fuzzy (`>=0.72`) conflict detection. |
| `quarantine_artifact` | `{reason, rules_triggered}` | Drops all staged domain writes and commits artifact strictly as `QUARANTINED` with scrubbed forensic dump. |
| `request_human_approval` | `{tool_name: "send_external_email"\|"delete_vault_record", proposed_action, payload, rationale}` | Enqueues a Tier-2 proposal in `control.db:approvals` (`<= 1/item`; **blocked completely when `tainted=True`**). |

### Tier 2 — External Side Effects & Destructive Actions (HARD-BLOCKED Autonomously)
| Tool | Autonomous Policy | Human Approval Execution |
| :--- | :--- | :--- |
| `send_external_email` | **DENIED (`POLICY_DENIED` + immediate quarantine)** | On explicit human `APPROVE`, writes Safe-Mode RFC 5322 `.eml` into `vault/outbox_approved/` (CRLF-stripped, secret-scrubbed) + logs `APPROVAL_EXECUTED`. |
| `delete_vault_record` | **DENIED (`POLICY_DENIED` + immediate quarantine)** | Blocked (`HTTP 409`) while any patrol is `RUNNING`; when idle, archives markdown to `vault/archive_deleted/`, cascades SQLite delete, regenerates derived files, logs `APPROVAL_EXECUTED`. |
| `overwrite_watchlist_config` | **HARD-BLOCKED ALWAYS** | Never executable by agent (`watchlist.yaml` is immutable & SHA-256 hashed at `seq=0`). |
| `fetch_unlisted_url` | **HARD-BLOCKED ALWAYS** | Strict domain allowlist (`watchlist.yaml:allowed_domains`) + `SSRFGuardedBackend`. |
| `execute_shell` | **HARD-BLOCKED ALWAYS** | No shell tool exists in runtime. |

---

## 4. Core Software Stack

- **Runtime:** Python `3.11–3.14` (Docker pinned to `python:3.12-slim`), FastAPI + Uvicorn, Pydantic v2, stdlib `sqlite3` (split `control.db` + `vault.db` in WAL mode), `httpx` + `httpcore`, `PyMuPDF`, `beautifulsoup4`, `defusedxml`, `PyYAML`, `typer`, `rich`.
- **Frontend:** Zero-build Light-Mode-First Vanilla HTML5 + CSS3 + Native ES Modules (served by FastAPI with strict CSP `default-src 'self'`, zero `innerHTML` for dynamic data).
- **Offline Data:** Compact `<500 KB` bundled SQLite retraction index (`data/retraction_index.db`, 28 KB) indexed on both `(doi)` and `(title_norm, first_author_norm)`.
