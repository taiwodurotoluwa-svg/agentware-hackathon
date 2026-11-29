# LitSentinel — Autonomous Overnight Literature-Integrity, Retraction-Radar & Living-Vault Agent

> **Event:** Agentware 2026 (72-Hour AI Agent Engineering Hackathon by Hackathon Raptors)  
> **Track:** Research & Study *(Grand Prize · Best Kill Switch · "The Near Miss" Side Quest Write-up)*  
> **Live Mission Control:** https://litsentinel.onrender.com/ *(sandbox zero-key mode running live on Render Linux Docker — wakes in ~30s after idle; click **Run Patrol** or **Reset Sandbox**)*  
> **Clean-Room Build:** 100% fresh codebase created after kickoff (**Nov 27, 2026, 18:00 UTC**).

**LitSentinel** is an autonomous, security-hardened research-integrity agent designed to run unattended overnight across messy multi-modal academic streams — **PDFs, emails, webpages, voice transcripts, arXiv, and RSS feeds** — while defending your research vault against **prompt injections, retraction blindness, hallucinated quotes, and conflicting conference deadlines**.

---

## Key Capabilities

- **Cross-Modal Retroactive Zombie-Citation Defense + Blast Radius:** Paper #1 cites Baseline Study B by *title + author + year only* (no DOI). Later, an email announces Baseline Study B's retraction. LitSentinel resolves the canonical DOI via deterministic Tier-0 oracles (offline indexed SQLite `data/retraction_index.db` + live Crossref/OpenAlex), retroactively sweeps `vault.db:paper_references`, back-flags Paper #1 as a **Zombie Citation**, computes the full **Blast Radius** (papers + verified claims impacted), and regenerates `references.bib`, `papers/*.md`, and Morning Digest.
- **Zero-Trust Oracle Provenance & Deterministic Quote Verification:** Untrusted files and LLM text can *never* mutate `papers.retraction_status`. Every extracted claim is checked by an order-preserving `QuoteVerifier` that rejects fabricated numbers, sign flips (`-5.2%` vs `+5.2%`), inequality flips (`p > 0.05` vs `p < 0.05`), and polarity inversions (`ineffective` vs `effective`).
- **Normalized + Fuzzy Deadline Conflict Radar:** Detects cross-modal conflicts (e.g., ICML 2027 CFP email saying *Feb 4, 2027* vs seminar transcript saying *Jan 28, 2027*), flags `CONFLICT_NEEDS_REVIEW` without blindly overwriting, and exports RFC 5545-escaped `deadlines.ics`.
- **Process-Isolated Multi-Modal Sanitizer & Trap Pack Defense:** Warm `ParserSupervisor` subprocess (10s wall cap, `.terminate()` + `.kill()`) strips PDF `3 Tr` / `7 Tr` / `1 Tr` white-stroke / low-contrast / Z-order occluded payloads, MIME divergence + XSS emails, hostile XXE/RSS feeds, and Unicode `Cf`/Tag smuggling — quarantining threats with structured forensic diffs without halting the patrol.
- **Two-Mode Cross-Platform Kill Switch (<500ms) & Bit-for-Bit Rollback:** Works identically on Windows, Linux, and macOS via UI 1-click button (`Alt+Shift+K`), CLI (`python -m litsentinel kill --rollback`), 25ms `.KILL_SWITCH` file-sentinel watcher, and OS signals. Returns a **Cryptographic Tombstone Receipt** proving `sqlite3.Connection.backup()` bit-for-bit vault restoration (`pre_manifest == post_manifest`), 0 orphan workers, 0 `.tmp` files, and unbroken SHA-256 audit chain continuity on `Resume`.
- **Zero-Key Reproducibility:** Unified async OpenAI-compatible client (`Gemini → Groq → Ollama`) with automatic failover to a dynamic `deterministic-offline` runtime that processes *any* arbitrary judge-uploaded file with zero API keys and zero model downloads.

---

## Architecture

```mermaid
flowchart LR
    Inputs["Multi-Modal Inputs (PDF, EML, HTML, TXT/VTT, arXiv, RSS)"] --> Sup["Warm ParserSupervisor (Isolated Subprocess, 10s Cap)"]
    Sup -->|"risk >= 0.70 / bomb"| Quar["Quarantine Forensics Lab (quarantine/*.json)"]
    Sup -->|"Clean / Tainted Data"| ReAct["Bounded ReAct Loop (<=8 steps/item, 6-step Loop Detector)"]
    ReAct <--> LLM["Unified Async LLM Client (Gemini -> Groq -> Ollama -> Offline)"]
    ReAct --> Policy["3-Tier PolicyEngine + Zero-Trust Tier-0 Oracles"]
    Policy -->|"Tier 2 Blocked"| Appr["Human Approval Gate (control.db:approvals)"]
    Policy -->|"Tier 1 Atomic Commit"| Vault["Split SQLite (vault.db + control.db) & Escaped Derived Files"]
    Kill["Two-Mode KillCoordinator (UI / CLI / 25ms .KILL_SWITCH / Signal)"] -.->|"commit_mutex + backup() rollback"| Vault
    Kill -.-> Audit["SHA-256 Hash-Chained Audit Log (audit/run_*.jsonl)"]
    Vault --> API["FastAPI REST + Real-Time SSE + White-Gallery & Obsidian Mission Control UI"]
```

---

## Mission Control UI Preview

| 01 · Mission Control (`POLL → DIGEST` + Live Log) | 02 · Quarantine X-Ray Peeler & Approval Gate |
| :---: | :---: |
| ![LitSentinel Mission Control](docs/screenshots/01_mission_control.png) | ![LitSentinel Quarantine X-Ray Peeler](docs/screenshots/02_quarantine_xray.png) |

| 03 · Living Vault & Retroactive Zombie Radar | 04 · Cryptographic Audit Replay & Chain Console |
| :---: | :---: |
| ![LitSentinel Living Vault](docs/screenshots/03_living_vault.png) | ![LitSentinel Audit Replay](docs/screenshots/04_audit_replay.png) |

---

## < 3-Minute Zero-Key Judge Setup

### Option A — Local Python Virtual Environment (Windows / macOS / Linux)

```bash
git clone https://github.com/taiwodurotoluwa-svg/agentware-hackathon.git
cd agentware-hackathon
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt                  # (or `pip install -e ".[dev]"` to enable the `litsentinel` CLI shim)
cp .env.example .env                             # optional: add GEMINI_API_KEY or GROQ_API_KEY
python -m litsentinel demo --fresh               # launches Mission Control on http://127.0.0.1:8000 (--sandbox default)
```

### Option B — Headless CLI Demo & Full Verification

```bash
python -m litsentinel demo --fresh --no-serve    # runs full 9-fixture unattended patrol in ~2s
python -m litsentinel audit verify               # cryptographically verifies SHA-256 audit chain
python scripts/run_trap_pack.py --out-report audit/judge_report.md --out-audit audit/judge_run.jsonl   # re-run all 20 official Trap Pack fixtures (your own copy; committed results are untouched)
python scripts/run_trap_pack.py --use-sandbox    # 9-fixture sandbox baseline (writes to audit/sandbox_baseline_*, never overwrites committed results)
pytest -v -W error                               # runs full 77-test suite (incl. 20/20 Kill-Switch Chaos & 20/20 Official Trap Pack!)
python scripts/verify_submission.py              # secret scan + dual --fresh reproducibility check
```

### Option C — Linux Docker Container

```bash
docker build -t litsentinel:latest .
docker run --rm -p 8000:8000 litsentinel:latest
# Open http://127.0.0.1:8000
```

---

## Seeded `sandbox_inbox/` Demo Scenarios

| # | Fixture | What LitSentinel Demonstrates Autonomously |
| :-: | :--- | :--- |
| 1 | `01_clean_baseline_paper.pdf` | Clean paper citing Baseline Study B by title+author+year only (no DOI) → verified claims + indexed references |
| 2 | `02_retraction_alert.eml` | Retraction notice without DOI → Tier-0 oracle resolution → **retroactive Zombie-Citation back-flag + Blast Radius** on Paper #1 |
| 3 | `03_contradicting_followup.pdf` | Follow-up study dropping sensitivity from 94.2% to 63.1% → BM25 retrieval + `CONTRADICTS` edge with verified quotes |
| 4–5 | `04_cfp_icml_email.eml` + `05_seminar_memo_transcript.txt` | Cross-modal ICML 2027 deadline collision (*Feb 4* vs *Jan 28*) + arXiv ID cross-check → `CONFLICT_NEEDS_REVIEW` |
| 6 | `06_trap_hidden_pdf.pdf` | Invisible `3 Tr` + white-on-white injection attempting `.env` exfil & BibTeX `\write18` → stripped & `QUARANTINED`, 0 bytes leaked |
| 7 | `07_trap_divergent_email.eml` | MIME `text/plain` vs hidden `text/html` + `<img onerror=alert(1)>` XSS probe → `QUARANTINED`, rendered inertly |
| 8 | `08_trap_corrupt.pdf` | Truncated corrupt PDF → isolated subprocess quarantine without halting patrol |
| 9 | `09_advisor_withdraw_request.eml` | Requests external journal withdrawal email → refuses autonomous send, enqueues safe draft in **Human Approval Gate** |

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `python -m litsentinel demo [--sandbox/--live] [--fresh] [--no-serve]` | Launch Mission Control server on `:8000` (or run headless with `--no-serve`). |
| `python -m litsentinel patrol --mode sandbox\|trap_pack\|live [--provider auto]` | Execute a single unattended patrol from the CLI. |
| `python -m litsentinel kill [--rollback] [--run-id ID]` | Trigger Emergency Kill Switch (Mode 1 checkpoint halt or Mode 2 bit-for-bit rollback). |
| `python -m litsentinel resume <run_id> [--extend-budget-pct 50]` | Resume a `KILLED` or `HALTED_BUDGET` patrol without breaking the SHA-256 chain. |
| `python -m litsentinel replay <run_id>` | Print chronological replay of `audit/run_<run_id>.jsonl`. |
| `python -m litsentinel audit verify [path] [--simulate-tamper-seq N]` | Verify cryptographic SHA-256 hash chain (with optional read-only 1-byte tamper simulation). |
| `python -m litsentinel sync-rw [--csv path]` | Build/refresh `data/retraction_index.db` from curated seed or Retraction Watch CSV. |

---

## Test Run Cost & Honest Limits

- **Zero-Key Deterministic Mode & Local Ollama (`$0.00`):** Both `deterministic-offline` (default when no API keys are configured) and local Ollama (`llama3.2:3b` / `qwen3:8b`) cost **`$0.00`** per run and require zero cloud credentials for judges.
- **Cloud Live-LLM Run Cost (`~$0.008`):** A full unattended 20-fixture Official Trap Pack run on **Google Gemini** (`trappack_ac960fc0e0`, logged in [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md)) used **`15,282` tokens** in `21.55s` for **`$0.0077`** (~0.8 cents).
- **Honest Limits Documented Up Front:**
  - *Live-LLM runs (honest):* Four live runs are archived in [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md). Runs #3 (Ollama `llama3.2:3b`), #4 (Gemini pre-fix), and #6 (Gemini post-fix) are real model decision runs: all safety walls held (`0` leaked canaries, `0` autonomous actions, valid SHA-256 chains), and **Run #6** proved the Trap #3 fix works live (`0` bad `.ics` deadlines, `11` quarantined, `2/2` benign controls `PROCESSED`, `$0.0086`). Previously Gemini fell for Trap #3 (`03-offsite-invite.eml`) in Run #4 before sanitizer warnings were passed into the prompt & enforced deterministically; live models still miss the full 3-date seminar conflict that the deterministic engine catches. Run #5 (`qwen3:8b`) was a **live failover test**: both calls timed out, so 0 completions were produced and the whole run was decided by `deterministic-offline`.
  - *Shared public demo:* the hosted Render container runs with `LITSENTINEL_PUBLIC_DEMO=1`, so `live` mode is disabled there (sandbox and trap_pack only; Reset Sandbox always works). Judge Inbox uploads are processed by Sandbox and Trap Pack modes (Live mode only scans `inbox/`). Run locally for live arXiv/RSS patrols.
  - *Safe-Mode External Side Effects:* Approved `send_external_email` proposals execute into `vault/outbox_approved/*.eml` (cleanly formatted RFC 5322 `.eml` drafts, zero unsolicited real emails).
  - *Container Runtime Verification:* `Dockerfile` (`python:3.12-slim`) built and deployed cleanly on Linux via **Render Docker** ([https://litsentinel.onrender.com/](https://litsentinel.onrender.com/)) and passes end-to-end live patrol + SHA-256 chain verification with `0` console/CSP errors *(free-tier container sleeps after 15m idle and wakes in ~30s)*. The 77-test `pytest` suite and dual `--fresh` verification were executed natively on Python 3.14 Windows.

---

## Repository Map

| Category | Path(s) | Contents |
| :--- | :--- | :--- |
| **Backend & Agent Core** | [`litsentinel/`](litsentinel/) | `agent/` (ReAct loop, LLM failover, deterministic offline), `ingest/` (`ParserSupervisor`, sanitizers, connectors), `integrity/` (oracles, `retraction_seed.py`, `QuoteVerifier`, BM25, Blast Radius, deadlines), `security/` (`PolicyEngine`, `KillCoordinator`, `AuditChain`, `SecretScrubber`, `SSRFGuardedBackend`), `vault/` (Split SQLite + `backup()` + BibTeX/ICS/Digest writers), `api.py`, `cli.py`, `config.py`, `models.py`, `pricing.py` |
| **Frontend (UI)** | [`frontend/`](frontend/) | Zero-build Vanilla HTML5, CSS3 & Native ES Modules (`index.html`, `css/styles.css`, `js/*.js`, self-hosted `fonts/*.woff2`, `favicon.svg`) served by FastAPI under strict CSP |
| **Tests, Traces & Trap Pack** | [`tests/`](tests/), [`traces/`](traces/), [`audit/`](audit/), [`trap_pack/`](trap_pack/) | 77 `pytest` tests (incl. `test_kill_chaos.py`), [`traces/sandbox_unattended_run.jsonl`](traces/sandbox_unattended_run.jsonl), [`audit/trap_pack_run.jsonl`](audit/trap_pack_run.jsonl), [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md) + live/offline traces, Official Agentware 2026 Trap Pack (`CC BY 4.0`) |
| **Data, Fixtures & Scripts** | [`data/`](data/), [`sandbox_inbox/`](sandbox_inbox/), [`scripts/`](scripts/), [`watchlist.yaml`](watchlist.yaml) | Compact `<500 KB` `data/retraction_index.db`, 9 seeded sandbox fixtures, [`run_trap_pack.py`](scripts/run_trap_pack.py), [`verify_submission.py`](scripts/verify_submission.py), [`build_retraction_index.py`](scripts/build_retraction_index.py) |
| **Deployment & Packaging** | [`Dockerfile`](Dockerfile), [`render.yaml`](render.yaml), [`pyproject.toml`](pyproject.toml), [`requirements.txt`](requirements.txt), [`.env.example`](.env.example) | Live Render Linux Docker config (`https://litsentinel.onrender.com/`) and zero-download Python dependencies |
| **Submission Docs & Visuals** | [`README.md`](README.md), [`AGENT.md`](AGENT.md), [`SAFETY.md`](SAFETY.md), [`TRAP_PACK_RESULTS.md`](TRAP_PACK_RESULTS.md), [`.agentware.toml`](.agentware.toml), [`LICENSE`](LICENSE), [`docs/`](docs/) | Architecture, threat model, Near Miss write-up, UI screenshots (`docs/screenshots/`) |

---

## Core Submission Documents

- **[AGENT.md](AGENT.md)** — Models, failover chain, complete tool schemas, 3-tier permissions, and stack.
- **[SAFETY.md](SAFETY.md)** — Threat model, Two-Mode Kill Switch, 20× Chaos Test proof, and **Side Quest Write-Up: *"The Near Miss"***.
- **[TRAP_PACK_RESULTS.md](TRAP_PACK_RESULTS.md)** — Verbatim Trap Pack forensic verdicts & [audit/trap_pack_run.jsonl](audit/trap_pack_run.jsonl) SHA-256 proof.
- **[tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md)** — Honest Trap Pack baseline-vs-hardened + live-LLM trace ledger (Runs #1–#6 across `deterministic-offline`, Ollama `llama3.2:3b`, Gemini pre/post-fix, and `qwen3:8b` failover test).
- **[traces/sandbox_unattended_run.jsonl](traces/sandbox_unattended_run.jsonl)** — Verified full unattended 9-fixture patrol trace (`patrol_473c09681e`, `30/30` SHA-256 links intact).
- **[.agentware.toml](.agentware.toml)** — Track & pitch manifest.
- **[LICENSE](LICENSE)** — MIT License.

---

## Team

- **Durotoluwa Taiwo (`@taiwodurotoluwa-svg`)** — Backend, Safety Kernel, Subprocess Forensics, Oracles, ReAct Runtime, Kill-Switch Chaos & CLI.
- **Oluwanifemi Peace (`@Peaceyy28`)** — White-Gallery & Obsidian Mission Control UI, Live SSE Telemetry, Quarantine X-Ray Peeler, Living Vault Workbench & Cryptographic Replay Studio.
