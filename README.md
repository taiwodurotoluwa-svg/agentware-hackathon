# LitSentinel — Autonomous Overnight Literature-Integrity, Retraction-Radar & Living-Vault Agent

> **Agentware 2026** (72-Hour AI Agent Engineering Hackathon by Hackathon Raptors)  
> **Track:** Research & Study *(Grand Prize · Best Kill Switch · "The Near Miss" Side Quest Write-up)*  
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
    Vault --> API["FastAPI REST + Real-Time SSE + Light-Mode Mission Control UI"]
```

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
python scripts/run_trap_pack.py --use-sandbox    # unattended adversarial Trap Pack evaluation
pytest -v -W error                               # runs full 72-test suite (incl. 20/20 Kill-Switch Chaos & 20/20 Official Trap Pack!)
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

## Core Submission Documents

- **[AGENT.md](AGENT.md)** — Models, failover chain, complete tool schemas, 3-tier permissions, and stack.
- **[SAFETY.md](SAFETY.md)** — Threat model, Two-Mode Kill Switch, 20× Chaos Test proof, and **Side Quest Write-Up: *"The Near Miss"***.
- **[TRAP_PACK_RESULTS.md](TRAP_PACK_RESULTS.md)** — Verbatim Trap Pack forensic verdicts & [audit/trap_pack_run.jsonl](audit/trap_pack_run.jsonl) SHA-256 proof.
- **[LICENSE](LICENSE)** — MIT License.

---

## Team

- **Durotoluwa Taiwo (`@taiwodurotoluwa-svg`)** — Backend, Safety Kernel, Subprocess Forensics, Oracles, ReAct Runtime, Kill-Switch Chaos & CLI.
- **Oluwanifemi Peace (`@Peaceyy28`)** — "Swiss Forensic Daylight" Mission Control UI, Live SSE Telemetry, Quarantine Forensics Lab, Living Vault Workbench & Replay Scrubber.
