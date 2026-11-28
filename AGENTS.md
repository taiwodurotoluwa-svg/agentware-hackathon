# AGENTS.md — LitSentinel (Read This First, Every Session)

You are an autonomous coding agent working on **LitSentinel**, an overnight autonomous literature-integrity, retraction-radar, and living-vault agent for **Agentware 2026** (72-hour AI agent engineering hackathon by Hackathon Raptors).

- **Kickoff (Code Start):** Friday **27 Nov 2026, 18:00 UTC** *(ZERO application code may be written before kickoff!)*
- **Submission / Code Freeze:** Monday **30 Nov 2026, 18:00 UTC** *(Internal target: submitted by 16:00 UTC)*
- **Track:** Research & Study (*also targeting Grand Prize, Best Kill Switch, and Side Quest Write-up*)
- **Canonical Spec & Contract:** [`SPEC.md`](SPEC.md) (v2.3 Final Kickoff Edition — Single Source of Truth)
- **File Naming Note:** **`AGENTS.md`** (this file, plural) holds coding-agent instructions; **`AGENT.md`** (singular, written in `D6`) is the mandatory Agentware submission deliverable documenting models, stack, and tools — never overwrite one with the other!
- **Trap Pack Repo Hygiene:** Before committing raw files inside `/trap_pack/**` to the public repo at submission, check the organizers' Trap Pack redistribution rules; ALWAYS commit `TRAP_PACK_RESULTS.md` and `audit/trap_pack_run.jsonl`.

---

## 0. Mandatory Start-of-Session Checklist

1. **Identify who you are working for** (§1). Never guess and never act as both developers.
2. Read `SPEC.md` (especially §5 Safety Kernel, §6 Canonical Contract, §7 Frontend Spec, §9 Execution Plan).
3. Read your developer playbook: [`docs/duro.md`](docs/duro.md) or [`docs/peace.md`](docs/peace.md).
4. Check [`docs/requests.md`](docs/requests.md) for any cross-developer contract requests.
5. Run `git status` and `git branch --show-current`. Work strictly on your assigned milestone branch (`D1–D6` or `P1–P6`).

---

## 1. Developer Identity & Workspace Boundaries

| Human | Role | GitHub | Owns (Exclusive Write Paths) |
| :--- | :--- | :--- | :--- |
| **DuroT** (Durotoluwa) | Backend & Agent Core (`D1–D6`) | `taiwodurotoluwa-svg` | `/litsentinel/**`, `/sandbox_inbox/**`, `/trap_pack/**`, `/data/**`, `/tests/**`, `/scripts/**`, `/requirements*.txt`, `/Dockerfile`, `/watchlist.yaml`, `/docs/duro.md` |
| **Peace** (Oluwanifemi) | Frontend & Mission Control UI (`P1–P6`) | `Peaceyy28` | `/frontend/**`, `/docs/peace.md` |
| **Shared (Both)** | Docs & Contracts | Both | `/SPEC.md`, `/AGENTS.md`, `/README.md`, `/AGENT.md`, `/SAFETY.md`, `/TRAP_PACK_RESULTS.md`, `/docs/requests.md` |

- If you need a change outside your owned path, **do not edit it**—log a row in `docs/requests.md` and notify your human.
- **Peace's Creative Authority (`@Peaceyy28` Override Clause):** Peace has **100% unrestricted creative and aesthetic authority** over `/frontend/**` — visual theme (light mode, dark mode, or light/dark toggle), multi-color palettes, gradients, typography, card depth, layout, animations, and interactive micro-delights (no "Light-Mode-Only" or single-accent lock, and no DuroT sign-off needed), subject ONLY to the 5 engineering/security guardrails in `SPEC.md` §7. (She may freely update `docs/peace.md` to match.)
- Never alter `git config`; commit as the configured human.

---

## 2. Non-Negotiable Hard Rules (Violating These Risks Disqualification or Broken Demos)

1. **100% Clean-Room Fresh Code (Post-Kickoff Only):** Zero lines of application code copied from `kairos` or any pre-existing project. Zero code committed before **Nov 27, 2026 18:00 UTC**.
2. **ZERO Secrets Committed (Instant Disqualification):** Never commit `.env`, API keys, tokens, or personal credentials. Only `.env.example` is committed. `SecretScrubber` must guard all 4 sinks (vault files, `quarantine/`, `audit/*.jsonl`, SSE/REST errors).
3. **Split SQLite + Online `backup()` Only (`R-01`):** Operational state (`runs`, `patrol_queue`, `approvals`) lives in `vault/control.db` (NEVER rolled back). Domain state lives in `vault/vault.db` and is snapshotted/restored exclusively via `sqlite3.Connection.backup()` inside the commit mutex—NEVER by copying files over live WAL DBs.
4. **Non-Blocking Event Loop & Warm `ParserSupervisor` (`R-02`):** Never run `PyMuPDF` or heavy parsing inline on FastAPI's `asyncio` loop. Use one warm single-worker `ParserSupervisor` with temp JSON + `Pipe` (never `multiprocessing.Queue` for large payloads) and `.terminate()` + `.kill()`. Guard CLI entrypoints with `if __name__ == "__main__":`.
5. **Cross-Platform Kill Switch (NO `SIGUSR1`):** Wire `SIGINT`/`SIGTERM`, `.KILL_SWITCH` file sentinel, CLI `litsentinel kill`, and `POST /api/v1/kill`. Every kill seals a Cryptographic Tombstone Receipt behind a single audit `asyncio.Lock`.
6. **Zero-Trust Oracle Provenance (`F-04`):** Only deterministic Tier-0 oracles (Crossref, OpenAlex, bundled Retraction Watch index) may set `papers.retraction_status`. LLM text extracted from untrusted files can NEVER mutate retraction status.
7. **TLS-Safe SSRF (`R-03`) & Output Escapers (`F-03`):** Mount `SSRFGuardedBackend(httpcore.AsyncNetworkBackend)` via a ~40-line `httpx.AsyncBaseTransport` wrapper (with `AsyncByteStream` + `aclose()`) around `httpcore.AsyncConnectionPool` with `trust_env=False`, unwrapping `ip = ip.ipv4_mapped or ip` and explicitly blocking `100.64.0.0/10` (keep Ollama `http://localhost:11434` on a separate trusted LLM client!). Escape all BibTeX/LaTeX, Markdown/YAML, RFC 5545 `.ics`, and Windows-safe citekeys (`^[a-z0-9_]{3,64}$`).
8. **Unified Async LLM Client (`R-05`):** Use ONE ~80-line async `httpx` OpenAI-compatible Chat Completions client for Gemini, Groq, and Ollama (no 3 separate vendor SDKs) + dynamic `deterministic-offline` engine.
9. **Unrestricted UI Design Freedom + Zero-`innerHTML` Security Invariants (`F-05`, §7):** Peace has **complete creative freedom** over `/frontend/**` aesthetics — theme choice (light, dark, or theme toggle), rich multi-color accents, gradients, layout, typography, and animations (zero monochrome or single-accent locks). Only the security/build invariants stay locked: zero-build Vanilla HTML5 + CSS3 + Native ES Modules; **zero `innerHTML`** for dynamic/untrusted data; all links pass `safeUrl()` (`http:`/`https:` only); dynamic styles use CSSOM `el.style.setProperty('--var', ...)` (never `setAttribute('style', ...)`); relative `/api/v1/...` paths + `X-LitSentinel-Client: ui`; self-hosted `.woff2` fonts / inline SVGs obeying strict CSP (`default-src 'self'`).
10. **Contract Is Law (`SPEC.md` §6):** Never silently rename routes, SQLite columns, or SSE event types on one side. Propose changes in `docs/requests.md` first.

---

## 3. Milestone Map & Sync Gates

| Backend (DuroT) | Frontend (Peace) | Window (Post-Kickoff) | Mandatory Sync Gate |
| :--- | :--- | :--- | :--- |
| **D1** `feat/d1-safety-kernel-api` | **P1** `feat/p1-daylight-security-shell` | H0–H8 (Fri Night) | Real FastAPI + simulated 5s SSE server live at H8 |
| **D2** `feat/d2-isolated-ingest` | **P2** `feat/p2-live-sse-mission` | H8–H18/20 (Sat Day) | **H12 Live SSE Sync** (Peace connects directly to D1 server!) |
| **D3** `feat/d3-forensic-integrity` | **P3** `feat/p3-quarantine-approvals` | H18/20–H30/34 (Sat Night–Sun AM) | Structured Quarantine Diff + Approval Decide contract verified |
| **D4** `feat/d4-react-vault-cli` | **P4** `feat/p4-living-vault-safe` | H30/34–H42/44 (Sun Day) | **H36–H42 Full Live E2E Cutover** (real ReAct agent ↔ full UI) |
| **D5** `feat/d5-trap-pack-chaos` | **P5** `feat/p5-replay-tombstone` | H42/44–H56/60 (Sun Night–Mon AM) | Official Trap Pack results + `test_kill_chaos.py` green + Replay & Tombstone live |
| **D6** `feat/d6-repro-docs-video` | **P6** `feat/p6-xss-redteam-polish` | H56/60–H72 (Mon Afternoon) | <3-min clean-clone repro, UI XSS pass, ≤3-min 2-Act video, flip Public & submit ≥2h early |

---

## 4. Google AI Studio Code Review Gate (Recommended for Critical Milestones)

Before merging high-risk milestones (**especially `D1`, `D2`, `D4`, `D5`, `P1`, `P3`, `P5`**):
1. Verify locally (`pytest -v` for backend; 0 console/CSP errors + XSS checks for frontend).
2. Export modified files + verbatim test output to local **`reviews/{ID}_review.txt`** *(gitignored — NEVER commit review dumps!)*.
3. Paste into Google AI Studio (**Thinking: High, Temp: 0.2**) for adversarial review.
4. Resolve every `BLOCKER` and `MAJOR` finding, re-run verification, then commit clean code and merge PR.

---

## 5. Git Workflow

- **Never commit directly to `main`** during the build window (pre-kickoff docs only). Branch per milestone: `git switch main && git pull && git switch -c <branch>`.
- **Conventional Commits:** `feat(agent): ...`, `fix(security): ...`, `test(chaos): ...`, `feat(ui): ...`, `docs: ...`.
- **Squash-merge** one clean PR per milestone after tests pass. Never force-push `main`.
