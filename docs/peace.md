# Peace Frontend Playbook (`P1–P6`) — LitSentinel

> **Owner:** Oluwanifemi Ojewusi (`@Peaceyy28`)  
> **Scope:** `/frontend/**` (Creative & UX authority over LitSentinel's Light-Mode Mission Control!)  
> **Canonical Reference:** [`../SPEC.md`](../SPEC.md) §6 (API/SSE Contract) & §7 ("Swiss Forensic Daylight" UI Spec)

---

## Creative Direction & Security Rules (Non-Negotiable)
1. **LIGHT MODE ONLY ("Swiss Forensic Daylight"):**
   - Pure alabaster canvas (`#F8FAFC`), crisp elevated white cards (`#FFFFFF`), soft paper code/diff surfaces (`#F1F5F9`), `1px` hairline borders (`#E2E8F0`), deep slate ink (`#0F172A`), whisper-soft elevation shadows.
   - **No dark mode toggle, no dark hero sections, no dark terminal boxes** — even BibTeX, Quarantine diffs, and JSON audit blocks live on crisp light paper!
   - **Distinct from Kairos:** Operations, Live Telemetry, Retraction/Zombie Radar, Multi-Modal Quarantine Forensics, and Living Disk Artifacts are the hero tabs (NOT a comparison matrix).
2. **Exact Same 3 Languages (`HTML5`, `CSS3`, `JavaScript`) — Zero Build Step:**
   - Use **Native Browser ES Modules** (`<script type="module" src="js/main.js">`) — pure JS, zero npm/webpack, served directly by FastAPI at `http://127.0.0.1:8000`.
   - Self-host minimal `.woff2` font subsets (`Plus Jakarta Sans`, `Newsreader`, `JetBrains Mono`, ~120 KB total) in `frontend/fonts/` + inline Lucide SVG icons so the UI works **100% offline** and obeys strict CSP (`default-src 'self'`).
3. **Hard Frontend Security Invariants (Trap Pack XSS Defense!):**
   - **ZERO `innerHTML`** anywhere for dynamic/untrusted text — construct 100% of DOM via `dom.js` (`el()` + `textContent`).
   - Every external link (DOI, submission URL, arXiv link) passes **`safeUrl(u)`** allowing strictly `http:` and `https:` via `new URL(u)` (blocking `javascript:`, `data:`, `vbscript:`, `file:`).
   - Under strict CSP `style-src 'self'`, drive dynamic progress bars / gauge widths via **CSSOM `el.style.setProperty('--pct', ...)`** — NEVER `el.setAttribute('style', ...)`!
   - Include `X-LitSentinel-Client: ui` + `Content-Type: application/json` on every `POST` request in `api.js`.

---

## Milestones & Acceptance Checklists

### [ ] P1 — "Swiss Forensic Daylight" Design System & Safe Shell (`feat/p1-daylight-security-shell`, H0–H8)
- [ ] `frontend/index.html` semantic shell + `frontend/fonts/` self-hosted `.woff2` subsets + `frontend/css/styles.css` Light-Mode-Only design tokens & hairline elevation system.
- [ ] `js/dom.js`: safe `el(tag, props, children)` helper (strictly rejects `on*`, `style`, `srcdoc`, `innerHTML`) + `safeUrl(u)` + crisp inline Lucide SVG icon helper.
- [ ] `js/store.js`: ~60-line central reactive Pub/Sub store with `requestAnimationFrame` batching.
- [ ] `js/api.js`: typed REST client for all §6.2 endpoints (automatically attaches `X-LitSentinel-Client: ui` + `Content-Type: application/json`, cleanly surfaces `409 Conflict` / `423 Locked`).
- [ ] `js/sse.js`: resilient `EventSource` client sending `after_seq`, handling all 6 SSE events (`snapshot`, `stage`, `audit`, `budget`, `vault_updated`, `terminal`), immediately calling `es.close()` on `terminal`, and gracefully falling back to REST polling.
- [ ] Sticky **Mission Command Bar**: `LitSentinel` wordmark, animated Agent State Pill, Active Provider Badge (`Gemini`/`Groq`/`Ollama`/`Deterministic-Offline`), Mode Selector (`Sandbox`/`Trap Pack`/`Live`), `Reset Sandbox`, `Run Patrol` CTA, and unmistakable tactile **Two-Mode EMERGENCY KILL SWITCH** (`Halt (Keep Checkpoints)` vs `Kill & Rollback Run`).
- [ ] **Verify:** Boots cleanly with 0 console/CSP errors; Light-Mode contrast passes WCAG AA.

### [ ] P2 — Live Patrol Telemetry Connected to D1 Server (`feat/p2-live-sse-mission`, H8–H18 — **H12 Live Sync!**)
- [ ] **H12 Sync:** Connect directly to DuroT's live D1 FastAPI/SSE server (no static JSON mock cliff!).
- [ ] Animated 7-node **State-Machine Pipeline Rail** (`POLL → SANITIZE → REACT → RETRACTION RADAR → VERIFY → COMMIT → DIGEST`) lighting up live on SSE `stage` events.
- [ ] Live SVG/CSS **Budget & Circuit-Breaker Gauges** (Steps, Tokens, Cost, Wall-Clock, Items Processed vs. Quarantined) using CSSOM `el.style.setProperty('--pct', ...)`.
- [ ] Real-time filterable **Patrol Activity Stream** (`All`, `Tools`, `Security`, `Integrity`, `Vault Writes`) strictly capped at **200 DOM nodes** with incremental `seq` appends (no full re-render flicker).
- [ ] Silky slide-over **Event Forensics Drawer** on card click (policy tier badge `0/1/2`, redacted inputs, decision rationale, latency, `prev_hash → entry_hash`).
- [ ] Auto-attach on browser refresh via `GET /api/v1/health` (`active_run_id`) + SSE `after_seq` replay.
- [ ] **Verify:** Streams live D1 SSE smoothly at 60fps; refreshing mid-patrol restores state cleanly with 0 CSP/CORS errors.

### [ ] P3 — Split-Pane Quarantine Forensics Lab & Approval Gate (`feat/p3-quarantine-approvals`, H18–H30)
- [ ] **Quarantine & Trap-Pack Forensics Lab (`js/quarantine.js`):** Artifact list (modality icon + risk pill) + interactive **Split-Pane Sanitizer Inspector** fetching `GET /api/v1/quarantine/{artifact_id}`:
  - Left pane: isolated stripped hidden payloads (PDF `3 Tr` / white-on-white spans with coordinates, hidden HTML divs, MIME divergence) rendered strictly via `textContent` on light paper.
  - Right pane: clean sanitized excerpt + animated Risk Score Meter + triggered Policy Rule badges.
- [ ] **Human Approval Gate:** Crisp card queue for blocked Tier-2 intents (`GET /api/v1/approvals`), showing triggering artifact, proposed payload preview, rationale, and working **`Approve`** / **`Reject`** buttons (`POST /api/v1/approvals/{id}/decide`).
- [ ] Immediately renders the resulting Safe-Mode execution receipt (`execution_artifact_path`, e.g. `vault/outbox_approved/msg_01.eml`, + audit `seq`).
- [ ] **Verify:** Hostile `<img src=x onerror=alert(1)>` payload renders strictly as inert text; Approve/Reject updates status & receipt live.

### [ ] P4 — Interactive Living Vault Workbench (`feat/p4-living-vault-safe`, H30–H42 — **H36–H42 Full Live Cutover!**)
- [ ] 4 seamless light-mode sub-tabs (`js/vault.js`) backed by `GET /api/v1/vault/overview` & `/digest/latest`:
  1. **Integrity Radar (Hero Sub-Tab):** High-visibility Retraction & **Retroactive Zombie-Citation** crimson alert cards (showing `Detected via Retroactive Sweep` badge + cited DOI + oracle source) + expandable Contradiction sub-cards showing verified `Newsreader` serif verbatim quotes & page chips.
  2. **Live `references.bib` Viewer:** Pure-JS DOM `<span>` tokenizer (`textContent` only!) highlighting BibTeX keys, fields, and `% [WARNING: ...]` comments + one-click **Copy** & **Download `.bib`** (`/vault/export/bibtex`).
  3. **Deadlines & Conflict Resolver:** Chronological deadline cards + **Download `.ics`** (`/vault/export/ics`) + unmistakable side-by-side source comparison whenever `CONFLICT_NEEDS_REVIEW` triggers (all links through `safeUrl()`).
  4. **Structured Morning Digest Reader:** Print-grade light editorial layout rendered strictly from structured JSON (`GET /api/v1/vault/digest/latest`, zero HTML Markdown parsing!) + **Download `.md`**.
- [ ] **Sync Gate (H36–H42):** Wire full live D4 ReAct backend and verify `vault_updated` debounced refreshes E2E!

### [ ] P5 — Scoped Audit Replay Scrubber & Kill Tombstone UX (`feat/p5-replay-tombstone`, H42–H56)
- [ ] **Time-Travel Audit Replay Scrubber (`js/replay.js`):** Run selector + draggable step slider (`Step 0..N`) reconstructing the **Audit Log, Pipeline Rail, Budget Gauges, and Forensics Drawer** deterministically from `audit/run_*.jsonl`'s `stage` and `budget_snapshot` fields *(optional stretch: `Play/Pause` timer)*.
- [ ] Live **SHA-256 Chain Integrity Badge** + working **`Verify Chain`** button (`GET /api/v1/runs/{id}/audit/verify` → `✓ N/N Links Verified`).
- [ ] **Cryptographic Tombstone Receipt Banner:** Appears immediately when Kill Switch fires (`Halted in 41ms · Parser Worker Terminated · SQLite integrity_check: OK · 0 Partial Files · Audit Chain Valid`) with one-click **`Reset & Resume`** control.
- [ ] **Verify:** Full live patrol → Kill Switch → Tombstone Banner → Reset & Resume → Replay Scrubber works seamlessly E2E.

### [ ] P6 — Frontend XSS Red-Team, Micro-Polish & Demo Prep (`feat/p6-xss-redteam-polish`, H56–H72)
- [ ] Explicit UI XSS red-team pass injecting `<img src=x onerror=alert(1)>`, `javascript:alert(1)`, `{{7*7}}`, and long unbroken strings across Quarantine, Vault, Deadlines, and Digest views — 0 alerts, 0 layout breakages.
- [ ] Micro-interaction & empty/loading/error state polish across all tabs; verify WCAG AA contrast, keyboard tab order, visible focus rings, and `prefers-reduced-motion`.
- [ ] Verify 0 console errors & 0 CSP violations at desktop (`1440×900`) and tablet (`1024×768`) widths.
- [ ] Capture crisp Light-Mode screenshots for `README.md` and co-review the ≤3-min Demo Video & Side Quest write-up with DuroT.
