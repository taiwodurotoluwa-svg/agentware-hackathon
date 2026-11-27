# Peace Frontend Playbook (`P1–P6`) — LitSentinel

> **Owner:** Oluwanifemi Ojewusi (`@Peaceyy28`)  
> **Scope:** `/frontend/**` (Creative & UX authority over LitSentinel's Light-Mode Mission Control!)  
> **Canonical Reference:** [`../SPEC.md`](../SPEC.md) §6 (API/SSE Contract) & §7 ("Swiss Forensic Daylight" UI Spec)

---

## 0. Creative Authority & Override Clause (`@Peaceyy28` — Your Playground!)

**You (`@Peaceyy28`) hold full creative authority** over LitSentinel's visual design, color palette, typography, layout rhythm, animations, and interactive polish:
- **Customize Freely:** Treat the *"Swiss Forensic Daylight"* colors (§7.2) and Tekcify-inspired kinetic patterns (§7.3) as a **strong starting baseline, NOT strict rules**. You can swap accent colors, invent richer light-mode color stories, tweak typography/shapes/spacing, or design even cooler CSS3/ESM animations and micro-interactions — **no backend PR sign-off needed** for visual/UX changes!
- **Only 6 Guardrails Stay Locked:** (1) **Light-Mode-First View** (primary canvas & workspace stay crisp Light Mode with no dark-mode toggle, **while intentional high-contrast black/obsidian accent cards, buttons, spotlight panels, or footer bands ARE allowed** to make the light layout pop; WCAG AA ≥4.5:1 contrast everywhere), (2) **Zero-build `HTML5`/`CSS3`/Native ES Modules** (self-hosted fonts + inline SVGs for offline judges), (3) **Zero `innerHTML` + `safeUrl()` + CSSOM `setProperty()` + relative `/api/v1/...` + `X-LitSentinel-Client: ui`**, (4) **All §6 REST/SSE capabilities wired cleanly** (log contract additions in `docs/requests.md`), (5) **`inert` on hidden accordions/faces + `prefers-reduced-motion` + 200-node stream cap**, and (6) **100% clean-room distinct from `kairos`**.

---

## Creative Direction Baseline, Kinetic Motion & Security Rules
1. **LIGHT-MODE VIEW + HIGH-CONTRAST DARK ACCENTS (Suggested Baseline: "Swiss Forensic Daylight" — Customize Colors/Vibe Freely!):**
   - Matte gallery-paper alabaster canvas (`#F5F6F8`), elevated pure-white cards (`#FFFFFF`), recessed light-paper code/diff surfaces (`#EEF1F5`), architectural hairline keylines (`0 0 0 1px rgba(15,23,42,0.07)`), perceptual pastel washes via `color-mix(in oklab, var(--accent) 9%, white)`, pure-CSS light dot-grid (`radial-gradient`) for forensic trays, beveled squircle modality icons, and two-tone editorial section headers.
   - **Intentional Obsidian/Black Accents Welcome:** Keep the overall view clearly Light Mode (no dark-mode toggle), and feel free to use crisp black/obsidian (`#0B0D12` / `#000000`) strategically for high-impact contrast—e.g. primary pill buttons, the Cryptographic Tombstone / Verdict spotlight panel, dark badge chips, forensic back-faces, or the footer!
   - **4 Spacious Top-Level Tabs:** `Mission Control`, `Quarantine & Approvals`, `Living Vault`, `Audit Replay` (distinct from Kairos — Operations, Security Forensics, and Living Disk Artifacts lead).
2. **Tactile Motion Grammar (Tekcify-Inspired, Pure CSS3 + Tiny ESM — Zero Heavy Libraries!):**
   - **Dual Easings:** `--ease-out: cubic-bezier(.16, 1, .3, 1)` (drawers, wipes, lifts, grid accordions) + `--ease-spring: cubic-bezier(.34, 1.56, .64, 1)` (badges, `+` rotation, Kill Switch & quarantine pills).
   - **Core Pure-CSS Interactions (`P1–P4`):** Top `2px` live patrol progress rail (`scaleX()`), `.btn-pill` left-to-right background wipe + looping arrow (`+160% → -160% → 0`), directional row-fill hover wipes (`scaleX(0→1)` + label `+4px` + arrow `-45deg`) on Live Stream & Approval rows, smooth CSS Grid accordions (`grid-template-rows: 0fr → 1fr` + `+` `135deg` + **`inert` on collapsed panels**), card hover lift + diagonal specular sheen sweep, cycling stage squircle in Command Bar, and tilted pastel status stickers (`±2deg`) using **WCAG-AA `-ink` tokens** (`#065F46`, `#92400E`, `#B91C1C`, `#6D28D9`).
   - **Polish Interactions (`P6` stretch — optional `js/motion.js`):** Click-to-flip 3D inspector cards (`rotateY(180deg)` front summary ↔ back dot-grid forensic metadata, with **`inert` on hidden face** + plain `hidden` show/hide fallback under `prefers-reduced-motion`), gentle `±4deg` pointer tilt via CSSOM `--rx`/`--ry`, `IntersectionObserver` reveals (`data-visible`), and 4-bar Sound Equalizer toggle with opt-in procedural Web Audio API micro-ticks (default OFF, rendered ONLY in P6, zero external audio files).
   - **Skip Intentionally:** Zero Three.js/Matter.js/GSAP/Lenis scroll-jacking, zero full dark-mode theme toggle, zero custom `data:image/svg+xml` cursors.
   - **Full `@media (prefers-reduced-motion: reduce)`** override disabling non-essential animations cleanly.
3. **Exact Same 3 Languages (`HTML5`, `CSS3`, `JavaScript`) — Zero Build Step:**
   - Use **Native Browser ES Modules** (`<script type="module" src="js/main.js">`) — pure JS, zero npm/webpack, served directly by FastAPI at `http://127.0.0.1:8000`.
   - Self-host minimal `.woff2` font subsets (`Plus Jakarta Sans`, `Newsreader`, `JetBrains Mono`, ~120 KB total) in `frontend/fonts/` + inline Lucide SVG icons so the UI works **100% offline** and obeys strict CSP (`default-src 'self'`).
4. **Hard Frontend Security Invariants (Trap Pack XSS Defense!):**
   - **ZERO `innerHTML`** anywhere for dynamic/untrusted text — construct 100% of DOM via `dom.js` (`el()` + `textContent`).
   - Every external link (DOI, submission URL, arXiv link) passes **`safeUrl(u)`** allowing strictly `http:` and `https:` via `new URL(u)` (blocking `javascript:`, `data:`, `vbscript:`, `file:`).
   - Under strict CSP `style-src 'self'`, drive dynamic progress bars, gauge widths, and 3D tilt angles strictly via **CSSOM `el.style.setProperty('--pct', ...)`** — NEVER `el.setAttribute('style', ...)`!
   - Include `X-LitSentinel-Client: ui` + `Content-Type: application/json` on every `POST` request in `api.js` (sending `{}` on bodyless POSTs `/kill/reset`, `/resume`, `/sandbox/reset`), and ALWAYS use **relative `/api/v1/...` paths** in `api.js` and `sse.js` (prevents `localhost` vs `127.0.0.1` strict-CSP `default-src 'self'` blocks!).

---

## Senior Frontend Guardrails (7 Real Pitfalls to Dodge in `P1–P6`)
1. **Keep the Sticky Topbar Lean (Zero `1280px` Wrap):** Keep the pinned header to **5 crisp groups** (`Wordmark` · `4 Tabs` · `State Pill` · `Run Patrol →` · `EMERGENCY KILL`). Place operational knobs (`Mode`, `Provider Badge`, `Policy Inspector`, `Reset Sandbox`, `Judge Dropzone`) in a sleek secondary sub-bar inside the **Mission Control** tab so laptops never wrap or squash the Kill Switch.
2. **True Single-Action Kill Switch:** The crimson **`EMERGENCY KILL`** button MUST fire immediately on **1 click** (zero confirmation modal, fires `halt_keep_checkpoints` in `<50ms`). Put **`Kill & Rollback (Bit-for-Bit)`** on a tiny split-button caret (`▾`) or pre-armed toggle beside it—never hide instant kill behind a 2-click dropdown.
3. **Surgical DOM Patching (Protect 60fps Animations):** Mount static shells (Topbar, Pipeline Rail, Budget Gauges) **once** and patch only individual text nodes or CSSOM vars (`--pct`, `--progress`) in-place. Never full-re-render a container on rapid SSE ticks (or hover wipes, scroll position, and open accordions will snap shut!). Store open accordion IDs in a `Set` inside `store.js`.
4. **Discard Stale Async Fetches:** Use an `AbortController` (or monotonic `fetchGen` counter) per section in `api.js` when handling `vault_updated` bursts so a slow earlier REST response can never overwrite fresher data.
5. **Filename XSS & Running-State Guard on Judge Dropzone:** Judges can upload files literally named `<img src=x onerror=alert(1)>.pdf` — ALWAYS render `file.name` via `textContent`. Enforce client-side `<= 20 MB` + allowed extension check with clean inline feedback, and lock the dropzone while `status === 'RUNNING'`.
6. **Zero Missing Glyphs Offline:** Use `createElementNS` inline Lucide SVGs for ALL UI symbols (checkmarks, warnings, arrows) instead of Unicode dingbats, and make sure minimal `.woff2` subsets include Basic Latin + General Punctuation (`—`, `…`, `·`).
7. **90/10 Dark-Accent Restraint:** Keep **~85–90% of the viewport bright matte light paper** (`#F5F6F8` / `#FFFFFF`), reserving obsidian (`#0B0D12`) for **2–3 intentional high-contrast focal moments** (e.g., primary pill CTA, Cryptographic Tombstone Receipt spotlight panel, footer) so the page stays cohesive and never turns "zebra-striped".

---

## Milestones & Acceptance Checklists

### [ ] P1 — "Swiss Forensic Daylight" Design System, Kinetic Primitives & Safe Shell (`feat/p1-daylight-security-shell`, H0–H8)
- [ ] `frontend/index.html` semantic shell (4 clean top-level tabs + top `2px` progress rail) + `frontend/fonts/` self-hosted `.woff2` subsets + `frontend/css/styles.css` Light-Mode-First design tokens (WCAG-AA pill `-ink` tokens + optional `--bg-obsidian` accent surface), dual easing curves (`--ease-out`/`--ease-spring`), hairline keylines, `color-mix` pastel washes, beveled squircles, `.btn-pill` wipe+arrow-loop, `inert`-safe CSS Grid accordion utility, pure-CSS dot-grid, and `prefers-reduced-motion`.
- [ ] `js/dom.js`: safe `el(tag, props, children)` helper (strictly rejects `on*`, `style`, `srcdoc`, `innerHTML`) + `safeUrl(u)` + crisp inline Lucide SVG icon helper built strictly with **`document.createElementNS('http://www.w3.org/2000/svg', ...)`** *(note: `document.createElement('svg')` won't render, and never use `innerHTML`!)*.
- [ ] `js/store.js`: ~60-line central reactive Pub/Sub store with `requestAnimationFrame` batching + persistent `openAccordions` Set (surgical DOM patching — no full container re-renders on SSE ticks!).
- [ ] `js/api.js`: typed REST client using **relative `/api/v1/...` paths** + per-section `AbortController` / stale-response guard for all §6.2 endpoints (automatically attaches `X-LitSentinel-Client: ui` + `Content-Type: application/json`, sends `{}` on bodyless POSTs, supports multipart `/inbox/upload`, cleanly surfaces `409 Conflict` / `423 Locked`).
- [ ] `js/sse.js`: resilient `EventSource` client using relative `/api/v1/runs/{run_id}/stream` + `after_seq`, handling all 6 SSE events (`snapshot`, `stage`, `audit`, `budget`, `vault_updated`, `terminal`), immediately calling `es.close()` on `terminal`, and gracefully falling back to REST polling.
- [ ] Lean Sticky **Top Command Bar** (`LitSentinel` wordmark, 4 top-level tabs, animated Agent State Pill with cycling stage squircle, `.btn-pill` **`Run Patrol →`** CTA, and **true 1-click EMERGENCY KILL SWITCH** with `<kbd>Alt+Shift+K</kbd>` chord + split caret for `Kill & Rollback`) + **Mission Control Sub-Bar** (Active Provider Badge, Mode Selector, **Policy & Watchlist Inspector** toggle, `Reset Sandbox`). *(Do NOT add the Sound Equalizer button in P1 — add only in P6 if `motion.js` ships.)*
- [ ] **Verify:** Boots cleanly at `1280px` & `1440px` on both `localhost:8000` and `127.0.0.1:8000` with 0 console/CSP errors; Light-Mode contrast passes WCAG AA.

### [ ] P2 — Live Patrol Telemetry Connected to D1 Server (`feat/p2-live-sse-mission`, H8–H18 — **H12 Live Sync!**)
- [ ] **H12 Sync:** Connect directly to DuroT's live D1 FastAPI/SSE server (no static JSON mock cliff!).
- [ ] Top `2px` live progress rail (`--progress`) + animated 7-node **State-Machine Pipeline Rail** (`POLL → SANITIZE → REACT → RETRACTION RADAR → VERIFY → COMMIT → DIGEST`) lighting up live on SSE `stage` events.
- [ ] Live SVG/CSS **Budget & Circuit-Breaker Gauges** (Steps, Tokens, Cost, Wall-Clock, Items Processed vs. Quarantined) using CSSOM `el.style.setProperty('--pct', ...)` and tabular numerals.
- [ ] Compact **Live Drag-and-Drop Judge Inbox** inside Mission Control (`POST /api/v1/inbox/upload` accepting novel `.pdf`, `.eml`, `.html`, `.txt` `<=20 MB`) so judges can test arbitrary files straight from the browser!
- [ ] Real-time filterable **Patrol Activity Stream** (`All`, `Tools`, `Security`, `Integrity`, `Vault Writes`) strictly capped at **200 DOM nodes** with incremental `seq` appends and directional row-fill hover wipes (no full re-render flicker).
- [ ] Silky slide-over **Event Forensics Drawer** on card click (policy tier badge `0/1/2`, redacted inputs, decision rationale, latency, `prev_hash → entry_hash`) + read-only **Policy & Watchlist Drawer** (`GET /api/v1/policy`).
- [ ] Auto-attach on browser refresh via `GET /api/v1/health` (`active_run_id`) + SSE `after_seq` replay.
- [ ] **Verify:** Streams live D1 SSE smoothly at 60fps; refreshing mid-patrol restores state cleanly with 0 CSP/CORS errors.

### [ ] P3 — Split-Pane Quarantine Forensics Lab & Approval Gate (`feat/p3-quarantine-approvals`, H18–H30)
- [ ] **Quarantine & Trap-Pack Forensics Lab (`js/quarantine.js`):** Artifact list (beveled modality squircle + risk pill + tilted pastel verdict sticker) + interactive **Split-Pane Sanitizer Inspector** fetching `GET /api/v1/quarantine/{artifact_id}`:
  - Left pane: isolated stripped hidden payloads (PDF `3 Tr` / white-on-white spans with coordinates, hidden HTML divs, MIME divergence) rendered strictly via `textContent` on pure-CSS dot-grid light trays.
  - Right pane: clean sanitized excerpt + animated Risk Score Meter + triggered Policy Rule badges.
- [ ] **Human Approval Gate:** Crisp card queue for blocked Tier-2 intents (`GET /api/v1/approvals`) with directional hover wipes, showing triggering artifact, proposed payload preview, rationale, and working **`Approve`** / **`Reject`** buttons (`POST /api/v1/approvals/{id}/decide`).
- [ ] Immediately renders the resulting Safe-Mode execution receipt (`execution_artifact_path`, e.g. `vault/outbox_approved/msg_01.eml`, + audit `seq`).
- [ ] **Verify:** Hostile `<img src=x onerror=alert(1)>` payload renders strictly as inert text; Approve/Reject updates status & receipt live.

### [ ] P4 — Interactive Living Vault Workbench (`feat/p4-living-vault-safe`, H30–H42 — **H36–H42 Full Live Cutover!**)
- [ ] 4 seamless light-mode sub-tabs (`js/vault.js`) backed by `GET /api/v1/vault/overview` & `/digest/latest`:
  1. **Integrity Radar (Hero Sub-Tab):** High-visibility Retraction & **Retroactive Zombie-Citation** crimson alert cards (tactile hover lift + sheen + `RETROACTIVE CATCH` sticker + cited DOI + oracle source + **Blast Radius** strip showing contaminated vault papers & affected verified claims!) and **`inert`-safe CSS Grid smooth-accordion** Contradiction sub-cards showing verified `Newsreader` serif verbatim quotes & page chips. *(3D Flip Cards deferred cleanly to P6 stretch.)*
  2. **Live `references.bib` Viewer:** Pure-JS DOM `<span>` tokenizer (`textContent` only!) highlighting BibTeX keys, fields, and `% [WARNING: ...]` comments + one-click **Copy** & **Download `.bib`** (`/vault/export/bibtex`).
  3. **Deadlines & Conflict Resolver:** Chronological deadline cards + **Download `.ics`** (`/vault/export/ics`) + unmistakable side-by-side source comparison whenever `CONFLICT_NEEDS_REVIEW` triggers (all links through `safeUrl()`).
  4. **Structured Morning Digest Reader:** Print-grade light editorial layout rendered strictly from structured JSON (`GET /api/v1/vault/digest/latest`, zero HTML Markdown parsing!) + **Download `.md`**.
- [ ] **Sync Gate (H36–H42):** Wire full live D4 ReAct backend and verify `vault_updated` debounced refreshes E2E!

### [ ] P5 — Scoped Audit Replay Scrubber & Kill Tombstone UX (`feat/p5-replay-tombstone`, H42–H56)
- [ ] **Time-Travel Audit Replay Scrubber (`js/replay.js`):** Run selector + draggable step slider (`Step 0..N`) reconstructing the **Audit Log, Pipeline Rail, Budget Gauges, and Forensics Drawer** deterministically from `audit/run_*.jsonl`'s `stage` and `budget_snapshot` fields *(optional stretch: `Play/Pause` timer)*.
- [ ] Live **SHA-256 Chain Integrity Badge** + working **`Verify Chain`** button (`GET /api/v1/runs/{id}/audit/verify` → `✓ N/N Links Verified`) + interactive **`Test 1-Byte Tamper`** proof button (`?simulate_tamper_seq=7` showing read-only hash diff & `cascading_invalid_count`!).
- [ ] **Cryptographic Tombstone Receipt Banner:** Appears immediately when Kill Switch fires (`Halted in 41ms · Parser Worker Terminated · SQLite integrity_check: OK · Vault Restored: BIT-FOR-BIT IDENTICAL (sha256:9f4a…) · Audit Chain Valid`) with one-click **`Reset & Resume`** (cleanly chaining idempotent `/kill/reset` → `/resume`).
- [ ] **Verify:** Full live patrol → Kill Switch → Tombstone Banner → Reset & Resume → Replay Scrubber works seamlessly E2E.

### [ ] P6 — Frontend XSS Red-Team, Kinetic Polish (`motion.js`) & Demo Prep (`feat/p6-xss-redteam-polish`, H56–H72)
- [ ] Explicit UI XSS red-team pass injecting `<img src=x onerror=alert(1)>`, `javascript:alert(1)`, `{{7*7}}`, and long unbroken strings across Quarantine, Vault, Deadlines, and Digest views — 0 alerts, 0 layout breakages.
- [ ] Wire optional `js/motion.js` tactile polish: gentle `±4deg` pointer tilt via CSSOM `--rx`/`--ry` on hero cards, `inert` + reduced-motion `hidden`-fallback click-to-flip 3D forensic cards, `IntersectionObserver` entrance reveals (`data-visible`), and the 4-bar Sound Equalizer toggle with opt-in procedural Web Audio ticks (default OFF, zero audio asset files).
- [ ] Micro-interaction & empty/loading/error state polish across all tabs; verify WCAG AA contrast, keyboard tab order, visible focus rings, and full `prefers-reduced-motion` compliance.
- [ ] Verify 0 console errors & 0 CSP violations at desktop (`1440×900`) and tablet (`1024×768`) widths.
- [ ] Capture crisp Light-Mode screenshots for `README.md` and co-review the ≤3-min Demo Video & Side Quest write-up with DuroT.
