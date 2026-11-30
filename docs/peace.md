# Peace Frontend Playbook (`P1–P6`) — LitSentinel

> **Owner:** Oluwanifemi Ojewusi (`@Peaceyy28`)  
> **Scope:** `/frontend/**` (Creative & UX authority over LitSentinel's Light-Mode Mission Control!)  
> **Canonical Reference:** [`../SPEC.md`](../SPEC.md) §6 (API/SSE Contract) & §7 ("Swiss Forensic Daylight" UI Spec)

---

## 0. Creative Authority & Override Clause (`@Peaceyy28` — Unrestricted Creative Freedom, `REQ-01`)

**You (`@Peaceyy28`) hold 100% unrestricted creative freedom** over LitSentinel's visual design, dual themes (Pure White Daylight `#FFFFFF` ↔ Matte Charcoal Darkroom `#111110`), color palette, editorial typography, bespoke inline SVG storytelling art across all 4 chapters, plain-English human copy, and interactive polish.
- **Only 5 Engineering & Security Guardrails Stay Locked:**
  1. **Zero-build `HTML5` / `CSS3` / Native ES Modules** (self-hosted `.woff2` fonts + inline `createElementNS` SVGs for 100% offline reliability).
  2. **Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML`** for dynamic/untrusted data (`dom.js` `el()` + `textContent`).
  3. **All external links pass `safeUrl()`** (`http://`/`https://` only) + **CSSOM `el.style.setProperty('--var', ...)`** for dynamic styles + **relative `/api/v1/...` paths** + **`X-LitSentinel-Client: ui`** header + `{}` on bodyless POSTs.
  4. **All §6 REST/SSE capabilities wired cleanly** across all 4 chapters (`Mission Control`, `Quarantine & Approvals`, `Living Vault`, `Audit Replay`).
  5. **`inert` on hidden tabs/accordions/3D flip faces + `@media (prefers-reduced-motion: reduce)` + 200-node stream cap + WCAG AA ≥4.5:1 contrast** in both themes.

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

## Milestones & Acceptance Checklists (10-Page Research Investigation Architecture, `P1–P5`)

### [x] P1 — Global Shell, Charcoal Sidebar, Persistent Top Bar & Pure-White Design System (`feat/p1-daylight-security-shell`)
- [x] `frontend/index.html` semantic shell: Fixed Charcoal Left Sidebar (`248px`, collapsible drawer below `1120px`, 10 workspace pages + Help & Support + Operator Profile) + Persistent `56px` Top Bar (Global Search, Live Status Chip, Contextual CTA, Notifications, Profile) + Pure White Workspace (`#FFFFFF`).
- [x] `frontend/fonts/` self-hosted `.woff2` (`Newsreader` for editorial headings & excerpts, `Plus Jakarta Sans` for UI, `JetBrains Mono` for hashes/timestamps) + `frontend/favicon.svg`.
- [x] `frontend/css/styles.css` pure white canvas, light neutral grey secondary surfaces, thin grey borders, restrained radii, strictly semantic signals (Red, Amber, Blue, Green, Grey — zero cream/ivory/decorative bloat).
- [x] `js/dom.js`, `js/store.js`, `js/api.js`, `js/sse.js`, `js/motion.js`: strict zero-`innerHTML`, tag/attr denylist (`script`/`iframe`/`foreignObject`/`on*`/`style`), `safeUrl()`, CSSOM `setCssVar()`, BiDi control-char sanitization, deferred Blob download revoke, `AbortController` guards, and click-free Web Audio micro-chimes.

### [x] P2 — Pages 01–03: Mission Control, Library & Upload Setup (`feat/p2-live-sse-mission`)
- [x] `js/model.js` deriving Manuscripts, Findings, Sources, and plain-English timeline events strictly from real backend data (zero fabricated percentages).
- [x] `js/pages/mission.js` (Page 01): Editorial `Mission Control` header, grounded 4-metric overview, clickable `Active investigations`, `Findings requiring attention`, chronological `Recent activity`, and honest empty state.
- [x] `js/pages/library.js` (Page 02): Quieter `Library` table with status filters, search, sorting, and Open / Report / Export actions.
- [x] `js/pages/upload.js` (Page 03): Deliberate `Upload & Inspection Setup` dropzone (`<= 20 MB`), staged file validation & Replace/Remove controls, configuration options, and live 6-stage pipeline progression.

### [x] P3 — Pages 04–05: Manuscript Investigation & Quarantine (`feat/p3-quarantine-approvals`)
- [x] `js/pages/investigations.js` (Page 04): 3-column reading workspace with collapsible left Sections panel, center pure-white Manuscript Sheet (zoom/fit controls + inline finding highlights preserving scroll position), and right Investigation Panel (`Findings`, `Evidence`, `Relationships`, `History`).
- [x] `js/pages/quarantine.js` (Page 05): Filterable Findings Queue (`All`, `Unreviewed`, `Approved`, `Rejected`, `Quarantined`), interactive Split-Curtain context comparison peeler (`↔` with ratio scroll-sync), detection rationale + content-nature classification (never conflating quoted text with attacks), and explicit Decision History retaining original finding classification.

### [x] P4 — Pages 06–08: Evidence Atlas, Integrity Chain & Audit Replay (`feat/p4-living-vault-safe`)
- [x] `js/pages/atlas.js` (Page 06): Searchable Source List, fine-line SVG Evidence Relationship view, and Source Details Panel keeping retracted-source nuance intact without auto-marking connected claims false.
- [x] `js/pages/chain.js` (Page 07): Multi-state integrity overview (`Verified sources`, `Unresolved concerns`, `Reviewed decisions`, `Contradictions noted`) + focal Source -> Passage -> Claims -> Dependencies -> Decisions lineage trace.
- [x] `js/pages/replay.js` (Page 08): Chronological Audit Replay timeline scrubber, event details record, SHA-256 verification & 1-byte mismatch simulator with honest scope note, and Emergency Halt Tombstone banner.

### [x] P5 — Pages 09–10: Report & Export, Settings & Security Polish (`feat/p5-replay-tombstone`)
- [x] `js/pages/reports.js` (Page 09): Supported backend formats only (`Markdown .md`, `BibTeX .bib`, `Calendar .ics`) with structured preview, preserved Findings/Evidence/Decisions separation, and instant download/copy.
- [x] `js/pages/settings.js` (Page 10) & `js/main.js`: General, Inspection, Export, live System Status, confirmation-gated Security Controls (`#confirmDialog` required for Emergency Kill & Sandbox Reset), Global Search popover, Notifications popover, Help drawer, and verified 0-overflow responsive layout (`1280×800` & `1024×768`).
