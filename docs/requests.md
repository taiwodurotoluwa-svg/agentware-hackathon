# Cross-Developer Requests & Contract Log

Use this file to coordinate any change that crosses workspace boundaries (`DuroT` ↔ `Peace`) or modifies `SPEC.md` §6 contracts. Never edit the other developer's files directly.

| ID | Date (UTC) | From → To | Type (`CONTRACT` / `API` / `UI` / `FIXTURE`) | Request | Status (`OPEN` / `APPROVED` / `DONE`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| *REQ-00* | *Example* | *Peace → DuroT* | *CONTRACT* | *Example: add `modality_icon` hint to quarantine summary* | *DONE* |
| **REQ-01** | 2026-11-28 | DuroT → Peace | UI | Previewed `feat/p1-daylight-security-shell` (`89e7966`) live — zero CSP/JS/API errors and all 4 tabs work cleanly, **but** visually felt too simple/raw with only one major color because the v2.3 Light-Mode-Only / 90-10 rules were way too restrictive. **Lifted all aesthetic locks in `SPEC.md` §7 & `AGENTS.md`:** you now have 100% unrestricted creative freedom (light mode, dark mode, or toggle; rich multi-color palette, gradients, cards, typography, animations — feel free to edit `docs/peace.md` to match). Only the 5 engineering/security invariants (`zero innerHTML`, `safeUrl()`, CSSOM `setProperty()`, relative `/api/v1/...` + `X-LitSentinel-Client: ui`, self-hosted fonts/SVGs + `inert`/a11y) remain locked. *(Bonus polish notes: add a static `frontend/favicon.svg`/`favicon.ico` to clear the 404, give inputs `id`/`name` attributes, and feel free to style the new backend audit events `ARTIFACT_PROCESSED`, `DEADLINE_CONFLICT_FLAGGED`, and `DEADLINE_ANOMALY_FLAGGED`.)* | DONE |
