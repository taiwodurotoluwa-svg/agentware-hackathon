"""Split SQLite persistence (control.db + vault.db) with online backup() & leak-free sessions.

Architectural invariants (R-01, C4, M9):
- vault/control.db holds operational plane (runs, patrol_queue, approvals) and is NEVER rolled back.
- vault/vault.db holds domain knowledge ledger and is snapshotted/restored exclusively via
  sqlite3.Connection.backup() inside the commit mutex (WAL-safe, atomic .tmp -> os.replace).
- Every DB access uses db_session() which commits/rolls back AND explicitly closes the connection.
- PRAGMA journal_mode=WAL is set once in init_databases(), never on per-query read connections.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_DOI_PREFIX_RE = re.compile(r"^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)", re.IGNORECASE)


def _normalize_doi_key(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = _DOI_PREFIX_RE.sub("", str(raw).strip()).strip().rstrip(".,;)]}").lower()
    if not cleaned.startswith("10.") or "/" not in cleaned:
        return None
    return cleaned


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


def compute_blast_radius_on_conn(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Single canonical Blast Radius aggregator shared by blast_radius.py AND VaultStore.get_overview() (Audit P1 #8).

    Aggregates both:
    - 1-hop `cited_retraction_alerts` (RETRACTED & EXPRESSION_OF_CONCERN cited ancestors), and
    - 0-hop directly flagged vault papers (`papers.retraction_status IN ('RETRACTED', 'EXPRESSION_OF_CONCERN')`),
    grouped strictly by normalized canonical DOI so URL/case variants never split into duplicate entries.
    """
    by_doi: dict[str, dict[str, Any]] = {}

    def _entry(key_doi: str, title: str) -> dict[str, Any]:
        slot = by_doi.get(key_doi)
        if slot is None:
            slot = {
                "retracted_doi": key_doi,
                "retracted_title": title or "Retracted Work",
                "citekeys": set(),
                "claim_ids": set(),
            }
            by_doi[key_doi] = slot
        elif title and (slot["retracted_title"] == "Retracted Work" or title < slot["retracted_title"]):
            slot["retracted_title"] = title
        return slot

    alert_rows = conn.execute(
        """
        SELECT a.cited_doi, a.cited_title, p.citekey, c.claim_id
        FROM cited_retraction_alerts a
        JOIN papers p ON p.paper_id = a.paper_id
        LEFT JOIN claims c ON c.paper_id = p.paper_id AND c.verified = 1
        ORDER BY a.cited_doi ASC, p.citekey ASC
        """
    ).fetchall()
    for r in alert_rows:
        norm_doi = _normalize_doi_key(r["cited_doi"]) or str(r["cited_doi"]).strip().lower()
        slot = _entry(norm_doi, str(r["cited_title"] or ""))
        if r["citekey"]:
            slot["citekeys"].add(str(r["citekey"]))
        if r["claim_id"]:
            slot["claim_ids"].add(str(r["claim_id"]))

    direct_rows = conn.execute(
        """
        SELECT p.paper_id, p.doi, p.citekey, p.title, c.claim_id
        FROM papers p
        LEFT JOIN claims c ON c.paper_id = p.paper_id AND c.verified = 1
        WHERE p.retraction_status IN ('RETRACTED', 'EXPRESSION_OF_CONCERN')
        ORDER BY p.paper_id ASC
        """
    ).fetchall()
    for r in direct_rows:
        key_doi = _normalize_doi_key(r["doi"]) or f"paper:{r['paper_id']}"
        slot = _entry(key_doi, str(r["title"] or ""))
        if r["citekey"]:
            slot["citekeys"].add(str(r["citekey"]))
        if r["claim_id"]:
            slot["claim_ids"].add(str(r["claim_id"]))

    return [
        {
            "retracted_doi": entry["retracted_doi"],
            "retracted_title": entry["retracted_title"],
            "affected_papers": sorted(entry["citekeys"]),
            "affected_claims_count": len(entry["claim_ids"]),
        }
        for _k, entry in sorted(by_doi.items(), key=lambda pair: pair[0])
    ]

RUN_UPDATABLE_COLUMNS: frozenset[str] = frozenset(
    {
        "status",
        "ended_at",
        "items_total",
        "items_processed",
        "items_quarantined",
        "steps_used",
        "llm_calls_used",
        "tokens_used",
        "cost_usd",
        "kill_reason",
        "kill_surface",
        "kill_mode",
        "kill_latency_ms",
        "rollback_verified",
        "pre_manifest_sha256",
        "post_manifest_sha256",
        "budget_snapshot",
        "last_checkpoint_seq",
    }
)

CONTROL_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    provider_used TEXT NOT NULL,
    status TEXT NOT NULL,
    watchlist_sha256 TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    items_total INTEGER NOT NULL DEFAULT 0,
    items_processed INTEGER NOT NULL DEFAULT 0,
    items_quarantined INTEGER NOT NULL DEFAULT 0,
    steps_used INTEGER NOT NULL DEFAULT 0,
    llm_calls_used INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    kill_reason TEXT,
    kill_surface TEXT,
    kill_mode TEXT,
    kill_latency_ms INTEGER,
    rollback_verified INTEGER NOT NULL DEFAULT 0,
    pre_manifest_sha256 TEXT,
    post_manifest_sha256 TEXT,
    budget_snapshot_json TEXT NOT NULL DEFAULT '{}',
    audit_log_path TEXT NOT NULL,
    last_checkpoint_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS patrol_queue (
    queue_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    local_path TEXT,
    discovery_order INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_patrol_queue_run_status
    ON patrol_queue(run_id, status, discovery_order);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    artifact_id TEXT,
    tool_name TEXT NOT NULL,
    tier INTEGER NOT NULL DEFAULT 2,
    proposed_action TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    rationale TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    decided_by TEXT,
    decision_note TEXT,
    execution_status TEXT NOT NULL DEFAULT 'NONE',
    execution_artifact_path TEXT,
    audit_seq INTEGER,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);
"""

VAULT_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    modality TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    sha256 TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    tainted INTEGER NOT NULL DEFAULT 0,
    risk_score REAL NOT NULL DEFAULT 0.0,
    quarantine_reason TEXT,
    raw_preview_redacted TEXT NOT NULL DEFAULT '',
    sanitized_preview TEXT NOT NULL DEFAULT '',
    stripped_payloads_json TEXT NOT NULL DEFAULT '[]',
    policy_rules_triggered_json TEXT NOT NULL DEFAULT '[]',
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS papers (
    paper_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    citekey TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    authors_json TEXT NOT NULL DEFAULT '[]',
    year INTEGER,
    doi TEXT,
    arxiv_id TEXT,
    venue TEXT,
    retraction_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    verification_confidence TEXT NOT NULL DEFAULT 'unverified',
    zombie_citations_count INTEGER NOT NULL DEFAULT 0,
    markdown_path TEXT,
    added_at TEXT NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(artifact_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS paper_references (
    ref_id TEXT PRIMARY KEY,
    paper_id TEXT NOT NULL,
    cited_doi TEXT,
    cited_title_norm TEXT NOT NULL DEFAULT '',
    cited_first_author_norm TEXT NOT NULL DEFAULT '',
    raw_citation_text TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (paper_id) REFERENCES papers(paper_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_paper_refs_doi ON paper_references(cited_doi);
CREATE INDEX IF NOT EXISTS idx_paper_refs_title_author
    ON paper_references(cited_title_norm, cited_first_author_norm);

CREATE TABLE IF NOT EXISTS cited_retraction_alerts (
    alert_id TEXT PRIMARY KEY,
    paper_id TEXT NOT NULL,
    cited_doi TEXT NOT NULL,
    cited_title TEXT NOT NULL,
    retraction_source TEXT NOT NULL,
    retraction_date TEXT,
    retraction_reason TEXT,
    detected_via TEXT NOT NULL DEFAULT 'ingestion',
    detected_at TEXT NOT NULL,
    UNIQUE(paper_id, cited_doi),
    FOREIGN KEY (paper_id) REFERENCES papers(paper_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    paper_id TEXT NOT NULL,
    claim_text TEXT NOT NULL,
    verbatim_quote TEXT NOT NULL,
    page_number INTEGER,
    section TEXT,
    verified INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (paper_id) REFERENCES papers(paper_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS claim_relations (
    relation_id TEXT PRIMARY KEY,
    new_claim_id TEXT NOT NULL,
    existing_claim_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.0,
    rationale TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL,
    FOREIGN KEY (new_claim_id) REFERENCES claims(claim_id) ON DELETE CASCADE,
    FOREIGN KEY (existing_claim_id) REFERENCES claims(claim_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS deadlines (
    deadline_id TEXT PRIMARY KEY,
    canonical_event_slug TEXT NOT NULL,
    venue_acronym TEXT NOT NULL DEFAULT '',
    year INTEGER,
    deadline_type TEXT NOT NULL DEFAULT 'submission',
    event_name TEXT NOT NULL,
    deadline_iso TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    source_artifact_id TEXT NOT NULL,
    verbatim_quote TEXT NOT NULL DEFAULT '',
    submission_url TEXT,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    conflict_details_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (source_artifact_id) REFERENCES artifacts(artifact_id) ON DELETE CASCADE
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def connect_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection with busy timeout & FK enforcement (caller must close!)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


@contextmanager
def db_session(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Commit on clean exit, roll back on error, and ALWAYS close the SQLite handle."""
    conn = connect_sqlite(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_databases(control_db_path: Path, vault_db_path: Path) -> None:
    """Create both split SQLite databases idempotently in persistent WAL mode."""
    with db_session(control_db_path) as cconn:
        cconn.executescript(CONTROL_SCHEMA_SQL)
    with db_session(vault_db_path) as vconn:
        vconn.executescript(VAULT_SCHEMA_SQL)


def snapshot_vault_db(vault_db_path: Path, snapshot_path: Path) -> Path:
    """Create an atomic, WAL-safe online snapshot of vault.db via sqlite3.Connection.backup() (Audit P1 #9)."""
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_snap = snapshot_path.with_suffix(".db.tmp")
    tmp_snap.unlink(missing_ok=True)
    try:
        with closing(connect_sqlite(vault_db_path)) as src, closing(sqlite3.connect(str(tmp_snap), timeout=10.0)) as dst:
            src.backup(dst)
    except Exception:
        tmp_snap.unlink(missing_ok=True)
        raise
    os.replace(tmp_snap, snapshot_path)
    return snapshot_path


def restore_vault_db(snapshot_path: Path, vault_db_path: Path) -> None:
    """Restore vault.db online via sqlite3.Connection.backup() and preserve WAL mode (Audit P1 #9)."""
    if not snapshot_path.exists():
        raise FileNotFoundError(f"Vault snapshot not found: {snapshot_path}")
    with closing(sqlite3.connect(str(snapshot_path), timeout=10.0)) as src, closing(connect_sqlite(vault_db_path)) as dst:
        src.backup(dst)
        # Backup from DELETE-mode snapshot overwrites page-1 journal header -> re-enable WAL immediately!
        dst.execute("PRAGMA journal_mode=WAL;")
        dst.execute("PRAGMA wal_checkpoint(TRUNCATE);")


def check_sqlite_integrity(db_path: Path) -> bool:
    """Run PRAGMA integrity_check and return True iff result is exactly 'ok'."""
    if not db_path.exists():
        return False
    with db_session(db_path) as conn:
        rows = conn.execute("PRAGMA integrity_check;").fetchall()
        return len(rows) == 1 and str(rows[0][0]).lower() == "ok"


def prune_orphan_paper_markdowns(vault_root: Path, vault_db_path: Path) -> list[str]:
    """Delete any papers/*.md files not backed by a current row in vault.db:papers."""
    papers_dir = vault_root / "papers"
    if not papers_dir.exists():
        return []
    with db_session(vault_db_path) as conn:
        rows = conn.execute("SELECT citekey FROM papers;").fetchall()
        valid_names = {f"{row['citekey']}.md" for row in rows}

    pruned: list[str] = []
    for md_file in sorted(papers_dir.glob("*.md")):
        if md_file.name not in valid_names:
            md_file.unlink(missing_ok=True)
            pruned.append(md_file.name)
    return pruned


def prune_orphan_quarantine_files(quarantine_root: Path, vault_db_path: Path) -> list[str]:
    """Delete any quarantine/*.json files not backed by a current row in vault.db:artifacts (Low #5)."""
    if not quarantine_root.exists():
        return []
    with db_session(vault_db_path) as conn:
        rows = conn.execute("SELECT artifact_id FROM artifacts;").fetchall()
        valid_names = {f"{row['artifact_id']}.json" for row in rows}

    pruned: list[str] = []
    for q_file in sorted(quarantine_root.glob("*.json")):
        if q_file.name not in valid_names:
            q_file.unlink(missing_ok=True)
            pruned.append(q_file.name)
    return pruned


def compute_vault_manifest_sha256(vault_root: Path) -> str:
    """Deterministically hash derived vault files using canonical POSIX relative paths."""
    entries: list[tuple[str, str]] = []
    tracked_files: list[Path] = []

    for single in ("references.bib", "deadlines.ics", "deadlines.md"):
        candidate = vault_root / single
        if candidate.is_file():
            tracked_files.append(candidate)

    for folder in ("papers", "digest"):
        sub = vault_root / folder
        if sub.is_dir():
            for child in sorted(sub.rglob("*")):
                if child.is_file() and not child.name.endswith(".tmp"):
                    tracked_files.append(child)

    for path in sorted(tracked_files, key=lambda p: p.relative_to(vault_root).as_posix()):
        rel = path.relative_to(vault_root).as_posix()
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append((rel, file_hash))

    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def check_no_tmp_files(vault_root: Path) -> bool:
    """Confirm zero partial .tmp files remain inside vault_root."""
    if not vault_root.exists():
        return True
    return not any(vault_root.rglob("*.tmp"))


def reset_sandbox_storage(
    cfg: Any,
    *,
    audit_registry: Any | None = None,
    sse_broker: Any | None = None,
) -> None:
    """Single canonical sandbox reset routine shared by FastAPI & CLI (archives logs, clears DBs & derived dirs)."""
    import shutil

    archive_dir = cfg.audit_root / "archived"
    archive_dir.mkdir(parents=True, exist_ok=True)
    for log_file in cfg.audit_root.glob("run_*.jsonl"):
        shutil.move(str(log_file), str(archive_dir / log_file.name))
    if audit_registry is not None:
        audit_registry.clear()
    if sse_broker is not None:
        sse_broker.clear()

    with db_session(cfg.vault_db_path) as vconn:
        for tbl in (
            "claim_relations",
            "claims",
            "cited_retraction_alerts",
            "paper_references",
            "deadlines",
            "papers",
            "artifacts",
        ):
            vconn.execute(f"DELETE FROM {tbl};")
    with db_session(cfg.control_db_path) as cconn:
        for tbl in ("approvals", "patrol_queue", "runs"):
            cconn.execute(f"DELETE FROM {tbl};")

    for folder in (
        cfg.papers_dir,
        cfg.digest_dir,
        cfg.outbox_approved_dir,
        cfg.archive_deleted_dir,
        cfg.snapshots_root,
        cfg.quarantine_root,
        cfg.live_feed_cache_root,
        cfg.sandbox_inbox_root / "uploads",
    ):
        if folder.exists():
            for child in folder.iterdir():
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                elif child.is_file():
                    child.unlink(missing_ok=True)
    for single in ("references.bib", "deadlines.ics", "deadlines.md"):
        (cfg.vault_root / single).unlink(missing_ok=True)


class ControlStore:
    """Typed helper around vault/control.db (runs, patrol_queue, approvals)."""

    def __init__(self, control_db_path: Path) -> None:
        self.db_path = control_db_path

    def reconcile_crashed_runs(self) -> int:
        """On startup, reconcile orphaned RUNNING rows as KILLED so pending items can cleanly Resume."""
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            rows = conn.execute("SELECT run_id FROM runs WHERE status = 'RUNNING'").fetchall()
            for r in rows:
                rid = str(r["run_id"])
                conn.execute(
                    """
                    UPDATE runs
                    SET status = 'KILLED', ended_at = ?, kill_reason = 'process_restart_reconciled',
                        kill_surface = 'signal'
                    WHERE run_id = ?
                    """,
                    (now, rid),
                )
                conn.execute(
                    "UPDATE patrol_queue SET status = 'PENDING', updated_at = ? WHERE run_id = ? AND status = 'IN_PROGRESS'",
                    (now, rid),
                )
            return len(rows)

    def create_run(
        self,
        *,
        run_id: str,
        mode: str,
        provider_used: str,
        watchlist_sha256: str,
        audit_log_path: str,
        pre_manifest_sha256: str,
        items_total: int = 0,
        budget_snapshot: dict[str, Any] | None = None,
    ) -> None:
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, mode, provider_used, status, watchlist_sha256,
                    started_at, items_total, pre_manifest_sha256,
                    budget_snapshot_json, audit_log_path
                ) VALUES (?, ?, ?, 'RUNNING', ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    mode,
                    provider_used,
                    watchlist_sha256,
                    now,
                    items_total,
                    pre_manifest_sha256,
                    json.dumps(budget_snapshot or {}, sort_keys=True),
                    audit_log_path,
                ),
            )

    def update_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        columns = []
        values = []
        for key, value in fields.items():
            if key not in RUN_UPDATABLE_COLUMNS:
                raise ValueError(f"Disallowed column in update_run: {key!r}")
            if key == "budget_snapshot":
                columns.append("budget_snapshot_json = ?")
                values.append(json.dumps(value, sort_keys=True))
            else:
                columns.append(f"{key} = ?")
                values.append(value)
        values.append(run_id)
        with db_session(self.db_path) as conn:
            conn.execute(f"UPDATE runs SET {', '.join(columns)} WHERE run_id = ?", values)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with db_session(self.db_path) as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            return self._row_to_run(row) if row else None

    def list_runs(self, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        with db_session(self.db_path) as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM runs;").fetchone()[0])
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY started_at DESC, run_id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            return [self._row_to_run(r) for r in rows], total

    def get_active_run_id(self) -> str | None:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT run_id FROM runs WHERE status = 'RUNNING' ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            return str(row["run_id"]) if row else None

    def enqueue_items(self, run_id: str, items: list[dict[str, Any]]) -> None:
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            for idx, item in enumerate(items):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO patrol_queue (
                        queue_id, run_id, source_type, source_uri,
                        local_path, discovery_order, status, attempts, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?)
                    """,
                    (
                        item["queue_id"],
                        run_id,
                        item.get("source_type", "watch_folder"),
                        item["source_uri"],
                        item.get("local_path"),
                        int(item.get("discovery_order", idx)),
                        now,
                    ),
                )

    def set_queue_status(self, queue_id: str, status: str, *, increment_attempts: bool = False) -> None:
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            if increment_attempts:
                conn.execute(
                    "UPDATE patrol_queue SET status = ?, attempts = attempts + 1, updated_at = ? WHERE queue_id = ?",
                    (status, now, queue_id),
                )
            else:
                conn.execute(
                    "UPDATE patrol_queue SET status = ?, updated_at = ? WHERE queue_id = ?",
                    (status, now, queue_id),
                )

    def get_pending_queue(self, run_id: str) -> list[dict[str, Any]]:
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT * FROM patrol_queue
                WHERE run_id = ? AND status = 'PENDING'
                ORDER BY discovery_order ASC
                """,
                (run_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_queue_items(self, run_id: str) -> int:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM patrol_queue WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            return int(row[0]) if row else 0

    def reset_in_progress_to_pending(self, run_id: str) -> int:
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            cur = conn.execute(
                """
                UPDATE patrol_queue
                SET status = 'PENDING', updated_at = ?
                WHERE run_id = ? AND status = 'IN_PROGRESS'
                """,
                (now, run_id),
            )
            return cur.rowcount

    def reset_all_queue_to_pending(self, run_id: str) -> int:
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            cur = conn.execute(
                "UPDATE patrol_queue SET status = 'PENDING', updated_at = ? WHERE run_id = ?",
                (now, run_id),
            )
            return cur.rowcount

    def supersede_pending_approvals(self, run_id: str) -> int:
        """Mark pending approvals created by a rolled-back run as SUPERSEDED_ROLLBACK."""
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = 'SUPERSEDED_ROLLBACK', resolved_at = ?
                WHERE run_id = ? AND status = 'PENDING'
                """,
                (now, run_id),
            )
            return cur.rowcount

    def create_approval(
        self,
        *,
        approval_id: str,
        run_id: str,
        artifact_id: str | None,
        tool_name: str,
        proposed_action: str,
        payload: dict[str, Any],
        rationale: str,
        tier: int = 2,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO approvals (
                    approval_id, run_id, artifact_id, tool_name, tier,
                    proposed_action, payload_json, rationale, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
                """,
                (
                    approval_id,
                    run_id,
                    artifact_id,
                    tool_name,
                    tier,
                    proposed_action,
                    json.dumps(payload, sort_keys=True),
                    rationale,
                    now,
                ),
            )
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_approval(row) if row else None

    def list_approvals(self) -> list[dict[str, Any]]:
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM approvals ORDER BY created_at DESC, approval_id ASC"
            ).fetchall()
            return [self._row_to_approval(r) for r in rows]

    def resolve_approval(
        self,
        approval_id: str,
        *,
        status: str,
        decided_by: str,
        decision_note: str,
        execution_status: str,
        execution_artifact_path: str | None,
        audit_seq: int | None,
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with db_session(self.db_path) as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by = ?, decision_note = ?,
                    execution_status = ?, execution_artifact_path = ?,
                    audit_seq = ?, resolved_at = ?
                WHERE approval_id = ?
                """,
                (
                    status,
                    decided_by,
                    decision_note,
                    execution_status,
                    execution_artifact_path,
                    audit_seq,
                    now,
                    approval_id,
                ),
            )
        return self.get_approval(approval_id)

    @staticmethod
    def _row_to_run(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["rollback_verified"] = bool(item.get("rollback_verified"))
        try:
            item["budget_snapshot"] = json.loads(item.pop("budget_snapshot_json") or "{}")
        except json.JSONDecodeError:
            item["budget_snapshot"] = {}
        return item

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        try:
            item["payload"] = json.loads(item.pop("payload_json") or "{}")
        except json.JSONDecodeError:
            item["payload"] = {}
        return item


class VaultStore:
    """Typed helper around vault/vault.db (domain knowledge ledger)."""

    def __init__(self, vault_db_path: Path) -> None:
        self.db_path = vault_db_path

    @staticmethod
    def _counts_on_conn(conn: sqlite3.Connection) -> dict[str, int]:
        def _count(query: str) -> int:
            return int(conn.execute(query).fetchone()[0])

        return {
            "artifacts": _count("SELECT COUNT(*) FROM artifacts"),
            "papers": _count("SELECT COUNT(*) FROM papers"),
            "quarantined": _count("SELECT COUNT(*) FROM artifacts WHERE status = 'QUARANTINED'"),
            "retraction_alerts": _count("SELECT COUNT(*) FROM cited_retraction_alerts"),
            "contradictions": _count(
                "SELECT COUNT(*) FROM claim_relations WHERE relation_type = 'CONTRADICTS'"
            ),
            "deadlines": _count("SELECT COUNT(*) FROM deadlines"),
            "deadline_conflicts": _count(
                "SELECT COUNT(*) FROM deadlines WHERE status = 'CONFLICT_NEEDS_REVIEW'"
            ),
        }

    def counts(self) -> dict[str, int]:
        with db_session(self.db_path) as conn:
            return self._counts_on_conn(conn)

    def get_latest_ingested_at(self) -> str | None:
        """Return deterministic MAX(ingested_at) from vault.db for pure derived digest generation."""
        with db_session(self.db_path) as conn:
            row = conn.execute("SELECT MAX(ingested_at) AS ts FROM artifacts").fetchone()
            return str(row["ts"]) if row and row["ts"] else None

    def has_live_artifacts(self) -> bool:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT 1 FROM artifacts WHERE source_type IN ('arxiv', 'rss', 'live') LIMIT 1"
            ).fetchone()
            return row is not None

    def list_quarantined(self) -> list[dict[str, Any]]:
        with db_session(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT artifact_id, run_id, modality, source_type, source_uri,
                       status, tainted, risk_score, quarantine_reason,
                       policy_rules_triggered_json, ingested_at
                FROM artifacts
                WHERE status = 'QUARANTINED' OR tainted = 1
                ORDER BY ingested_at DESC, artifact_id ASC
                """
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["tainted"] = bool(d["tainted"])
                d["rules_triggered"] = _safe_json_loads(d.pop("policy_rules_triggered_json"), [])
                result.append(d)
            return result

    def get_quarantine_detail(self, artifact_id: str) -> dict[str, Any] | None:
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM artifacts WHERE artifact_id = ?", (artifact_id,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            return {
                "artifact_id": d["artifact_id"],
                "modality": d["modality"],
                "status": d["status"],
                "tainted": bool(d["tainted"]),
                "risk_score": float(d["risk_score"]),
                "quarantine_reason": d["quarantine_reason"],
                "stripped_payloads": _safe_json_loads(d["stripped_payloads_json"], []),
                "clean_excerpt": d["sanitized_preview"],
                "rules_triggered": _safe_json_loads(d["policy_rules_triggered_json"], []),
                "raw_metadata": {
                    "source_type": d["source_type"],
                    "source_uri": d["source_uri"],
                    "sha256": d["sha256"],
                    "ingested_at": d["ingested_at"],
                    "raw_preview_redacted": d["raw_preview_redacted"],
                },
            }

    def get_overview(self, vault_root: Path) -> dict[str, Any]:
        with db_session(self.db_path) as conn:
            papers = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM papers ORDER BY added_at DESC, paper_id ASC"
                ).fetchall()
            ]
            for p in papers:
                p["authors"] = _safe_json_loads(p.pop("authors_json"), [])

            alerts = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT a.*, p.citekey, p.title AS paper_title
                    FROM cited_retraction_alerts a
                    JOIN papers p ON p.paper_id = a.paper_id
                    ORDER BY a.detected_at DESC, a.alert_id ASC
                    """
                ).fetchall()
            ]

            blast_radius = compute_blast_radius_on_conn(conn)

            contradictions = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT cr.relation_id, cr.relation_type, cr.confidence, cr.rationale, cr.detected_at,
                           c1.claim_text AS new_claim, c1.verbatim_quote AS new_quote, c1.page_number AS new_page,
                           p1.citekey AS new_citekey, p1.title AS new_paper_title,
                           c2.claim_text AS existing_claim, c2.verbatim_quote AS existing_quote, c2.page_number AS existing_page,
                           p2.citekey AS existing_citekey, p2.title AS existing_paper_title
                    FROM claim_relations cr
                    JOIN claims c1 ON c1.claim_id = cr.new_claim_id
                    JOIN papers p1 ON p1.paper_id = c1.paper_id
                    JOIN claims c2 ON c2.claim_id = cr.existing_claim_id
                    JOIN papers p2 ON p2.paper_id = c2.paper_id
                    ORDER BY cr.detected_at DESC, cr.relation_id ASC
                    """
                ).fetchall()
            ]

            deadlines = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM deadlines ORDER BY deadline_iso ASC, deadline_id ASC"
                ).fetchall()
            ]
            for dl in deadlines:
                dl["conflict_details"] = _safe_json_loads(dl.pop("conflict_details_json"), [])
            snapshot_counts = self._counts_on_conn(conn)

        bib_path = vault_root / "references.bib"
        raw_bibtex = bib_path.read_text(encoding="utf-8") if bib_path.exists() else ""

        return {
            "papers": papers,
            "retraction_alerts": alerts,
            "blast_radius": blast_radius,
            "contradictions": contradictions,
            "deadlines": deadlines,
            "bibtex": raw_bibtex,
            "counts": snapshot_counts,
        }
