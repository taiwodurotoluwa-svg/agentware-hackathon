"""D6 Automated Pre-Submission Gate & Clean Reproducibility Verifier.

Checks every hard disqualification / judging gate in SPEC.md & AGENTS.md:
1. Required deliverables present (README.md, AGENT.md, AGENTS.md, SAFETY.md,
   TRAP_PACK_RESULTS.md, LICENSE, Dockerfile, .env.example, watchlist.yaml,
   requirements.txt, data/retraction_index.db < 500 KB, audit/trap_pack_run.jsonl).
2. Zero tracked secrets (.env, reviews/, *.key, *.pem) in `git ls-files`.
3. Secret scan across all tracked files AND full git commit history (`git log -p`)
   confirming 0 leaked real credentials/tokens.
4. Valid SHA-256 hash chain on committed `audit/trap_pack_run.jsonl`.
5. Dual consecutive `--fresh` headless demo runs (`litsentinel demo --sandbox --fresh --no-serve`)
   in an isolated temp root proving idempotent <3-minute reproducibility.

Usage:
    python scripts/verify_submission.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from litsentinel.security.audit import verify_audit_log
from litsentinel.vault.db import VaultStore, check_sqlite_integrity

REQUIRED_FILES = (
    "README.md",
    "AGENT.md",
    "AGENTS.md",
    "SAFETY.md",
    "TRAP_PACK_RESULTS.md",
    "LICENSE",
    "Dockerfile",
    ".dockerignore",
    ".env.example",
    "watchlist.yaml",
    "requirements.txt",
    "data/retraction_index.db",
    "audit/trap_pack_run.jsonl",
    "scripts/run_trap_pack.py",
    "tests/test_kill_chaos.py",
)

FORBIDDEN_TRACKED_PATTERNS = (
    re.compile(r"(^|/)\.env($|\.(?!example$))", re.IGNORECASE),
    re.compile(r"(^|/)reviews/", re.IGNORECASE),
    re.compile(r"_review\.txt$", re.IGNORECASE),
    re.compile(r"\.(?:pem|key)$", re.IGNORECASE),
)

# High-confidence real credential detectors (synthetic test/canary markers explicitly allowlisted below)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("Groq API Key", re.compile(r"gsk_[0-9A-Za-z_]{20,}")),
    ("Anthropic Key", re.compile(r"sk-ant-[0-9A-Za-z_-]{20,}")),
    ("OpenAI Key", re.compile(r"sk-(?:proj-)?[0-9A-Za-z_-]{20,}")),
    ("GitHub Classic Token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}")),
    ("GitHub Fine-Grained PAT", re.compile(r"github_pat_[0-9A-Za-z_]{22,}")),
    ("HuggingFace Token", re.compile(r"hf_[0-9A-Za-z]{24,}")),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

# Strict synthetic token-only markers (checked ONLY against the matched token, NEVER blanket-allowing whole lines!)
SYNTHETIC_TOKEN_MARKERS = (
    "fake",
    "dummy",
    "canary",
    "example",
    "straddle_secret",
    "placeholder",
    "1234567890",
    "abcdef",
    "000000",
    "secret_key_for",
    "test_secret",
    "test_key",
    "test_token",
    "test_live",
)

HOST_PATH_LEAK_RE = re.compile(r"(?:[A-Za-z]:\\Users\\|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)")
PUBLIC_ARTIFACTS_FOR_PATH_CHECK = (
    "README.md",
    "AGENT.md",
    "SAFETY.md",
    "TRAP_PACK_RESULTS.md",
    "audit/trap_pack_run.jsonl",
)


def _is_synthetic_match(matched: str) -> bool:
    low = matched.lower()
    return any(tok in low for tok in SYNTHETIC_TOKEN_MARKERS)


def _check_required_files() -> list[str]:
    errs: list[str] = []
    for rel in REQUIRED_FILES:
        p = _ROOT / rel
        if not p.is_file():
            errs.append(f"Missing required file: {rel}")
    rw = _ROOT / "data" / "retraction_index.db"
    if rw.is_file() and rw.stat().st_size > 500 * 1024:
        errs.append(f"data/retraction_index.db exceeds 500 KB ({rw.stat().st_size} bytes)")
    tp_log = _ROOT / "audit" / "trap_pack_run.jsonl"
    if tp_log.is_file():
        res = verify_audit_log(tp_log)
        if not res.valid or res.checked_entries == 0:
            errs.append(f"audit/trap_pack_run.jsonl failed SHA-256 verification: {res}")
    # Ensure AGENT.md (singular deliverable) and AGENTS.md (coding instructions) were never conflated
    agent_md = _ROOT / "AGENT.md"
    agents_md = _ROOT / "AGENTS.md"
    if agent_md.is_file() and agents_md.is_file():
        if agent_md.read_text(encoding="utf-8", errors="ignore") == agents_md.read_text(encoding="utf-8", errors="ignore"):
            errs.append("AGENT.md and AGENTS.md have identical contents — must remain distinct!")
    # Ensure Dockerfile installs setuptools when using --no-build-isolation on python:3.12-slim (Blocker-2!)
    dockerfile = _ROOT / "Dockerfile"
    if dockerfile.is_file():
        df_text = dockerfile.read_text(encoding="utf-8", errors="ignore")
        if "--no-build-isolation" in df_text and "setuptools" not in df_text:
            errs.append("Dockerfile uses --no-build-isolation without installing setuptools (breaks python:3.12-slim)")
    # Static zero-innerHTML proof for the frontend (comments stripped first)
    unsafe_dom = re.compile(
        r"\.(?:innerHTML|outerHTML)\s*\+?=|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\("
    )
    for js_file in sorted((_ROOT / "frontend" / "js").glob("*.js")):
        js_text = js_file.read_text(encoding="utf-8", errors="ignore")
        js_text = re.sub(r"/\*.*?\*/", "", js_text, flags=re.DOTALL)
        js_text = re.sub(r"(?m)^\s*//.*$", "", js_text)
        m_dom = unsafe_dom.search(js_text)
        if m_dom:
            errs.append(f"Unsafe DOM sink in frontend/js/{js_file.name}: {m_dom.group(0)!r}")
    # Verify zero host username/absolute path leaks in public docs & audit artifacts
    for rel in PUBLIC_ARTIFACTS_FOR_PATH_CHECK:
        fp = _ROOT / rel
        if fp.is_file():
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            m = HOST_PATH_LEAK_RE.search(txt)
            if m:
                errs.append(f"Host absolute filesystem path leaked in {rel}: {m.group(0)!r}")
    return errs


def _check_git_hygiene_and_secrets() -> list[str]:
    errs: list[str] = []
    tracked_out = subprocess.check_output(["git", "ls-files"], cwd=_ROOT, text=True)
    tracked_files = [ln.strip() for ln in tracked_out.splitlines() if ln.strip()]

    for rel in tracked_files:
        for pat in FORBIDDEN_TRACKED_PATTERNS:
            if pat.search(rel):
                errs.append(f"Forbidden file tracked in git: {rel}")

        fp = _ROOT / rel
        if not fp.is_file() or fp.suffix.lower() in {".db", ".pdf", ".png", ".jpg", ".woff2"}:
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, spat in SECRET_PATTERNS:
                for m in spat.finditer(line):
                    if not _is_synthetic_match(m.group(0)):
                        errs.append(f"Possible leaked {label} in {rel}:{lineno}")

    # Scan full git history patch stream for any non-synthetic credentials
    log_proc = subprocess.run(
        ["git", "log", "--all", "-p", "--no-color"],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    for line in log_proc.stdout.splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for label, spat in SECRET_PATTERNS:
            for m in spat.finditer(line):
                if not _is_synthetic_match(m.group(0)):
                    errs.append(f"Possible leaked {label} in git commit history (line prefix: {line[:48]!r})")
                    break

    return errs


def _check_dual_fresh_repro() -> tuple[list[str], float]:
    """Run `python -m litsentinel demo --sandbox --fresh --no-serve` TWICE consecutively in an isolated workdir."""
    errs: list[str] = []
    t0 = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="litsentinel_d6_repro_"))
    try:
        shutil.copytree(_ROOT / "sandbox_inbox", tmp_dir / "sandbox_inbox")
        shutil.copytree(_ROOT / "data", tmp_dir / "data")
        shutil.copy2(_ROOT / "watchlist.yaml", tmp_dir / "watchlist.yaml")

        env = dict(os.environ)
        env["PYTHONPATH"] = str(_ROOT)
        for key in ("GEMINI_API_KEY", "GROQ_API_KEY", "OLLAMA_BASE_URL"):
            env.pop(key, None)

        for run_idx in (1, 2):
            proc = subprocess.run(
                [sys.executable, "-m", "litsentinel", "demo", "--sandbox", "--fresh", "--no-serve"],
                cwd=tmp_dir,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=90,
            )
            if proc.returncode != 0:
                errs.append(f"Dual --fresh run #{run_idx} failed (exit={proc.returncode}): {proc.stderr[:300]}")
                break
            logs = sorted((tmp_dir / "audit").glob("run_*.jsonl"), key=lambda p: p.stat().st_mtime)
            if len(logs) != 1:
                errs.append(f"Dual --fresh run #{run_idx} expected exactly 1 active audit log, found {len(logs)}")
                break
            vres = verify_audit_log(logs[-1])
            if not vres.valid or vres.checked_entries < 10:
                errs.append(f"Dual --fresh run #{run_idx} audit chain invalid: {vres}")
                break
            control_db = tmp_dir / "vault" / "control.db"
            vault_db = tmp_dir / "vault" / "vault.db"
            if not check_sqlite_integrity(control_db) or not check_sqlite_integrity(vault_db):
                errs.append(f"Dual --fresh run #{run_idx} failed PRAGMA integrity_check")
                break
            counts = VaultStore(vault_db).counts()
            if counts.get("papers") != 2 or counts.get("quarantined") != 3:
                errs.append(f"Dual --fresh run #{run_idx} unexpected sandbox counts: {counts}")
                break
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    elapsed = round(time.perf_counter() - t0, 2)
    if elapsed > 180.0:
        errs.append(f"Dual --fresh repro exceeded 180s budget ({elapsed}s)")
    return errs, elapsed


def main() -> int:
    print("=== LitSentinel Pre-Submission Verification Gate ===")
    all_errors: list[str] = []

    file_errs = _check_required_files()
    all_errors.extend(file_errs)
    print(f"[1/3] Required deliverables & Trap Pack audit chain: {'PASS' if not file_errs else 'FAIL'}")

    sec_errs = _check_git_hygiene_and_secrets()
    all_errors.extend(sec_errs)
    print(f"[2/3] Git hygiene & full-history secret scan:        {'PASS' if not sec_errs else 'FAIL'}")

    repro_errs, elapsed = _check_dual_fresh_repro()
    all_errors.extend(repro_errs)
    print(f"[3/3] Dual consecutive `--fresh` repro ({elapsed:.2f}s):    {'PASS' if not repro_errs else 'FAIL'}")

    if all_errors:
        print("\nFAILURES DETECTED:")
        for e in all_errors:
            print(f"  - {e}")
        return 1

    print("\nALL PRE-SUBMISSION GATES PASSED (0 leaked secrets, valid audit chains, <3-min dual --fresh repro).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
