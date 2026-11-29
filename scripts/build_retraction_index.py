"""CLI shim: the curated seed + `build_index()` now live in `litsentinel.integrity.retraction_seed`
(so `litsentinel sync-rw` works when installed as a wheel outside the repo root)."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from litsentinel.integrity.retraction_seed import CURATED_RETRACTIONS, build_index  # noqa: E402,F401

if __name__ == "__main__":
    out = _ROOT / "data" / "retraction_index.db"
    n = build_index(out)
    print(f"Built {out.relative_to(_ROOT).as_posix()} with {n} indexed records ({out.stat().st_size} bytes)")
