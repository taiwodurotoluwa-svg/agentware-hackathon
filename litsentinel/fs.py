"""Leaf atomic filesystem utilities (zero internal litsentinel imports — prevents circular imports)."""

from __future__ import annotations

import os
import time
from pathlib import Path


def atomic_write_text(path: Path, content: str) -> None:
    """Write UTF-8 text atomically via .tmp + fsync + os.replace() with 3x 25ms Windows retry."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(3):
            try:
                os.replace(tmp_path, path)
                return
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.025)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_bytes(path: Path, content: bytes) -> None:
    """Write raw bytes atomically via .tmp + fsync + os.replace() with 3x 25ms Windows retry."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(3):
            try:
                os.replace(tmp_path, path)
                return
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.025)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
