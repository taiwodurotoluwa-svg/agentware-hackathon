"""Entrypoint for `python -m litsentinel` (strictly guarded for Windows spawn parity)."""

from __future__ import annotations

import uvicorn


def main() -> None:
    uvicorn.run("litsentinel.api:create_app", factory=True, host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
