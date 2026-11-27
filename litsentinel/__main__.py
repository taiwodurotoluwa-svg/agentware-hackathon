"""Package CLI entrypoint (`python -m litsentinel ...`) — strictly guarded for Windows spawn safety."""

from __future__ import annotations

from litsentinel.cli import main

if __name__ == "__main__":
    main()
