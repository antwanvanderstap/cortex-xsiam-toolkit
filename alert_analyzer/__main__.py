"""Entry point so `python -m alert_analyzer alerts.tsv` works."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
