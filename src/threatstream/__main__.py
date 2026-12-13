"""Allow running the application with ``python -m threatstream``."""

from .cli import main

raise SystemExit(main())
