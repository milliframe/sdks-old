"""``python -m milliframe_mcp`` runs the server as ``milliframe-mcp`` does."""

from __future__ import annotations

import sys

from . import main

if __name__ == "__main__":
    sys.exit(main())
