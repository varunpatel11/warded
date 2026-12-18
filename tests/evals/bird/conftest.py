"""Make the standalone BIRD runner (``evals/bird/``) importable as top-level modules."""

from __future__ import annotations

import sys
from pathlib import Path

BIRD_DIR = Path(__file__).resolve().parents[3] / "evals" / "bird"
if str(BIRD_DIR) not in sys.path:
    sys.path.insert(0, str(BIRD_DIR))
