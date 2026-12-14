"""Tests. Run from the project root with  python -m unittest ."""
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
for _folder in ("src", "tools"):
    if str(_ROOT / _folder) not in sys.path:
        sys.path.insert(0, str(_ROOT / _folder))
