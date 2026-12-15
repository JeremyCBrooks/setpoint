"""Where the project's folders are. The one place that knows the layout."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "src" / "schema"
SETTINGS = ROOT / "config" / "stack.json"
INVENTORY = ROOT / "config" / "inventory.json"
BACKTEST = ROOT / "backtests" / "backtest.json"
REPORTS = ROOT / "reports"
SAMPLES = ROOT / "tests" / "fixtures"
