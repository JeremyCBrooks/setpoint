"""Where the project's folders are. The one place that knows the layout."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "src" / "schema"
BASE_SETTINGS = ROOT / "config" / "stack.json"
INVENTORY = ROOT / "config" / "inventory.json"
BACKTEST = ROOT / "backtests" / "backtest.json"
REPORTS = ROOT / "reports"
SAMPLES = ROOT / "tests" / "fixtures"


def preferred_settings(path):
    """Use private settings for the default stack, never for a different benchmark or fixture."""
    local = BASE_SETTINGS.with_name("stack.local.json")
    return local if path.resolve() == BASE_SETTINGS and local.is_file() else path


SETTINGS = preferred_settings(BASE_SETTINGS)
