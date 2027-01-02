"""Parse command modes before loading any user state or opening channels."""


class UsageError(Exception):
    """The command line was not understood. Nothing has been fetched, sent or remembered."""


# ---------- command line ----------

USAGE = """Usage: uv run src/setpoint.py [stack.json] [option]

The default is config/stack.local.json when present, otherwise config/stack.json.
An explicit file takes precedence. Choose at most one option.

Local checks (no network, messages or state changes)
  --check        Validate settings, preview inventory and list products, rules, sources and channels.
  --health       Check the last run, inventory freshness, source failures and delivery queues.
                 A nonzero exit means the service needs attention.
  --held         List alerts held back, such as those for other versions than yours, with the proof.
  --skipped      List products from vendors you watch that nothing matches, so you can decide on them.
  --help         Show this guide.

Live previews (read all enabled sources, send nothing and save nothing)
  --dry-run      Preview new alerts, including first-run rules.
  --explain ID   Show matches, selection reasons and rules, using stored evidence if needed.

Delivery (requires an active channel)
  --test         Send a real message to each active channel. No state saved.
  (no option)    Run once, send alerts and save state.
  --watch        Run now and on schedule to send alerts and save state.
                 Settings reload each cycle. Press Ctrl+C to stop.
                 Set SETPOINT_WATCH_LOG for a rotating file of cycle output.

Previews combine all responses. Live runs can send alerts as sources finish,
escalate them, retry deliveries and send a daily heartbeat.

Examples
  uv run src/setpoint.py config/production.json --check
  uv run src/setpoint.py --explain CVE-2026-12345

See README.md for setup, docs/INVENTORY.md for Farpoint and skipped products, docs/SOURCES.md for readers,
docs/VERSIONS.md for installed versions,
src/schema/ for settings and docs/BACKTESTING.md for historical replay."""
OPTIONS = {"--watch", "--health", "--dry-run", "--check", "--held", "--skipped", "--explain", "--test", "--help"}


def parse_args(argv):
    """Return (config path or None, set of options, explain ID or None). Anything unrecognised is an error,
    because an option that is silently ignored would turn into a real run."""
    paths, flags, explain_id, i = [], set(), None, 0
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("-"):
            if arg not in OPTIONS:
                raise UsageError(f"Unknown option {arg!r}.")
            if arg in flags:
                raise UsageError(f"Duplicate option {arg!r}.")
            flags.add(arg)
            if arg == "--explain":
                i += 1
                if i >= len(argv) or not argv[i].strip() or argv[i].startswith("-"):
                    raise UsageError("--explain needs the ID of a flaw, for example: --explain CVE-2026-12345")
                explain_id = argv[i]
        else:
            paths.append(arg)
        i += 1
    if len(flags) > 1:
        raise UsageError("Choose one command mode at a time.")
    if len(paths) > 1:
        raise UsageError(f"Expected at most one configuration file, got: {', '.join(paths)}")
    return (paths[0] if paths else None), flags, explain_id
