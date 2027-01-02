# Setpoint

A patch-priority alarm. It is not a vulnerability feed: it stays quiet unless an issue affects something the
user runs and a rule the user controls says it needs attention.

## System goals

1. **Relevance.** Inform the user about issues that affect their stack, as defined by their rules. Nothing
   else reaches them.
2. **Speed.** Inform them as soon as possible after the information exists anywhere the system can read.
3. **Low noise.** Every alert should be worth acting on. Noise teaches the reader to ignore the channel,
   which is the same as missing the alert.
4. **Honesty.** Never present missing, partial or uncertain data as "nothing new" or as a result. Checks,
   explanations and back tests must not claim more than the data supports.
5. **User control.** What counts as relevant and urgent is the user's decision, expressed in data they can
   edit. The system ships with broad, sensible defaults and lets users add, remove or change them.

Missing or delaying a relevant alert is the worst defect this system can have. Burying one in noise is next.
Rank every finding and trade-off against these goals.

When reviewing or changing any code path, ask:

- **Could it miss a relevant issue?** For example by matching too narrowly, by losing or filtering data
  before the rules see it, or by a source failing unnoticed.
- **Could it delay one?** For example by trusting a date that means something else, by holding an alert
  back, or by a run that did nothing without saying so.
- **Could it bury one?** For example by alerting on things the user cannot act on, by repeating itself, or
  by pushing urgent items out of view.
- **Could it claim more than it knows?**

## Design principles

1. **No alert logic in code.** Whether something alerts is decided only by data: product definitions, rules,
   tiers and ignore entries. Code must not contain thresholds, vendor or product names, or tier names.
2. **Sources collect facts and nothing else.** A source reports what it saw. It does not filter by severity,
   judge relevance or decide urgency. A new signal is a new fact plus a rule.
3. **One condition language.** Product matching, rules and ignore entries all use the same vocabulary of
   fields and operators, defined in one place.
4. **One place judges an issue.** Alerts, explanations and back tests all go through the same engine
   function, so they cannot disagree.
5. **Schemas, engine and help text stay in step.** Keep CLI options and their effects in `--help`.
   Document fields, operators and settings in the schemas and the relevant guide. Keep the built-in
   help linked to these references and test for drift.
6. **Bad input fails clearly and never crashes.** Configuration mistakes produce an error naming what is
   wrong. Malformed data from a source is dropped at the boundary, not passed on.
7. **Partial data is kept and reported.** One failing source, or one failing part of a source, never
   silences the rest, and its failure is always visible to the user.
8. **Dates are evidence, not truth.** A date from a source says what that source means by it. Prefer what
   the system observed itself over what a source claims, and never compare historical dates against today.
9. **Ship broad, let users narrow.** Defaults should cover widely used products and common policies.
   Speculative defaults ship switched off.
10. **Standard library only** in the shipped scripts.

## Run behaviour to preserve

- An unrecognised command-line option is refused; it never becomes a real run.
- A real run needs at least one usable delivery channel. Without one it sends and remembers nothing.
- The order is send, then remember, then log. A failure after sending must not cause a repeat.
- Only one alerting run happens at a time.
- A channel that fails, or is unavailable in a run, keeps its queue for a later run.
- An issue alerts once per urgency level, and again only if it becomes more urgent.
- A source problem is reported alongside alerts, and by itself at a bounded rate.
- When the daily still-running message is switched on, it is sent once a day and retried until it arrives.
  Nothing else may suppress it. A missing message can signal a stopped job or a delivery failure.
  Use independent `--health` checks as well.

## Engineering principles

- **SOLID.** One reason to change per function or module: collecting facts, evaluating conditions, deciding
  alerts, delivering, and remembering are separate concerns. Extend by adding (a source, an operator, a
  channel, a rule) instead of editing existing branches. Depend on the fact and condition vocabulary, not on
  one source's raw format. Keep parsing separate from network access so it can be tested.
- **DRY.** One definition of each thing. Do not copy evaluation, matching or fetching logic into tools,
  tests or new entry points; call the engine.
- **TDD.** Write the failing test first, for bug fixes as well as new behaviour, and see it fail for the
  right reason before changing code. A fix without a test that fails on the old code is not finished.
- **Tests must be able to fail for a real reason.** For every test you should be able to name the defect it
  would catch.
  - No tautologies: do not restate the implementation, assert a value against itself, or assert something
    the code cannot get wrong.
  - No performative tests: nothing written to raise a count or look thorough. Asserting only "did not
    raise", or that a stand-in was called with what the test just passed in, does not count.
  - Assert observable behaviour (which alerts come out, in what tier and order, with what text; what is
    sent, remembered and reported), not private structure.
  - Expected values are written by hand or derived independently, never computed by the code under test.
  - Tests do not depend on files the user is meant to edit, on the network, or on the current date beyond a
    controlled clock.
  - Prefer a few cases that each pin down a distinct behaviour over many near-duplicates.
  - When in doubt whether a test has teeth, break the code on purpose and confirm the test notices.

## Secrets and outside effects

- Webhook addresses and passwords come from environment variables or the user's own settings file. Never
  write real ones into shipped files, tests or reports.
- A real run and a delivery test send real messages. Ask before running either against the user's real
  channels; test delivery against a local stand-in.
- The user's product list describes their environment. Do not send it to outside services.
- Be considerate of the sources: they are free services, and heavy use gets blocked.

## Documentation

Document the current behavior, supported commands, configuration and limitations. Update guidance
in place. Leave out project chronology, retired arguments, migration tables and past benchmark
results. Keep the instructions and evidence needed to run and interpret current evaluations.
Give each topic one home and link to it from other guides.

## Working here

Python 3.13, run through uv (`pyproject.toml`, `uv.lock`; no dependencies). Run from the project root.

```
uv run python -m unittest          # offline suite
uv run src/setpoint.py --check  # local configuration
```

| Path | Role |
|---|---|
| `src/` | Application code. `setpoint.py` is the entry point: sources, rule engine, delivery, state |
| `src/schema/` | JSON Schemas for settings, rules, catalog, sources and offline benchmarks |
| `src/project_layout.py` | The one place that names the folders below |
| `config/stack.json` | The user's settings |
| `config/rules.json`, `config/products.json` | Rules and tiers; shipped product catalog |
| `config/sources/`, `config/archives/` | One file per source; historical definitions for source comparisons |
| `tests/` | `test_*.py` and their `fixtures/` |
| `tools/backtest.py`, `backtests/` | Replays the rules against past advisories; the definitions it reads |
| `tools/source_report.py` | Compares publication sources using the replay engine |
| `reports/` | Back test and comparison output; created by the first report |
| [README.md](README.md) | Setup, daily operation and troubleshooting |
| `src/version_claims.py`, `src/installed.py`, `src/version_holds.py` | Affected ranges and comparison; the private list of installed versions; held alerts |
| [Version guide](docs/VERSIONS.md) | Listing installed versions, holding alerts back |
| [Source guide](docs/SOURCES.md) | Reader configuration and evidence collection |
| [Backtesting guide](docs/BACKTESTING.md) | Offline checks, replay and source comparisons |

Paths inside a settings file are relative to that file, so state, history and logs are written beside
`config/stack.json` unless it says otherwise. Generated files (state, logs, caches, reports) are not edited
by hand.

When changing behaviour: change data first and code only when the vocabulary lacks something; write the
test first; run the tests and `--check`; for rule or catalog changes, rerun the back test and compare misses,
timing and alert volume with the previous report.
