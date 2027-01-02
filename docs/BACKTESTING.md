# Evaluate rules and sources

[Service setup](../README.md) · [Source configuration](SOURCES.md) · [Backtest definitions](../backtests)

Run commands from the project root. Evaluation never sends alerts or changes live delivery
state. Paths inside a definition resolve relative to its file. CLI paths start in the working
directory.

Replay of local observations uses the [installed versions](VERSIONS.md) recorded in each cycle. Other
evaluations treat every installed version as unknown.

Replay uses a fixed product selection. It never reads a live Farpoint export or reconstructs
changes to subscriptions. Use the [offline inventory checks](INVENTORY.md#offline-verification)
to test changes to the watch list.

| Question | Use | Network |
|---|---|---|
| Would the rules catch selected cases? | [Fixed samples](#check-fixed-samples) | Offline |
| What would current rules decide with the evidence we actually collected? | [Observed replay](#replay-local-observations) | Offline |
| How do our decisions compare with public advisories? | [Comparison report](#compare-with-public-advisories) | Live |
| Which publishers contribute useful evidence? | [Source report](#compare-publications) | Live |

## Check fixed samples

Pass one definition to `uv run tools/backtest.py`. Results print to the console. No cache,
history database or report directory is needed.

| Definition | What it checks |
|---|---|
| [backtests/early-warning.json](../backtests/early-warning.json) | Your configured stack against [warning dates and positive and negative cases](../tests/fixtures/early_warnings.json), plus [vendor disclosures](../tests/fixtures/critical_disclosures.json) scored separately without catalog evidence. |
| [backtests/critical-kev.json](../backtests/critical-kev.json) | Full catalog against 105 critical exploited vulnerability cases. |
| [backtests/critical-kev-holdout.json](../backtests/critical-kev-holdout.json) | Full catalog against a separate group of 26 cases split by vendor. |
| [backtests/outside-cisa.json](../backtests/outside-cisa.json) | Ten European cases absent from the sampled CISA catalog. |

```sh
uv run tools/backtest.py backtests/early-warning.json
uv run tools/backtest.py backtests/critical-kev.json
```

A custom stack can intentionally differ from the early-warning expectations. The three
cohorts use [benchmark settings](../tests/fixtures/critical_kev_stack.json) with the project
catalog, rules and sources. The two critical KEV sets cover CISA additions from December 13,
2025 through December 12, 2026 with CVEs published in that window and an assigning authority
CVSS 3.0, 3.1 or 4.0 score of at least 9. Selection scores stay outside the rule engine.

**Compare first warning dates separately from urgent deadlines.** The critical KEV checks
include CISA listing evidence. A listing-day alert can pass even if an earlier warning was
lost. For the outside-CISA check, the deadline is the sampled public commit day. The EU
report date alone cannot establish public availability.

Exit 0 means the required checks passed. Exit 1 indicates a missed expectation or repeated
tier. Invalid definitions or command combinations exit with 2. These reviewed samples
cannot establish performance on unseen cases or a population false-positive rate.

### Simulate a source outage

Append `--exclude-source=NAME` once per omitted input. Each name must exist in both the
cohort and its settings. Exclusions apply only to this replay.

```sh
uv run tools/backtest.py backtests/critical-kev.json --exclude-source=euvd --exclude-source=cve_publications
uv run tools/backtest.py backtests/outside-cisa.json --exclude-source=circl_kev
```

Compare first warnings, silent cases and missed deadlines with the full replay. Removing
a source can legitimately produce exit 1.

### Define another sample

Copy a definition and update `stack_path` and `sample_path`. Optionally override the product
selection with `run`. The [benchmark schema](../src/schema/benchmark.schema.json) describes
the two supported formats.

- `cohort` requires a `title` and dated inputs with cases, expected products, listing dates
  and an urgent tier. It accepts source exclusions.
- `regression` requires `disclosures_path` alongside the warning sample. It takes no flags.

For product and package controls across projects, run `uv run python -m unittest tests.test_cross_stack`.
This uses a [fixed sample](../tests/fixtures/cross_stack.json) independent of deployment settings.

## Replay local observations

```sh
uv run tools/backtest.py --observed
```

This uses the SQLite database at `history_path` and applies current rules and reader
subscriptions to recorded decision cycles. Evidence from removed or disabled readers
is excluded. Use it to check when evidence was available locally. It cannot verify
delivery. History containing only revisions produces a warning about missing cycle boundaries.
A missing or empty database is an error.

After [history cleanup](../README.md#protect-local-data), replay reports the earliest
available UTC date and starts with empty memory. It uses the original inputs of retained
cycles, including older revisions they reference. Evidence and alert decisions seen only
before the cutoff are unavailable. This can change matches, repeat alerts and shift first
warning dates. Use an earlier backup for a longer comparison.

Use `--observed` alone, optionally with a comparison definition to select the settings.

## Compare with public advisories

```sh
uv run tools/backtest.py
```

The default [stack comparison](../backtests/backtest.json) reads comparison feeds live and
writes `reports/backtest-report.md`. An absent cache triggers source collection. Expired
or incompatible caches stop the run. Use only trusted local caches because the format is
Python pickle.

| Option | Effect |
|---|---|
| `--refresh` | Fetch fresh source data and replace the cache after complete collection. A year of data can require thousands of requests. |
| `--legacy-cache` | Allow a compatible, unexpired vendor-scoped cache for a limited estimate. Comparison feeds still use the network. |
| `--with-advisories` | Show a separate replay with live RSS, HTML, JSON and text publications. These can overlap with comparison feeds. |

Choose at most one cache option. Either can accompany `--with-advisories`.
The [catalog comparison](../backtests/backtest-catalog.json) covers all enabled products.
The [KEV evidence comparison](../backtests/backtest-kev-holdout.json) withholds specified
exploitation evidence. These definitions share a cache and write separate reports.

Save the current report before changing rules or products. Compare misses, first warnings
and alert volume. Check for incomplete inputs before drawing conclusions. Source dates,
reconstructed listings, `available_from` bounds and later revisions can affect timing estimates.
A snapshot cannot tell you exactly when a notification would have arrived.

## Compare publications

```sh
uv run tools/source_report.py
```

The default report covers 365 days and writes `reports/backtest-report-sources.md`. Pass
a settings file to evaluate another stack. Use `--days` to change the window and `--out`
to preserve a separate report.

- `--include-disabled` contacts disabled and product-filtered publication feeds as trials.
  Only active feeds contribute to the alert replay. This tool covers publication readers
  and the direct CISA catalog.
- `--archives config/archives` adds [historical listings](../config/archives) matched by
  source name. Live copies win for overlapping permalinks.
- `--cve-index PATH` enables the publication-date comparison. Supply a local
  [CVE Program baseline ZIP](https://github.com/CVEProject/cvelistV5/releases), its inner ZIP,
  or JSON Lines with one array per line containing a CVE ID, ISO publication date and list
  of HTTPS CNA reference URLs.

Look for alerts lost or delayed when each source is removed. The publication ranking counts
distinct articles cited by CVE records published on a later UTC day. A citation does not
prove discovery. Different feed retention periods can skew comparisons. Check partial reads
and local poll history before enabling or retiring a source.
