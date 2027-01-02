# Setpoint

Setpoint sends a Slack, Teams or email alert when a public vulnerability matches a product
you run and a rule you enable. It reports incomplete reads and can send a daily heartbeat.

## Get started

Use Python 3.13 and [uv](https://docs.astral.sh/uv/). Run commands from the project root.
The scripts use only the standard library. Run `uv run src/setpoint.py --help` for all options.

### 1. Choose your products

Copy [config/stack.json](config/stack.json) to `config/stack.local.json` for private settings.
For private rules, copy `config/rules.json` to `config/rules.local.json` and set
`rules_path` to `rules.local.json` in the private stack. Git ignores these local copies.
The watcher and backtests targeting the default stack prefer the local stack when present.
Passing a settings file directly to the watcher always selects that file.

In your copy, replace the value of `run` with a list of names
from [config/products.json](config/products.json). Keep the rest of the settings. For a server
running IIS and PHP, use this list. IIS also selects Windows automatically.

```json
["IIS", "PHP"]
```

Optionally [add products from a local Farpoint export](docs/INVENTORY.md).
Keep the manual list for products the inventory may miss. When a product joins the
watch list, Setpoint also evaluates matching stored advisories, even between polls.

```sh
uv run src/setpoint.py --check
uv run src/setpoint.py --dry-run
```

Check that your products, rules and sources appear. The preview reads live data without
sending or saving anything. **Source errors mean coverage is incomplete, even with zero alerts.**
A live run can send an initial warning and an escalation as more evidence arrives.

### 2. Connect a delivery channel

For Slack, get an incoming webhook URL for your chosen channel from your workspace administrator.
Treat it as a password. Enter it at the prompt in **one** of these shells.

**PowerShell 7.1 or later**

```powershell
$env:SETPOINT_SLACK_WEBHOOK = Read-Host "Slack webhook URL" -MaskInput
```

**Bash**

```bash
read -r -s -p "Slack webhook URL: " SETPOINT_SLACK_WEBHOOK
export SETPOINT_SLACK_WEBHOOK
```

These commands apply to the current session. For unattended use, set the same variable in
the environment of the scheduled job or service. Keep secrets out of Git.

- **Teams** is disabled by default. Set `delivery.teams.enabled` to `true` and set
  `SETPOINT_TEAMS_WEBHOOK` to the destination's webhook URL. Setpoint splits large
  batches to fit the 28 KB webhook limit and records each accepted message separately.
  If a single card needs the space, its plain-text fallback shows only the summary.
- **incident.io** is disabled by default. Enable `delivery.incident_io.enabled` in your local settings to use a [custom HTTP alert source](https://docs.incident.io/alerts/custom-http-sources).
  Set `SETPOINT_INCIDENT_IO_WEBHOOK` to its HTTPS URL on `api.incident.io` and
  `SETPOINT_INCIDENT_IO_TOKEN` to its secret token. Both are needed to activate
  `delivery.incident_io`. The `webhook_env` and `token_env` settings name those variables.
  Map `title`, `description`, `status`, optional `source_url` and `metadata` in the
  transform and set the deduplication key path to `$.deduplication_key`.
  The supplied stack sets `delivery.incident_io.exploited_only` to `true`. New alerts
  and retries require a source reporting exploitation in the wild. A high CVSS score
  alone does not qualify. Slack still receives early warnings and feed outages.
  An exploitation report that raises the urgency can then trigger incident.io.
  Set the flag to `false` or omit it to send all qualifying alerts and feed outages.
  Changing this setting does not replay accepted alerts. Explicit delivery tests
  and the daily heartbeat are independent of this filter.
  Setpoint sends each eligible urgency level with `metadata.id` and `metadata.tier`.
  The key is `setpoint:<tier>|<issue ID>`. Retries reuse the same key, so
  [incident.io can deduplicate them while the alert is active](https://docs.incident.io/alerts/deduplication).
  An escalation from `patch_soon` to `act_now` creates a separate alert for
  the same issue. The earlier alert remains open until resolved.
  The subject identifies the issue, affected products and advisory. The urgency
  appears in the description and tier metadata so the subject can stay the same
  when priority changes. Set `incident_io_priority` on each tier in
  `config/rules.json` to `P1`, `P2`, `P3` or `P4`. The defaults send `P1`
  for `act_now` and `P2` for `patch_soon` and `verify`. The priority code goes
  in metadata only. Setpoint omits a matching prefix such as `P1 · ` from
  the incident.io description and timeline. Preserve
  `metadata` in the transform and use `$.metadata.priority_id` for the priority
  mapping. The value is a short code such as `P1`. Configure matching
  [priority aliases](https://docs.incident.io/alerts/severity-mapping) if needed.
  Custom tiers without this setting omit the field.
  The advisory link appears in the description and in `source_url` for HTTPS links.
  When a publisher's RSS index maps an observed advisory page to the exact CSAF
  document used for the rating, Setpoint prefers that page across channels.
  Rules that specifically cite a bulletin keep its link. Delivery tests set
  `metadata.test` to true and can page responders. When enabled, each standalone source failure
  uses its own key, `setpoint:sources:<source ID>`, with `metadata.kind` set to
  `sources` and the ID in `metadata.source`. Once a completed cycle clears that
  failure, Setpoint sends a resolved event on the same key. Failed notifications
  retry independently of chat delivery. Heartbeats use `heartbeat` and a separate
  resolved event. Setpoint does not automatically resolve patch alerts.
- **Email** uses `delivery.email`. Set `smtp_host`, `smtp_port`, `security`, `from`, the `to`
  array and any `username`. Set `SETPOINT_SMTP_PASSWORD` in the job environment if needed.

The supplied heartbeat prefers Slack and falls back to an available channel. It is due
on the first live run and then daily from 8 a.m. local time. Change
`delivery.heartbeat.channel` to choose another destination or set
`delivery.heartbeat.enabled` to `false` to disable it.

### 3. Verify delivery

Run `uv run src/setpoint.py --check` again as the account that will run the job.
Look for `Delivery channels configured: slack` or your intended destinations. A valid
configuration can still show `none`. Check the job's environment before proceeding.

**The next command sends a real test message to every configured, active channel.**
Confirm that `TEST-0000` arrives at each destination. Failed tests are never queued.

```sh
uv run src/setpoint.py --test
```

### 4. Start monitoring

```sh
uv run src/setpoint.py --watch
```

The watcher starts immediately, reloads settings each cycle and waits for the next poll.
Leave the terminal open. Press Ctrl+C to stop.

On macOS and Linux a restarted watcher checks the process ID recorded in the run lock.
It can reclaim a dead watcher's lock immediately. If another program has since been given that
process ID, or the owner cannot be checked, `lock_stale_minutes` controls how long the watcher waits.

For unattended operation, choose one method.

- Run the watcher under a service manager that starts it at boot and restarts it on failure.
- Schedule `uv run src/setpoint.py` every five minutes. Set the working directory to the
  project root and skip overlapping runs. In Windows Task Scheduler, use the full path to
  `uv.exe` as the program, `run src/setpoint.py` as the arguments and the project folder
  as **Start in**.

**After the first cycle**, run this in another terminal with the same delivery settings.

```sh
uv run src/setpoint.py --health
```

Check the exit code immediately afterward with `$LASTEXITCODE` in PowerShell or `echo $?` in Bash.

- [ ] The last run is recent and `Queued deliveries` is zero.
- [ ] No incomplete or overdue sources are listed and the command exits with code 0.
- [ ] The **Setpoint is running** heartbeat arrived if enabled. A quiet run can be healthy.

To use another settings file, put its path before the option, as in
`uv run src/setpoint.py config/production.json --check`. Paths inside that file resolve
relative to its folder. Give independent deployments separate state, history and log paths.

## Understand an alert

| Default level | What to do | First run |
|---|---|---|
| ACT NOW | Exploitation is reported. Check affected versions and remediation immediately. | Send |
| VERIFY | Exploitation is reported, but the product match is uncertain. Confirm applicability. | Send |
| PATCH SOON | Review the score, advisory or incident evidence and plan the fix. | Record silently unless a matching rule sets `send_on_first_run` |

By default an issue alerts again only when its urgency increases. With enrichment enabled,
the same run can look up uncertain public CVE IDs after sending initial alerts. Confirming
evidence can trigger an escalation.

The supplied exploitation rules use the first known listing (`exploited_first_at`)
within the 14-day window. Another catalog corroborating an older listing does
not restart that window. A newly confirmed product match can still escalate an
older issue outside Windows. The separate Windows exploitation rule controls
Windows confirmations. Rules that need to react to the latest catalog addition can use
`exploited_listed_at`. A listing date does not establish when attacks began.

Individual alert bodies include a **Timeline (UTC)**. Each bullet shows when
Setpoint saw the retained evidence. Scores are limited to the product labels
that triggered this alert and assessments for the whole CVE. Exploitation reports
can come from an upstream component even when its score is excluded. The arrow
marks the current decision. 🟡 marks Patch Soon or Verify, 🔴 marks Act Now,
and • marks evidence alone. Set `timeline_dot` on a tier in `config/rules.json`
to `yellow` or `red` (for example, `yellow` for a custom Watch tier). Tiers
without a color use •. “Recorded” marks the first successful delivery of a
level or its silent baseline. Retries on other channels keep that time.
Set `delivery.timeline_labels` in
`config/stack.json` to display a friendly name for a source or catalog ID.
Unlisted IDs appear unchanged.

Sources seen in the same minute share a line. Timelines with more than eight
entries keep the first observation and six more entries, prioritizing recent
level changes, and count the omitted entries. A source revision
can replace an earlier observation. Retries keep the original timeline.
Grouped chat summaries include a timeline only when all entries share it.

**Check the installed version.** A product match can include systems that are not affected. List the
versions you run to compare them with the published ranges. See [installed versions](docs/VERSIONS.md).
For product names that contain a version, `installed_versions` and a single-capture `version_pattern` on
a product filter explicit labels. Generic labels stay eligible.

### Silence one issue for one product

After confirming an issue does not apply, append an object like this to the `ignore` array
in [config/rules.json](config/rules.json). Replace the example ID and product. Keep both
conditions so other affected products remain eligible.

```json
{
  "name": "Exclude this issue for IIS",
  "enabled": true,
  "when": {
    "all": [
      {"field": "id", "op": "==", "value": "CVE-2026-12345"},
      {"field": "stack.name", "op": "==", "value": "IIS"}
    ]
  }
}
```

Run `--check` and use `--explain` with the ID to review the decision against current data.

### Other settings

| To change | Where to edit |
|---|---|
| Product selection, delivery and scheduling | [Settings](config/stack.json) · [Settings schema](src/schema/stack.schema.json) |
| Product names, matching and dependencies | [Catalog](config/products.json) · [Product schema](src/schema/products.schema.json). An inline product of the same name replaces the whole catalog entry. |
| Urgency, first-run behavior and ignores | [Rules](config/rules.json) · [Rules schema](src/schema/rules.schema.json) |
| Feeds and subscriptions | [Source guide](docs/SOURCES.md) |

For changes to rules or products, the [backtesting guide](docs/BACKTESTING.md) explains
how to compare missed alerts, timing and volume.

## Monitor and troubleshoot

An enabled webhook keeps its own eligible alerts while its URL or token is missing.
As long as another channel is usable the watcher continues to collect evidence.
Restoring the credentials releases the saved queue even if the bulletin has disappeared.
With no usable channel, collection pauses. The health check reports inactive destinations.
New queue entries preserve the decision time and intended channel names without credentials.

Run `uv run src/setpoint.py --health` from an independent job and report nonzero exits
through a separate channel. This local check stays unhealthy until the first completed run.
The default stale threshold is 60 minutes. Scheduled sources get that allowance beyond their
poll interval.

| Symptom | What to check |
|---|---|
| Watcher stops or no alerts can be sent | Run `--check` as the service account. Check selected products, enabled readers and delivery variables. Configuration and state errors stop the watcher. |
| Missing heartbeat | Check the scheduler, `--health` and the preferred or fallback channel. Failed sends retry. |
| Missing or unexpected alert | Run `uv run src/setpoint.py --explain CVE-2026-12345` with the issue ID. It reads live data and shows current matches, ignores and rule results. Use [local replay](docs/BACKTESTING.md#replay-local-observations) for past evidence. |
| Incomplete source | Check the named reader and its endpoint. Other sources continue. Failed reads retry next cycle, with increasing delays if the reader stalls. A failure is announced by itself once it has lasted `delivery.error_grace_minutes` (0 announces it at once), then again every `delivery.error_reminder_hours`. A shorter one still appears with new alerts, in the run output and in `--health`. |
| Delivery backlog | Restore the affected channel. Accepted batches stay recorded. Partial SMTP deliveries retry only refused recipients still configured. Removing all of them leaves that retry queued. |

## Protect local data

Stop the worker before backing up these files together. The supplied settings put them in
`config/`. Restrict access because they describe your environment.

- `.setpoint-state.json` and its `.accepted` receipt preserve evidence, queues and delivery
  decisions. Keep them together. Deleting state can cause repeat alerts. Daily scores expire
  according to the reader's `max_age_days`. Other latest evidence, identity links, listing and
  rating history stay available for later escalations, so state can grow with the issue count.
- `.setpoint-history.sqlite3` keeps alerts and delivery attempts indefinitely. Set
  `history_retention_days` to a whole number from 1 to 36500 (default 90) to keep that many
  complete UTC days plus today. A daily cleanup removes older decisions, poll records and
  match history. Observations still referenced by retained decisions survive. SQLite reuses
  freed pages, so file size can stay at its high-water mark. Back up before shortening the
  window. See [observed replay](docs/BACKTESTING.md#replay-local-observations) for limitations.
- `alerts.jsonl` records batches accepted by each destination. Acceptance cannot establish that
  someone read the alert.

To capture `--watch` cycles in a rotating log, set `SETPOINT_WATCH_LOG` to a dedicated
absolute file path in the service environment. Otherwise the watcher uses standard output
and error. If the file cannot be opened or written, the watcher falls back to those
streams for the rest of the cycle and retries the file next cycle. The alert log and
configured watch log each keep five files in total (current
and `.1` through `.4`, newest first). Rotation happens at 10 MiB between alert records or
watch cycles, so a single large record or cycle can exceed that size.

The `.setpoint-http-cache` folder holds copies of source responses and needs no backup.
See [Reduce repeated downloads](docs/SOURCES.md#reduce-repeated-downloads).

For development and tests, see [AGENTS.md](AGENTS.md).
