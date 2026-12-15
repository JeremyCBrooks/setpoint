# Setpoint

Setpoint sends a Slack, Teams or email alert when a public vulnerability matches a product
you run and a rule you enable. It reports incomplete reads and can send a daily heartbeat.

## Get started

Use Python 3.13 and [uv](https://docs.astral.sh/uv/). Run commands from the project root.
The scripts use only the standard library. Run `uv run src/setpoint.py --help` for all options.

### 1. Choose your products

In [config/stack.json](config/stack.json), replace the value of `run` with a list of names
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

- **Teams** uses `SETPOINT_TEAMS_WEBHOOK` with the destination's webhook URL.
- **Email** uses `delivery.email`. Set `smtp_host`, `smtp_port`, `security`, `from`, the `to`
  array and any `username`. Set `SETPOINT_SMTP_PASSWORD` in the job environment if needed.

The supplied `delivery.heartbeat` prefers Teams and falls back to an available channel.
For a daily Slack message from 8 a.m. local time, replace the `heartbeat` object under
`delivery` with this one.

```json
{"enabled": true, "hour": 8, "channel": "slack"}
```

The first heartbeat is due on the first live run. Set `enabled` to `false` to disable it.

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

**Check the installed version.** A product family match can include patched systems. Set
`installed_versions` and a single-capture `version_pattern` on a product to filter explicit
version labels. Generic labels stay eligible.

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
  decisions. Keep them together. Deleting state can cause repeat alerts.
- `.setpoint-history.sqlite3` stores observations, decisions and delivery attempts for replay.
- `alerts.jsonl` records batches accepted by each destination. Acceptance cannot establish that
  someone read the alert.

The `.setpoint-http-cache` folder holds copies of source responses and needs no backup.
See [Reduce repeated downloads](docs/SOURCES.md#reduce-repeated-downloads).

For development and tests, see [AGENTS.md](AGENTS.md).
