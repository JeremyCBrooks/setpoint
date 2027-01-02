# Watch products from a Farpoint export

Setpoint can read one local Farpoint `assets.json` on each cycle. Keep the manual `run` list
for software the export might miss. The existing rules, ignores and tiers apply to the
combined selection. A sighting alone never triggers a vulnerability alert.

## Settings

Add this property to your [settings file](../config/stack.json). Choose the ages for your
refresh schedule. The example assumes the two projects are siblings.

```json
{
  "inventory": {
    "inputs": {
      "perimeter": {
        "kind": "farpoint",
        "path": "../../farpoint/out/assets.json",
        "max_age_days": 30,
        "review_after_days": 90,
        "technologies": {}
      }
    }
  }
}
```

- Choose one stable input name using letters, digits, underscores or hyphens. Set `kind`
  to `farpoint`. Resolve `path` relative to the settings file. Use a local copy of the
  export and keep the file outside version control. Setpoint does not run Farpoint.
- `max_age_days` is required and positive. A direct sighting exactly that old qualifies.
  `review_after_days` is optional and positive, defaulting to `max_age_days`.
- `technologies` optionally overrides the [default map](../config/inventory.json) one exact,
  case-sensitive name at a time. For example, `{"Microsoft IIS": null, "Local web server": "IIS"}`
  blocks the first name and adds a local alias. Use an existing catalog product. A default
  mapping absent from a custom catalog is skipped. Some catalog entries cover a whole
  family, so review the resulting subscriptions.
- Omitting `inventory` disables the integration. A completed alerting cycle without that
  input, or with a different name, drops its memory. Use a different name when replacing
  an export with one covering a different environment.

See the [settings schema](../src/schema/stack.schema.json) and
[map schema](../src/schema/inventory.schema.json).

## Check locally

Run `uv run src/setpoint.py --check` before enabling [delivery](../README.md#2-connect-a-delivery-channel).
It projects the watch list without writing state, polling feeds or sending a message.
Check the expected product names, dependencies, changes, unmapped names and reader list.
A valid configuration can still report incomplete inventory or inactive delivery.

Setpoint uses the newest valid `fingerprints[].last_seen` for each direct `tech[].name`.
Address-only rows count. It ignores `archived.tech`, service details, versions and Farpoint
findings. [Installed versions](VERSIONS.md) come from a separate private list. The map never infers a subscription from a partial name, vendor or CPE.
The counts for direct names are distinct per technology. Archived entries and invalid
rows are counted separately. Missing, invalid and future dates are rejected. A malformed
entry does not discard valid neighbors. Duplicate keys invalidate the affected object.
Duplicate top-level keys make the export unreadable.

Admitted names remain watched across missing rows, old files and read failures. Blocking
a name forgets it on the next saved cycle. Unblocking requires a fresh sighting.
Remapping a remembered name changes the target. Setpoint adds dependencies after
combining selections and honors disabled products. With `run: "*"` the inventory cannot
expand the selection. At least one active product and one enabled reader are required.

## Review and troubleshoot

- **Review monitoring** compares each inventory product's latest sighting across its
  aliases with the newest valid direct row ever read for the input, including unmapped
  rows. Only a gap greater than the configured limit counts. Neither date moves backwards.
  The list excludes products covered by your manual selection and its dependencies.
  Add a product to `run` to keep it explicitly or block each name selecting it to withdraw
  its inventory subscription. Review alone never reduces coverage or changes urgency.
- **Health** reports the last applied read and measures freshness from that file's newest
  valid direct row. A stale, undated, unreadable or partially invalid export makes
  `--health` fail and follows the normal source warning schedule. One fresh row cannot
  establish complete coverage. A review count alone does not fail health. The daily
  heartbeat includes a count when review is due.
- **Decisions** use current evidence and revisit eligible stored issues when products
  join, including manual additions and swaps, even between polls. Only enabled readers
  and enabled enrichment can contribute stored evidence. Product matching uses the same
  catch-up clock and local listing dates as rule evaluation. This can produce several
  alerts at once. When an interrupted startup resumes, newly watched products are
  checked against saved evidence under the same first-run policy. Existing delivery history still
  prevents repeats at the same urgency. A previously disabled reader may have missed
  issues that never entered local evidence.
- **Observation dates** distinguish the first time Setpoint saw an issue (`first_seen_at`)
  from the first time it saw a particular revision (`observed_at`). A revision before
  subscription keeps the original issue date. Setpoint records score changes
  (`cvss_changed_at`) even while a product is unwatched. When two issue IDs are linked,
  the latest observed change for the same assessment and score survives.
  Rechecking stored evidence leaves score changes and the last observation time
  unchanged. When history is missing, Setpoint uses the earliest available observation
  and treats saved scores as a baseline. It cannot recover revisions already discarded.
- **Live previews** fetch advisory feeds. `--dry-run` estimates alerts and
  `--explain ID` shows selection reasons and current rules, identifying any fallback to
  stored evidence. Neither saves sightings. [Backtests](BACKTESTING.md) use a fixed
  selection and cannot reproduce historical changes to inventory.

The local state keeps mapped names, dates, read status and the judged selection. It does
not store raw exports, hostnames, addresses or versions from the inventory. Keep state
and history private. Notifications can name catalog products. Inventory diagnostics in
messages are limited to status and counts.

## Offline verification

Run `uv run python -m unittest tests.test_inventory`. The scenarios use temporary settings,
synthetic Farpoint rows, a controlled clock, local RSS responses and intercepted webhook
posts. They cover adding a product after publication, outages, failed delivery, duplicate
suppression, escalation and health. No real channel or inventory is needed.

## Check what your products leave out

A product entry matches names. If it is too narrow, flaws under another name pass without an alert.
`uv run src/setpoint.py --skipped` lists such names from stored evidence, without network access or changes:

- names the shared catalog's entry includes but your own entry of the same name leaves out
- products of vendors you watch with a flaw first exploited in the last `skipped_names.days` (365 by default),
  when nothing you watch matched that flaw

Releases and spellings of a product count as one name. Flaws without an exploitation date are left out.

Decide once for each name. To watch it, add its product to `run` or widen your own entry. If you do not run it,
add an answer to your settings:

```json
"skipped_names": {
  "not_used": [
    {
      "name": "Acme mail products",
      "reason": "We do not run them.",
      "when": {"all": [
        {"field": "vendor", "op": "matches", "value": "^acme"},
        {"field": "product", "op": "matches", "value": "\\bmail\\b"}
      ]}
    }
  ]
}
```

`when` uses the same conditions as products, on `vendor` and `product` only. Keep it as narrow as the thing you
ruled out: an answer for a whole vendor would also hide its future products. An answer only shortens this report.
It never stops an alert.
