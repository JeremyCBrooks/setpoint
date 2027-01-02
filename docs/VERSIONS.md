# Hold back alerts for versions you do not run

Setpoint can compare the versions you run with the versions a flaw affects. An alert is held back only
when every version you run is shown to be unaffected. A missing, expired, unclear or conflicting answer
counts as unknown, and unknown always alerts.

[Rules schema](../src/schema/rules.schema.json) · [List schema](../src/schema/installed.schema.json) · [Settings schema](../src/schema/stack.schema.json)

## List what you run

Create `installed.local.json` beside your settings file. Git ignores it in `config/`. Set `installed_path`
to use another file. Changes apply on the next cycle.

```json
{
  "products": {
    "PHP": {
      "labels": ["PHP"],
      "versions": ["8.3.38", {"version": "8.4.29", "support_ends": "2028-12-31"}],
      "complete": true,
      "checked": "2026-12-31",
      "valid_days": 30
    }
  }
}
```

- The key is a product name from the [catalog](../config/products.json) or your settings.
- `labels` holds the exact names publishers use for what you run, such as `PHP`, `WordPress` or `FortiOS`.
  Only claims about these names can clear a version. `--explain ID` shows the names in a report.
- `versions` holds **every** version in use anywhere. One forgotten old server can hide an alert that matters.
  Use exact upstream versions. Do not list distribution packages such as `8.3.6-0ubuntu0.24.04.5`, the Linux
  kernel or a packaged OpenSSH, because their fixes do not follow the upstream version.
- `complete` must be `true`. It states that nothing else is in use.
- `checked` is the day someone confirmed the list. It never applies to earlier decisions.
- `valid_days` defaults to 30. The daily message reminds you during the last week.
- If one catalog entry covers products with separate version numbers, every version is compared with every
  product's ranges. That can only send an alert too many. Use a catalog entry per product to avoid it.
- `support_ends` is the last day of vendor support. The catalog's `support_ends` covers some release branches.
  Publishers often leave unsupported versions out, so being left out clears a version only while it is
  known to be supported.

Run `uv run src/setpoint.py --check` to see which lists are used and why any is not. A mistake in this
file makes the product unknown and adds a line to the daily message. It never stops the watcher.

## What counts as proof

`stack.version_status` is `not_affected` only when, for every listed version, a publisher

- lists it as unaffected,
- gives a fix in the same release branch that is the same or older ("up to 8.3.37" names no fix), or
- says that versions it leaves out are unaffected, and the version is still supported.

It is `affected` as soon as one source's range includes a listed version. Otherwise it is `unknown`. That covers
ranges that cannot be read or contradict themselves, commit IDs, pre-releases, distribution packages, a
related product whose range could apply, a product the vendor is still investigating, and any report matching
`version_doubt` in the rules.

Affected versions come from CVE records, project advisories on GitHub and CSAF documents. Microsoft's
update guide and the EU database are not read for versions, because CVE records carry the same ranges.

Before an alert about a listed product goes out without usable ranges, Setpoint asks CVE.org and then NVD.
Only the CVE ID is sent. `version_lookup.seconds` limits all lookups in a run to 10 seconds by default. When
a lookup fails or time runs out, the alert goes out. NVD's answer is never used alone when CVE.org did not
answer. A failed lookup is reported like any other source problem. The first run looks nothing up.

A hold that rests on a looked-up answer is checked again once a day, and hourly after a failure.

## The rule that holds alerts

The hold is an ordinary `ignore` entry in the [rules](../config/rules.json), and it is on by default. Without
a version list every version is unknown, so nothing is held back. `mode` decides what an entry does:

| Mode | Effect |
|---|---|
| `hold` | Stops the alert, remembers it and sends it if the hold stops applying. This is the supplied setting. |
| `ignore` | Sets the evidence aside and forgets it. The default for other entries. |

Review `uv run src/setpoint.py --held` after listing versions for a product. To limit holds to some products,
add a `stack.name` condition to the entry:

```json
{
  "name": "Installed PHP is not affected",
  "mode": "hold",
  "when": {"all": [
    {"field": "stack.version_status", "op": "==", "value": "not_affected"},
    {"field": "stack.name", "op": "==", "value": "PHP"}
  ]}
}
```

## What happens to a held alert

- It is sent if your list changes so that a version is affected or unclear, a source widens its range, or you
  remove the entry. The alert is saved when it is held. It goes out even after the date
  limits in the rules have passed, when later reports changed the facts, or when the issue already alerted for
  another product. It says when it was held.
- It is not sent if its rule is switched off, another entry ignores or holds it, or every source takes the
  product back. Switching a source off does not release it.
- An expired or unreadable list does not reopen it, and neither does the end of vendor support. New issues, and
  a held issue that becomes more urgent, count as unknown until the list is confirmed.
- An alert already waiting for delivery is never withdrawn by a hold.
- `--held` keeps ended holds for 90 days. The daily message gives counts.
- Alerts show the affected range and whether an installed version is affected. They never name your versions.
- Each cycle records the list it used in the local history, so a replay decides with the same list.

Deploy the program before rules that use `stack.version_status`, `mode` or `version_doubt`. Older versions
refuse them and stop. To go back, remove those rules first.
