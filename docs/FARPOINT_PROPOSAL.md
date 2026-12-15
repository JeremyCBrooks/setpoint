# Proposal: Farpoint inventory selects the products Setpoint watches

**Design reference.** Use the [inventory guide](INVENTORY.md) for supported settings,
including the named input format, and current behavior.

## Summary

Farpoint maps what an organisation exposes to the internet and names the software it finds.
Setpoint alerts when a vulnerability affects a product the user watches. Today the watched products
come only from the user's settings, so a product nobody selected is a silent miss.

Once enabled, Setpoint reads Farpoint's inventory each cycle and automatically starts watching
products with fresh, mapped observations. It keeps watching them, and lists for review those whose
sightings have fallen behind the rest of the inventory. The user's own list, rules, ignores and
delivery settings stay unchanged.

The design has four parts: a map, an admission rule, a small memory and a rejudging step.

```text
Farpoint assets.json ──► admit fresh sightings ──► remembered sightings ──┐
                              ▲                                           │
                         name → product map                               ▼
User's run list ─────────────────────────────────────► watched products, then dependencies
                                                                          │
                                              products added? rejudge stored advisories
```

## Settings

One block in the settings file. Its presence switches the feature on. Without it Setpoint reads no
inventory and no map, and remembered sightings contribute nothing.

```json
{
  "inventory": {
    "path": "../../farpoint/out/assets.json",
    "max_age_days": 30,
    "review_after_days": 90,
    "technologies": {"Some Technology": null}
  }
}
```

| Key | Required | Meaning |
|---|---|---|
| `path` | yes | Farpoint's `assets.json`, relative to the settings file. |
| `max_age_days` | yes | How old a sighting may be and still add a product. Finite and positive. The example value is not a recommendation. |
| `review_after_days` | no | List a product for review when its newest sighting trails the newest inventory row Setpoint has read by more than this many days. Finite and positive. If omitted, `max_age_days` is used. |
| `technologies` | no | The user's changes to the shipped map, one entry at a time. |

A block without `path` or `max_age_days` is a configuration error that names the missing key. There
is no separate on/off switch or mode.

## The map

A shipped file, `config/inventory.json`, maps an exact Farpoint technology name to one catalog
product name. Its location comes from the project layout, like the other shipped definitions.

```json
{"technologies": {"Microsoft IIS": "IIS", "Apache Tomcat": "Apache Tomcat"}}
```

- **Exact names only.** Nothing is inferred from vendor, product or CPE fields. The conditions that
  match an advisory to a product can be broader than what should subscribe a user unattended.
- **One product per name.** A rule that groups unrelated products stays unmapped.
- **The user's `technologies` entries override the shipped ones by name.** A value of `null` blocks
  that technology, and only that technology. This is how a user stops the inventory from selecting
  a product.
- **Names are kept when Farpoint renames a rule.** The new name is added and the old one stays, so a
  rename cannot drop coverage. This is a convention for whoever edits the map.
- **Validation happens after overrides, against the catalog in use.** A user entry that names an
  unknown product, a duplicate key or an invalid value is a configuration error. A shipped entry
  whose product the user's catalog does not define selects nothing.

## Admission

A technology is admitted when a fresh sighting and a mapping exist at the same time. A sighting is
fresh when all of these hold:

- it is a technology on a fingerprint row, seen directly by the scan;
- the row has a valid `last_seen` that is not in the future;
- `last_seen` is no older than `max_age_days`.

Technologies found only in an archived copy of a page never admit. No DNS check is made, and rows
for addresses without a hostname count. Admission says a product was seen recently. It makes no
claim that the product is still exposed.

A malformed row is dropped and counted; the valid rows beside it are still used. Only the fields
needed are taken from the file: technology names and row dates. Everything else is discarded as it
is read.

## Memory

Setpoint's state gains three records.

| Record | Holds | Purpose |
|---|---|---|
| Sightings | Each admitted, mapped technology name and the newest `last_seen` it was admitted with | A product stays watched after its sighting disappears |
| Judged selection | The watched product names as of the last completed judgement | Detects products that have been added |
| Newest inventory date | The newest valid `last_seen`, not in the future, on any direct row Setpoint has read, mapped or not | The reference point for review |

Sightings are needed because Farpoint replaces a service's whole row each time it looks at that
service again. A bot challenge or a generic page leaves the port open and the technology list
empty. Without memory the product would drop out, the reader selected only for that product would
switch off, and its next advisory would never be collected.

- Every stored time is a row's own `last_seen`, never the time of the read, and it only moves
  forward. An older copy of the file cannot rewind a sighting or the newest inventory date.
- A sighting is forgotten only when its name is blocked or leaves the map. It never expires, and
  the age limit never removes coverage. Unblocking a name needs a fresh row to admit it again.
- If the user maps a remembered name to a different product, the selection follows the new target.
- Unmapped and blocked names are not stored.

## Selection

On every cycle:

    watched = user's run list + products mapped from remembered sightings, then dependencies

- The user's list is read from the current settings every time. Removing a product from it does not
  remove a product the inventory or a dependency also selects; `--check` shows why it is still on.
- Switched-off products stay off, and dependencies are added after the union, as now.
- With a run list of `"*"` the inventory changes nothing, and `--check` says so.
- If the inventory cannot be read, remembered sightings still apply, so coverage does not shrink.
  The user's own list never depends on the inventory.
- The selection is settled before readers are chosen for products, so a reader needed by an added
  product is not switched off first.

## Reviewing older sightings

A product added by the inventory is never removed by age, so a retired service would keep its
product watched unnoticed. The review list is how the user finds those.

A product is due for review when its newest sighting, across every technology name that selects
it, trails the newest inventory date by more than `review_after_days`. Both dates come from
Farpoint's rows; the clock is not involved. A gap equal to the limit is not due.

- **What a listing means.** Setpoint has seen an inventory row more than that many days newer than
  this product's last sighting. The file may no longer hold that row. It does not mean scans ran
  throughout that time, that they covered the same hosts, or that the service has been retired.
- **No per-product review flag is stored.** The list is worked out from the sightings and the
  newest inventory date each time it is shown. There is no acknowledgement or schedule.
- **An outage adds nothing to the list.** When scanning stops the newest inventory date stops too,
  so no product becomes due, and the stale-inventory warning stands by itself. Until a valid dated
  row has been read, review is shown as unavailable.
- **Only inventory selections are reviewed.** A product in the user's run list, or included by one
  that is, is not listed: the user has vouched for it. With a run list of `"*"` nothing is listed.
  Products that are watched only as dependencies of an inventory product are not listed separately.
- **It changes nothing else.** A listed product is still watched, and its alerts are sent with the
  same urgency and timing.

The user clears a listing by deciding:

| Decision | Edit |
|---|---|
| Keep watching | Add the product to the run list |
| Stop the inventory selecting it | Map each technology name that selects it to `null` |

`--check` names those technology names. A product can stay watched after a block if something else
selects it. Rule changes remain available as for any product. Switching a catalog product off is
not offered here, because it means replacing the whole catalog entry.

## When products are added

A product can join the selection because of the inventory, a map change or a manual edit. The
advisory that matters may already have been published and may never be published again. So Setpoint
compares the watched names with the judged selection on every cycle, and when any name is new it
rejudges the evidence it already holds:

1. Take the names in the current selection that are not in the judged selection. Size does not
   matter: a selection that swaps one product for another has an added product.
2. Find the stored issues that match an added product, including uncertain matches, applying the
   same source and retraction checks as any stored evidence.
3. Judge those issues with the ordinary engine against all watched products. No new evidence
   revision is created and no date on the evidence changes.
4. Queue the decisions the rules and the delivery history allow, and record the current selection
   as judged, in one durable checkpoint. This happens on every cycle, including when the selection
   only shrank.
5. Send, record what each channel accepted, then log, as for any alert.

This pass runs even in a cycle where no reader is due. It does not run when nothing was added. An
installation that holds evidence but has no judged selection yet treats it as empty once, without
becoming a first run.

A crash before the checkpoint leaves the old judged selection, so the next cycle repeats the pass
if the selection can still be derived; a sighting that was read but not yet saved, and has since
vanished from the file, is lost. After the checkpoint the ordinary delivery queues resume and the
pass is not repeated. Repeat alerts are prevented exactly as far as they are today: a crash after a
channel accepted a message and before that was recorded can still repeat it.

Readers selected for an added product follow their normal schedule; one that has never run is
already due. Rejudging covers only evidence Setpoint already holds. A reader that was off may never
have collected an older advisory, so this is not a guarantee of complete history.

The first-run policy applies only to Setpoint's actual first run. It is not applied when products
are added, because alert history is recorded per issue and urgency, not per product: recording an
issue silently for an added product could also silence it for a product already watched.

This rejudging is a standalone Setpoint change and is built first. It closes the same gap for
manual edits to the run list.

## What the user sees

All four commands below read only; none of them saves a sighting or a judged selection.

- **`--check`** projects the selection from the current file and settings. It lists each watched
  product with its reason: listed by the user, included by another product, or seen in the
  inventory. For inventory products it shows the technology name and its last-seen date, and says
  when that name is no longer in the file. It counts entries by outcome: admitted, retained,
  unmapped, blocked, archived, too old and invalid. It names the unmapped technologies, and every
  user override that currently selects nothing, with the reason, deliberate blocks included. It
  names each observed or remembered technology whose shipped target the catalog in use does not
  define, and gives a count of the other shipped entries in that position. The unused part of the
  shipped map is not printed. **Review monitoring** lists products due for review, each with its
  last sighting date, the newest inventory date, its technology names and the two edits above.
- **`--explain`** shows the same reason for the product behind a decision, and its review state.
  This is where a user who does not recognise an alert finds out why the product is watched.
- **`--dry-run`** uses the same selection without saving. It is a live estimate of what the next
  cycle would send, not an exact forecast.
- **`--health`** reports the status the last run applied: whether the read succeeded, whether rows
  were dropped, and the age of the inventory. Age is taken from the newest valid direct row in the
  file, before the age and map filters. Past `max_age_days` the inventory can no longer add
  anything and health warns. A file with no valid dated row has unknown freshness, which is also a
  warning. The number of products due for review is reported separately and does not make the job
  unhealthy.
- **The daily still-running message**, where it is switched on, gains one line when any product is
  due for review: the count and a pointer to `--check`. No product names. The line is left out when
  the count is zero or cannot be worked out, and it can never hold the message back.
- **Source problems.** An unreadable or partly unreadable inventory is reported like any other
  source problem, at the existing bounded rate, and never stops the rest of the run.
- **Alerts are unchanged.** An alert does not say that the inventory selected the product. The
  guide tells the user to run `--explain`.

Where alert history is switched on, each decision's stored context records the watched product
names and, for a rejudging, its cause.

## Failures

| Situation | Behaviour |
|---|---|
| Inventory missing or unreadable | Warn; keep remembered sightings; the user's list is unaffected |
| Some rows malformed, or with a missing, invalid or future date | Those rows are not admitted and are counted by reason; valid rows are used; the read is reported as incomplete |
| Inventory not refreshed | Health warning once its newest row passes the age limit; coverage kept |
| State file lost | As today: the record of what has been alerted is lost and the next run is a first run. Remembered sightings are lost too; products return when a fresh row is read |
| Crash before the checkpoint | The pass is repeated next cycle if the selection can still be derived |

## Limits

- Farpoint sees only what faces the internet and reveals itself. The inventory can add to the
  user's list and can never stand in for it.
- One freshly scanned row makes the inventory look fresh. Setpoint cannot tell whether a scan
  covered everything.
- A product once added stays until the user blocks its technology name. A decommissioned service
  keeps its product watched.
- Replay runs against one fixed selection and reads no live inventory. It does not reconstruct when
  a product joined the selection, or the rejudging that followed.
- Farpoint's own vulnerability findings and cached CVE matches are not used.
- The only inventory details Setpoint keeps are mapped technology names with their `last_seen`
  times, and one date: the newest inventory date, which may come from an unmapped row. No hostname,
  address or raw inventory content goes into a request or a notice. Alerts name
  watched products, as they do now. `credentials.json` is never opened.

## Not in the first version

| Item | Decision | Reason |
|---|---|---|
| Alert text naming external hosts | Deferred | Needs evidence scoped to one product within a catalog entry, and privacy rules for delivery |
| Rule fields for exposure | Deferred | Selection alone delivers relevance |
| Stored inventory snapshots for replay | Deferred | Not needed while the inventory changes only the selection |
| Telling "looked and absent" from "could not look" | Deferred | Farpoint's run record cannot establish absence |
| Checking Setpoint's history against Farpoint's CVE list | Deferred | A separate evaluation tool |
| Vendor and product added to Farpoint's rules | Cut | Exact names make it unnecessary, and grouped rules would gain invented precision |
| Generated catalog products for unmapped technologies | Cut | Speculative subscriptions |
| WordPress plugin suggestions | Cut | Plugin names have no stable identity |
| An import job, a mapping path, modes, a separate work queue | Cut | Each added a second writer, a setting or a recovery path the design does not need |

## Build order and tests

Each stage is built against offline fixtures and a controlled clock, with the failing test first.

1. **Rejudging when products are added**, with no inventory involved.
   - A qualifying stored issue for a newly selected product alerts on the next cycle with no
     new publication, even when its tier would be recorded silently on initial startup.
   - A swap of one product for another rejudges for the new one; removing and later restoring a
     product rejudges again.
   - A crash before the checkpoint repeats the pass; a crash after it resumes the queue. One alert
     either way.
   - An issue already alerted at that urgency is not sent again, in either order of the rejudging
     and an ordinary reader reporting the same issue.
2. **Map and admission.**
   - A fresh mapped row adds the product; an old, undated, future-dated or archived one does not.
   - A file mixing valid and malformed rows uses the valid ones and reports the rest. An empty
     file adds nothing and reports unknown freshness.
   - A user `null` blocks a shipped entry; a user entry with an unknown target is a configuration
     error.
   - An old and a new name mapped to one product both select it.
3. **Memory and selection.**
   - A product stays watched after its technology disappears from the row.
   - A product the user removes from the run list stays only if a sighting or a dependency selects it.
   - An unreadable inventory keeps coverage and reports the problem.
   - An older copy of the file does not move a stored time backwards.
   - A product whose sighting trails the newest inventory date by more than the limit is listed
     for review and still receives qualifying alerts; at exactly the limit it is not listed.
   - The gap decides, not admission. With an age limit of 30 days, a review limit of 7 and a
     newest inventory date of day 100: a sighting dated day 90 is admitted and the product is still
     listed; one dated day 93 clears the listing.
   - Adding the product to the run list clears the listing.
   - With no newer rows, as when scanning stops, no product becomes due. An older copy of the file
     rewinds neither a sighting nor the newest inventory date; it changes the list only if it
     holds a sighting Setpoint had not read.
   - The daily message carries the review line only when the count is above zero, and is still
     sent when the count cannot be worked out.
4. **Reporting.** `--check`, `--explain`, `--dry-run` and `--health` show the states above and save
   nothing; the schemas and help text describe the settings.

A back test with a fixed selection cannot measure the map. Test it with fixtures that compare the
selection an inventory produces with the selection expected.

## Confirmed policy decisions

- **Start monitoring automatically.** Users can block mappings or tune alert rules after
  discovery.
- **List older sightings for review.** Monitoring continues until the user changes the selection.
  A retired service may still generate alerts in the meantime.
- **Apply normal rules to stored advisories.** Existing delivery history and escalation
  rules still apply. Several alerts may qualify at once when products join the selection.
