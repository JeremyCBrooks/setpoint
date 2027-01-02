# Proposal for a unified inventory without new agents

**Design for review.** The [inventory guide](INVENTORY.md) describes the supported
Farpoint input and selection behavior. Additional inputs and impact reporting are proposals.

## Decision

Use exports from systems the organisation already runs. Keep one local view of the evidence and use it to answer two questions.

1. **What should Setpoint watch?** A fresh, unambiguous product observation can start monitoring immediately. It need not identify a version or a machine.
2. **Which systems need attention for this issue?** Show the evidence for each deployment, when it was seen, and what remains unknown. Put known public exposure first by default. Let the user change the order.

Send a qualifying product warning as soon as the ordinary rules allow. Never wait for an inventory refresh, an affected-version decision or an asset lookup. A failure in one source must leave the other sources and the user's watch list usable.

No new endpoint agents, scanners, or hosted service are required. Start with local files and the Python standard library. Existing export jobs can refresh them. Direct API collection can follow if the files prove useful and the user chooses to grant access.

## Example of the result

A vendor discloses an issue in a component of a payroll application. Setpoint already watches the component because a deployed release includes it. The bulletin justifies a warning before the vendor publishes affected versions. The initial local report lists candidates. Later, Defender reports a CVE on two devices and an operator links a public service to one deployment.

| Local result for one issue | Evidence | Action |
|---|---|---|
| Payroll A · internet exposed · assessed affected | Defender identifies the device, component and CVE. A current service link ties that deployment to a direct Farpoint observation. | Check first. The link establishes exposure of the service. Component reachability is still unknown. |
| Payroll B · internal · assessed affected | Defender reports the CVE. A current operator assertion identifies an internal-only deployment. | Include in remediation even though Farpoint has never seen it. |
| Payroll C · exposure unknown · candidate | ExampleRMM reports the software. No usable version assessment is available. | Verify applicability. |
| Payroll D · exposure unknown · stale | Its last assessment is older than the source limit. | Refresh evidence before claiming current impact. |
| An unlinked public service and a build | Farpoint sees the product at a shared proxy. A separate SBOM describes an unreconciled release. | Show both leads separately. Neither adds a machine to the count. |

The report says **two assessed affected, one candidate, one stale system, two unlinked observations**. Show source scope and missing coverage alongside the numbers. If Payroll A also appears in ExampleRMM, it still counts once after identity is established. Adding Payroll B to the report does not send a duplicate warning.

## How the Farpoint proposal changes

Keep the [Farpoint proposal](FARPOINT_PROPOSAL.md) as the specification for direct Farpoint observations and the agreed alert behaviour. If this proposal is adopted, use the following changes wherever the two overlap. There is no deployed inventory configuration to migrate.

| Original design | Unified design |
|---|---|
| [One inventory path](FARPOINT_PROPOSAL.md#settings) | Named, independently optional inputs. A Farpoint-only installation can still point directly at `assets.json`. |
| [One technology map](FARPOINT_PROPOSAL.md#the-map) | Keep exact Farpoint names. Add exact identities specific to each input format. Overrides and blocks apply to one mapping at a time. |
| [Admission](FARPOINT_PROPOSAL.md#admission) | Keep direct, fresh, dated Farpoint observations including address-only endpoints. Exclude archived copies. Define equally explicit evidence requirements for each additional source. |
| [Memory](FARPOINT_PROPOSAL.md#memory) and [review](FARPOINT_PROPOSAL.md#reviewing-older-sightings) | Remember the input, identity and latest admitted observation. Track review dates independently per input and scope. A fresh ExampleRMM export cannot advance Farpoint's review clock. |
| [Product selection](FARPOINT_PROPOSAL.md#selection) and [rejudging](FARPOINT_PROPOSAL.md#when-products-are-added) | Keep the union with manual choices, dependency expansion, one judged selection, normal rules and one durable delivery checkpoint across all inputs. |
| [Only technology names and dates retained](FARPOINT_PROPOSAL.md#limits) | Keep alert state small. Allow a separate, local, restricted inventory view to hold the asset and service evidence needed for impact reporting. |
| [Deferred exposure and host detail](FARPOINT_PROPOSAL.md#not-in-the-first-version) | Add exposure to the local report. Keep names, addresses and deployment details out of notifications. Defer changes to alert urgency until separately tested. |
| No import job | Preserve direct Farpoint use. Allow an offline preparation step for large or multi-file exports. It writes replaceable data files and never writes Setpoint alert state. |

The three [confirmed policy decisions](FARPOINT_PROPOSAL.md#confirmed-policy-decisions) stand. Start monitoring eligible products automatically once an input is enabled, retain older watches for review, and apply ordinary rules to previously collected advisories on expansion.

## Evidence from each source

Each input has a stable local name and a declared scope, such as one tenant, organisation, subscription or application. Treat separate scopes as separate inputs. A source reports observations. Mapping and policy are applied locally.

| Source and initial input | What it contributes | What it cannot establish alone |
|---|---|---|
| **Microsoft Defender** · separate [software inventory and vulnerability assessment exports](https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-methods-properties) | Preserve device ID, vendor, software name, version and assessment time where available. Use the [device/software/version/CVE association](https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities) directly. Keep software inventory useful even if assessment export is unavailable. | A device missing from the export is not proof of remediation. An assessment for one version does not transfer to another. |
| **ExampleRMM** · software inventory report or existing device export | Publisher, software name, version and which devices reported it. Prefer stable device IDs when supplied. A report with names alone provides candidates pending reconciliation. | A display name is insufficient for an automatic cross-source join. A product match does not establish a CVE. |
| **Azure** · existing [Resource Graph exports](https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/work-with-data) and deployment records | Resource ID, subscription, resource type, explicit runtime or image facts, deployment links and approved environment or criticality tags. Preserve query scope and any truncation. | A VM resource does not enumerate its guest software. A public IP, listener or routing configuration alone does not prove which application is reachable. |
| **Farpoint** · local `assets.json` | Read direct `fingerprints[].tech[].name` and the row's `last_seen`. For the local impact view also retain the service reference, protocol, port and observed version when present. | A public observation describes a service at that time. It cannot identify every backend, prove current vulnerability or establish that an unseen system is internal. Ignore archived technology lists, cached CVE matches and credential data. |
| **Manual inventory and SBOMs** · simple CSV, [CycloneDX JSON](https://cyclonedx.org/docs/1.6/json/) or [SPDX 2.3 JSON](https://spdx.github.io/spdx-spec/v2.3.1/package-information/) | Accept first-party and third-party components, versions, package URLs (PURLs), dependency relationships and release identifiers where present. Preserve the document date and the separate deployment evidence. | A build may never have shipped. An unbound SBOM remains searchable as a build. It cannot add deployed hosts or automatically subscribe the user to every development dependency. |

Check the export format, permissions and actual field coverage with sanitised examples before promising a connector. These are proposed input contracts. Access to specific tenants, product editions and export options has not been verified.

### Manual input should be easy

A spreadsheet saved as CSV is enough to start. This example uses fictional values.

```csv
asset_id,product,vendor,version,observed_at,exposure,release_id
app-01,Example Payroll,Example Co,4.2,2026-12-10T12:00:00Z,internal,payroll-4.2
app-02,Example Payroll,Example Co,,2026-12-10T12:00:00Z,unknown,
```

Require a product and observation time for automatic selection, plus whatever fields the exact mapping requires. A missing asset ID permits a product watch only. Blank exposure means unknown. A user can also keep a product in the existing run list without managing an inventory file.

For a manual SBOM, associate its document ID or digest with a specific application release. Bind that release to a deployment with an observation date. A current deployment of an unchanged, older build can establish present use even when the SBOM was created months earlier. Only components within the declared deployed scope qualify for automatic monitoring. Leave test-only or ambiguous components visible for review. Preserve package coordinates without requiring them for product monitoring.

## One local model

Keep the smallest set of records that can explain the answer. The logical records below need no general-purpose asset management platform.

| Record | Minimum information |
|---|---|
| Snapshot | Input, scope, export ID, observation or as-of time, received time, completeness, rejected counts and reason for any gap |
| Subject | Source-scoped ID and kind, such as device, deployment, resource, service or build. A local display label is optional. |
| Observation | Subject if known, source identity for the software, optional version and package ID, observation time and provenance |
| Assessment | Source, issue ID, subject, assessed software and version, verdict and time |
| Link | Two scoped IDs, relationship, evidence, effective time and end or review date. Examples include same device, runs release and serves application. |

**Identity rules**

- Namespace identifiers by input and scope. Use exact, stable references or an operator-approved mapping to link records. A shared immutable identifier can join matching entity types. A resource recreated under the same name needs new evidence.
- Keep a deployment, its host, its image and its public service distinct. A relationship does not merge them. A hostname, IP address, display name or similar spelling may suggest a link for review, never establish it alone.
- Count distinct identified systems once per issue. Show the affected components underneath. Keep unresolved duplicates and unbound builds outside the reconciled total and report them. If separate device and deployment counts are useful, label them separately and never sum them.
- Preserve conflicting assessments with their sources. Scope any negative assessment to the same issue, subject and version. Flag an unresolved conflict for verification. It must never silently cancel a positive report or a product warning.

## Import and storage

```text
Existing local exports and manual files
       │
       ├── per-input product identities and dates ──┐
       │                                           ├─► selected products ─► Setpoint judge ─► alerts
       │                    user list and map ──────┘
       │
       └── subject, release and assessment evidence ─► local impact report
                                                        ▲
                                         selected issue and known aliases
```

Use the same reader and validation logic for both views. For a small direct file, read only the fields the requested view needs. For large exports, prepare a local SQLite snapshot per input outside the alert cycle. Store a compact table of distinct observed identities and their latest eligible dates alongside the detailed rows. Setpoint reads that table without waiting for a full import. It applies the current mapping itself, so an edited map does not require a fresh export. The snapshot is a replaceable input, never a second alert queue.

An optional preparation tool validates the files locally, compares them with the previous generation for the same input, writes a new generation and publishes it atomically. A failed refresh leaves the previous generation readable and records the failed attempt separately. The alert loop never starts an export or contacts Defender, ExampleRMM or Azure. SQLite requires no running database service. Small direct inputs and prepared snapshots must produce the same selection from equivalent evidence.

Accept a snapshot as complete only if the exporter identifies the scope, as-of time and successful completion of every expected page or file, and validation finds no rejected rows. Treat an ordinary spreadsheet or undocumented export as partial by default. For direct Farpoint reads, an unavailable file leaves the watch memory intact and the detailed service view unavailable. The watch memory cannot reconstruct service details.

### Example settings

This is an illustrative replacement for the proposed single-path setting. Paths resolve relative to the settings file. Ages are examples chosen per input, not policy embedded in code.

```json
{
  "inventory": {
    "inputs": {
      "perimeter": {"kind": "farpoint", "path": "../../farpoint/out/assets.json", "max_age_days": 30, "review_after_days": 90},
      "endpoint_software": {"kind": "snapshot", "path": "private/defender-software.db", "max_age_days": 7},
      "endpoint_assessments": {"kind": "snapshot", "path": "private/defender-assessments.db", "max_age_days": 7},
      "managed_devices": {"kind": "snapshot", "path": "private/device-manager.db", "max_age_days": 14},
      "cloud": {"kind": "snapshot", "path": "private/azure.db", "max_age_days": 7},
      "releases": {"kind": "snapshot", "path": "private/deployments.db", "max_age_days": 30}
    },
    "impact_order": ["exposure", "criticality"],
    "exposure_order": ["external", "unknown", "internal"],
    "criticality_order": ["critical", "high", "normal", "unknown"]
  }
}
```

A configured input enables it. Omitting the entire block preserves today's behaviour. The snapshot declares its source format and scope. Reject an unexpected change of scope under an existing input name and report it. Explicitly removing an input withdraws its contribution. A missing file does not. Rename or retire a source deliberately. Show the projected selection change in `--check`.

The three ordering lists are optional. The example shows the proposed defaults. Accept each sort field and exposure state exactly once. Criticality labels are user-defined, with an explicit place for unknown values. Only use approved asset metadata or manual entries for criticality. A missing or unrecognised value sorts as unknown.

### Mapping and selection

Use one shipped mapping file and per-input user overrides. Key the map by source format and exact identity. For Farpoint use the technology name. For installed software prefer the publisher and product pair. For packages use the ecosystem, namespace and package name, preserving version and qualifiers separately. A recognised cloud resource type can map only where it uniquely identifies a monitored product. No automatic fuzzy matching or catalog generation.

Each identity selects at most one catalog product. Let the user remap it or set its target to `null` to block it. A block changes monitoring for that input alone. It does not erase impact evidence. A user mapping to an unknown target fails validation. Report ambiguous and unmapped identities locally. Keep them available for impact queries, including a Defender CVE assessment without a catalog match.

A fresh exact match from installed software, a known deployment or a direct public sighting can admit a product. The assessment export can also supply a positive, dated observation of installed software when it identifies the assessed installation. It cannot by itself publish an advisory or bypass the user's rules. Adding Defender findings as an independent alert source is a separate rule and replay decision.

Before choosing publication readers, combine all admitted identities with the user's run list, honour disabled products and then expand dependencies once. An entry already watched through another source gains an explanation, never a second subscription. With `run: "*"`, inventory still adds impact evidence.

## What changes over time

**Remember watches independently of current impact.** Keep the latest admitted time per input, scope and mapped identity in Setpoint state. Removal from a snapshot, staleness or an outage never removes a watch. A deliberate block or mapping removal forgets that admission. Unblocking requires fresh evidence. Remapping a remembered identity moves its contribution to the new target. No source can remove another source's watch.

**Keep independent clocks.** Admission uses the row's observation time, or a trustworthy snapshot as-of time for an explicitly current full export. File modification, import and copy times cannot refresh evidence. Reject future or invalid times for admission. An undated row may be shown as unverified. Freshness is checked against the evaluation clock. Distinguish stale source, stale subject and unknown coverage.

For review, compare a product's last admitted sighting with the newest valid observation in the same scope. Keep the original strict greater-than boundary and default `review_after_days` to `max_age_days`. An input that stops advancing gets a health warning. It cannot make another input's products overdue. Show overdue contributions by input, and list a product for review only when all its inventory contributions are due and no manual selection or manual dependency covers it. Unknown review status remains visible.

**Use stricter rules for current impact.** A complete, newer snapshot can retire absent rows only for the same source, scope and record type. A full software export cannot clear CVE assessments. An assessment disappearing means the source no longer reports it. Only explicit evidence establishes a fix. Farpoint's cumulative rows and manual fragments never imply complete coverage.

| Refresh event | Effect |
|---|---|
| Missing file, failed export or permission loss | Retain prior observations with their original times, mark coverage incomplete and report the problem at the existing bounded rate. |
| Malformed rows, truncated pages, partial scope or unknown completeness | Accept valid positive evidence. Carry forward omitted records as unverified, never as fresh. Do not infer removal. |
| Duplicate or older export | Ignore duplicate generations. Never rewind an observation, reopen a retired row from an older generation or let older data clear newer evidence. |
| Empty input | Require explicit verified complete scope before retiring any rows. Otherwise flag unknown coverage. No new admissions from an empty input. |
| Changed version, expired deployment link or conflicting data | Move the old conclusion out of current assessed totals. Preserve its explanation and show what needs verification. |

## Alerting and impact are separate decisions

Use the [existing judge](../src/setpoint.py#L2452) for warnings. The [evidence store](../src/evidence_store.py#L90) currently revisits issues touched in the run. Implement the Farpoint proposal's expansion pass first, including manual edits. Compare the effective set with the last judged set even when no reader is due. Evaluate stored evidence for added products under its original dates, including uncertain matches. Commit selection, remembered observations and queued decisions together. Preserve the [issue and urgency history](../src/delivery_queue.py#L8), per-channel retries and send, remember, log order. Initial startup policy applies only at actual startup.

Changing only asset count, exposure or an assessment updates the impact view. In the first release these changes do not page anyone. A newly affected system on an already watched product is therefore visible in the report without a new alert. If later rules use inventory to escalate, rejudge affected issues on material evidence changes even when the selected products stay fixed. Reuse the same condition language, engine, explanations and replay. Add dated inventory inputs to replay before enabling that behaviour.

### Local impact and priority

Propose a read-only `--impact ISSUE` report using the stored issue, its established aliases and the latest available inventory. A supplied CVE can also find direct assessments before a Setpoint advisory exists. Handle an unnumbered advisory through its existing identity. Do not invent aliases or transfer one component's verdict to an entire product family.

1. Show **assessed affected** where a current source ties that issue to the matching deployment or device and software version. Name the source. A product match, a PURL or an installed version by itself is insufficient.
2. Show **candidates** where product evidence warrants checking. Include unverified versions, missing assessments and conflicts with reasons. Show **stale or unchecked** and **unlinked** evidence separately. Distinguish explicit negative assessments from silence.
3. Within each group, sort by exposure, then user-assigned criticality and a stable local identifier. Default to internet exposed, unknown, internal. Allow an editable ordering in data, including criticality first. For example, an operator can put a critical internal service ahead of an ordinary public service. Preserve every group regardless of order.
4. Derive exposure from current, scoped evidence. Direct observations apply to the observed service. A trusted link must identify the same deployment before carrying that label across. Require affirmative evidence for internal-only status. Flag contradictory claims for review and keep any credible public sighting prominent. Show evidence, dates and the reason for priority.

[Installed versions](VERSIONS.md) describes the supported comparison of a manual version list with published ranges. It only holds an alert back on positive proof. Do not extend it into a weighted risk engine. Prefer existing assessments for individual systems. An external matching tool can later supply scoped results under the same evidence contract. An empty report must say what was checked, which sources failed and what is unknown. Never imply all systems are safe.

### Operation and privacy

- `--check` previews additions, blocks, missing mappings, retained watches and reasons per input. `--explain` shows the relevant selection and alert rule. `--dry-run` projects without saving. `--health` reports the last applied generation, age, completeness, failures and review counts per input. Preserve the daily still-running message even if inventory reporting fails.
- Keep raw exports and local snapshots outside version control with restricted access and a defined retention period. Keep only required fields. Use local opaque references in alert state. Never copy device identifiers, hostnames, IP addresses, raw SBOMs or deployment links into outbound requests, notifications or general logs. Never open Farpoint's credential export. Product warnings retain their existing content.
- Exports stay local. No package-by-package external lookups. Report incomplete preparation separately from failed reading. Record the snapshot generation used for an explanation. A current impact lookup is not historical evidence of what was known when an alert fired.

## Delivery plan and acceptance tests

| Stage | Deliverable | Offline acceptance test |
|---|---|---|
| 1. Selection | Implement selection expansion and one named Farpoint input under the unified contract. | Swap products without changing the count. A stored qualifying issue alerts on a quiet cycle. Repeated reads, a restart and simultaneous reader evidence do not duplicate a queued decision. |
| 2. Internal evidence | Add Defender inventory and assessments, simple CSV and the local impact view. | One assessment arrives before an advisory. It remains queryable. The warning proceeds during an inventory outage. A product stays watched after its last device becomes stale. |
| 3. Reconciliation | Add ExampleRMM and Azure, explicit identity and deployment links, and configurable report order. | Two reports of one device count once. Reused names and a shared public proxy remain unlinked. A truncated Azure export cannot clear another source's records. Criticality-first changes order without changing the alert. |
| 4. SBOMs | Add CycloneDX and SPDX readers for manual release inventories. | A build on two hosts counts twice, regardless of how many packages match. An unbound build counts zero hosts. An old SBOM linked to a current deployment retains its original creation time. |
| 5. Evaluation | Measure selection, affected-system accuracy, unknown coverage and alert behaviour independently. | Test conflicts, stable identity, missing dates, exact review boundaries, stale scopes, snapshot rollback and privacy with synthetic fixtures and a controlled clock. Verify equivalent direct and prepared inputs, and check that an import in progress cannot delay the watcher. |

Use failing tests first. Update settings schemas, help, layout and guides with each supported feature. Run the offline suite and local configuration checks. Compare the existing [fixed backtests](BACKTESTING.md#check-fixed-samples) at the same selection to detect alert regressions. Separately replay dated synthetic inventory changes. Fixed-selection backtests cannot validate scope changes, deployment counts or historical exposure.

**First milestone for evaluating value** — Given a single advisory, identify the devices Defender already associates with it, the additional candidates known to ExampleRMM or manual inventory, and which have credible public exposure. Show gaps without delaying a warning. Measure how many cases still need package matching before adding another dependency.
