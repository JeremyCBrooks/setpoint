# Configure sources

[Service setup](../README.md) · [Source schema](../src/schema/source.schema.json) · [Reader examples](../config/sources) · [Evaluate coverage](BACKTESTING.md#compare-publications)

Run commands from the project root. Sources collect evidence. [Rules](../config/rules.json)
decide whether that evidence warrants an alert.

## Select a feed

The supplied [settings](../config/stack.json) combine inline `sources` with JSON files in
`sources_dir`. With `include_default_sources` set to false, only named readers participate.
Use `uv run src/setpoint.py --check` to see the selection for your stack.
Setpoint reserves `cve_org` for enrichment and `Farpoint inventory` for local inventory
diagnostics. A reader named `inventory` has its own failure notices and history.

- `enabled` defaults to true. Set it to false to stop collection and exclude the reader's
  evidence from decisions. Existing delivery queues and recorded priorities are preserved.
- `for_products` restricts collection to stacks with at least one listed product, including
  components selected through `includes`. Omit it for a general feed. A project-specific
  request can reveal interest in that project. Never put inventory or secrets in a URL.
- Set `poll_minutes` in the source file or the settings map, once per reader. A reader
  without an interval runs every cycle. Respect publisher limits.

## Add a publisher

Start with a disabled file such as `config/sources/example_lab.json`. Replace the example
`url` before testing. The filename stem supplies the reader name unless you set `name`.
Keep it unique and stable because schedules, evidence and history use it.

```json
{
  "$schema": "../../src/schema/source.schema.json",
  "type": "rss",
  "category": "research",
  "enabled": false,
  "url": "https://publisher.example/research/feed/",
  "poll_minutes": 30,
  "issue_links": true,
  "cve_scope": "headline",
  "products_from": "cert_eu",
  "signals": {"fix_announced": "security update available"}
}
```

1. Run `uv run src/setpoint.py --check`. This validates disabled definitions too.
2. For publication feeds, [compare candidates](BACKTESTING.md#compare-publications).
   For structured readers, enable the candidate in a separate test configuration.
3. Set `enabled` to true, check that the reader appears in `--check`, and run
   `uv run src/setpoint.py --dry-run`. Inspect incomplete reads and sample decisions.
   A running watcher picks up changes on its next cycle.

## Choose a reader

Choose `type` for the format. Rules can test a publication's `category` as `advisory_category`.

| Type | How it reads evidence | Example |
|---|---|---|
| `rss` | RSS or Atom. Use `rss_fields` for custom tags. | [Node.js](../config/sources/node_releases.json) |
| `html` | Static HTML with `selectors` for each item, title, link and date. JavaScript does not run. | [NCC Group](../config/sources/ncc_group.json) |
| `json` | `items_path` locates the array. Use an empty string for a root array and `json_fields` for dotted field paths. | [Palo Alto Networks](../config/sources/pan_bulletins.json) |
| `text` | A multiline `record_pattern` captures `title`, `date` and `ids` for one CVE per record. Optional captures include `severity`, `score` and `description`. | [JFrog](../config/sources/jfrog_bulletins.json) |
| `github_advisories` | Repository advisories use configured `vendor` and `product` labels. Set `max_pages` to follow more pages in update order. Check package scope when add-ons share a repository. | [Astro](../config/sources/astro_advisories.json) |
| `csaf` | A CSV, RSS or HTML index points to documents with product-specific assessments. | [Cisco](../config/sources/cisco_csaf.json) |
| `cve_changes` | Reads changed CVE records, including affected products, ratings and optional SSVC assessments. | [CVE publications](../config/sources/cve_publications.json) |
| `epss_csv` | Joins the daily probability file locally to known and newly collected CVE IDs. | [EPSS](../config/sources/first_epss.json) |
| `kev_backup` | Reads a token-authenticated manifest and verifies `download_host` and SHA-256. Set the variable named by `token_env`. | [VulnCheck](../config/sources/vulncheck_kev.json) |
| `cisa`, `catalog`, `euvd`, `cvrf` | Direct KEV listings, aggregated exploitation catalogs, EU database updates and security update indexes. | [Inline definitions](../config/stack.json) |

### Extract publication details

Use `title_pattern` to select relevant titles before reading articles. `archive_urls` adds
listing pages. Use `article_selector` to extract the part of each article that carries evidence.

| Format | Settings |
|---|---|
| HTML | `td[label=Published]` matches a cell by attribute. For an undated listing, use `date_from_article` with `article_selector` and `date_pattern`. In a sitemap, map `loc` to title and link. A listing date can skip old items, but the article supplies the evidence date. |
| JSON | Resolve relative links with `link_base`. Use `section_suffix` to join a named fragment to its description. Map `json_fields.ids` to a dedicated ID field. |
| RSS | `https_links` upgrades same-host HTTP permalinks. `article_trailing_slash` adds a slash before fetching details. `article_id_pattern` captures `id` and optionally `year` from a title. Use these with `article_selector` and a same-origin `link_template` containing `{id}` and optionally `{year}`. |

For explicit IDs use `selectors.ids` in HTML. In RSS, `rss_id_link_pattern` matches whole
HTTPS links in the description without fetching them. Alternatively, `article_ids_pattern`
must match one section of the selected article and capture `ids`. For repeated issues,
`issue_pattern` replaces `cve_scope` and captures `id` and optionally `severity` per section.

For a single issue, use `selectors.severity` or `json_fields.severity` for a rating label.
Use `selectors.score` or `json_fields.score` with a single-capture `score_pattern` for a
numeric score. `first_update_date_in_text` reads dated changes from the body.

### Configure structured readers

See the [settings schema](../src/schema/stack.schema.json) for defaults. Where supported,
`all_history` requests older listings and `pause_seconds` spaces out requests. Use `{id}`
in `record_url` for public record links and in both enrichment URL templates.

- **Catalogs and CVRF.** `replay_from_recorded` delays catalog evidence until its recording
  date in replay. `exploitation_source` names the origin of an exploitation claim.
  `revision_pattern` identifies the CVRF revision reporting exploitation.
  A CVRF advisory keeps its own number. If its title names exactly one CVE, its products are
  also listed under that CVE without a rating or exploitation claim, so the same flaw can alert
  under both numbers.
- **EUVD.** `local_record_url` links records without a CVE. When exactly one CVE is present,
  `alias_pattern` can accept trusted IDs and `reference_pattern` can associate a single
  matching advisory permalink.
- **CVE changes.** `initial_hours` sets the initial window and repair horizon. `record_base`
  locates individual records and `max_records` caps individual reads per poll. When a
  backlog exists, the reader alternates between older retries and fresh revisions,
  starting with a retry. Either queue can use the remaining budget when the other
  runs out. If a scheduled reader hits the cap with all reads successful and work
  still queued, `--watch` wakes again after one minute or at the next scheduled cycle,
  whichever comes first. Individual reads still respect `pause_seconds`. A failed
  download or incomplete log leaves retries on the normal schedule with backoff
  when progress stalls. Above `bulk_after` changes per day, `archive_template` uses
  `{date}` and `{hour}` to fetch ZIPs
  for up to `max_pages` days. The reader tries the current UTC hour, falling back to
  the previous hour if publication is pending. Midnight resets the daily delta.
  Changes missing from the last ZIP of the day stay queued for individual reads.
  While draining a backlog, the reader skips hourly ZIPs already processed.
  `archive_redirect` allows one download host. Pair `ssvc_provider`
  with `exploitation_source` to read a provider's SSVC assessment. Only active exploitation
  counts as exploited.
- **CSAF.** Set `index_format` to `csv`, `rss` or `html`. CSV uses relative paths.
  For RSS and HTML, capture `id` in `document_pattern` and insert it into `document_template`. HTML also needs a `date`
  capture. `lowercase_id` normalizes the identifier. `score_by_name` permits ratings
  matched by exact product name. If the vendor's final product table contradicts the
  structured status, use `disputed_products` to set aside reviewed claims. Each entry
  specifies the exact HTTPS `document` URL, its `updated` release timestamp and the
  affected `products` to exclude by exact name. Record the evidence in `reason`.
  This applies to saved observations as well as new ones. Other products, other
  documents and revisions with a different timestamp remain eligible. Setpoint
  does not infer exclusions from free text.

## Keep evidence specific

**Identity.** Choose `cve_scope` to control where a reader looks for identifiers.

| Scope | Evidence used |
|---|---|
| `document` | All references, including the body. This is the default. |
| `headline` | Title and primary URL. Useful when the body cites unrelated issues. |
| `primary` | Prefer headline or permalink IDs, then use the summary and dated changes when available, otherwise the document. |
| `sentence` | Individual body sentences naming one distinct CVE. See [Unit 42](../config/sources/unit42.json). |
| `explicit` | Designated JSON fields, HTML selectors, RSS links or an article section. |

Use `id_pattern` to extract a publisher ID from a GUID, ID or link. Set `citation_hosts`
for alternate domains verified to belong to the publisher when comparing citations.
Enable `issue_links` only for stable, issue-specific HTTPS links. An unambiguous association
can carry an unnumbered bulletin's delivery history to a CVE. Several CVEs on one page stay
separate. A deleted bulletin can remain in saved evidence after it leaves the feed.

For a trusted publisher whose summaries omit CVEs, set `article_cve_fallback` to
`true` and point `article_selector` at the advisory body. Use a dated listing,
`primary` or `document` scope and either `issue_links` or `id_pattern`. Setpoint
only reads details for in-window bulletins with a fallback identity and no CVE.
The usual same-origin checks and `max_articles` budget apply. A single distinct
CVE in that region links the bulletin to the issue and its existing alert history.
The listing still supplies the product, score and other evidence. No CVE or several
distinct CVEs leave the bulletin separate. A failed read also keeps the bulletin
and reports incomplete collection. Choose a narrow region that excludes related
stories and other incidental references. CERT-EU uses this mode.

**Products.** Set `match_description` to include body text in product matching. Use `products`
for local mappings or `products_from` to reuse another reader's direct mapping. You can extend a shared mapping locally. Chained references are invalid.
Use `includes` for components always present. For version-dependent components, prefer
explicit evidence from the parent project's notices.

**Affected versions.** `cve_changes`, `github_advisories` and `csaf` readers keep the published ranges for
[installed version checks](VERSIONS.md). The names `cve_org_versions` and `nvd_versions` are reserved for lookups.

**Ratings and signals.** Keep a rating with its assessed product and issue. A multi-CVE
headline alone cannot assign a score to every CVE. Rules can test `assessment_source`,
`assessment_description` and the CVSS v3 ratings `confidentiality_impact`, `integrity_impact`
and `availability_impact` from the same assessment. `reported_packages` qualifies package
names as `source:package`. Use `signals` to expose named patterns
as `advisory_signals`. A phrase match alone does not confirm exploitation.

## Reduce repeated downloads

Every read asks for gzip transfer. A run reuses one connection per host, except through a proxy.

Set `http_cache_path` in the [settings](../config/stack.json) to a folder to avoid
downloading unchanged responses. Relative paths start beside the settings file.
`--check` rejects blank paths, embedded null characters and Windows-reserved names
on Windows. It does not test write access. An alerting run stores each response that carries an
`ETag` or a usable `Last-Modified` date and sends `If-None-Match` or `If-Modified-Since` on the
next read. When the source answers that nothing changed, the reader receives the stored copy
and evaluates it as usual.

- A copy is used for at most a day. After that the response is downloaded in full, so a source
  that wrongly reports no change is corrected within a day.
- Only quoted entity tags, including weak tags, can revalidate a copy. A bare wildcard
  cannot identify a version. Invalid cached validators trigger a full download.
- `Last-Modified` counts only when it is at least a minute older than the response.
- `Cache-Control: no-store` prevents storage and removes any existing copy, including
  when the source returns an unchanged response.
- Requests with a token, the daily score archive and the catalog backup are never stored.
  The change log behind `cve_changes` is read as a stream and always downloaded.
- `--dry-run` and `--explain` store nothing and always download in full.
- The folder is trimmed to 256 MiB when a run ends. It holds public responses only, under
  names that do not reveal the address. Deleting it costs one full download per source.

## Diagnose missing data

- Check the final HTTPS URL. Publication readers accept up to 8 MiB per response on the
  standard port and refuse redirects. JSON pagination and article reads stay on the same origin.
- Use `date_pattern` to isolate one date, `date_format` for custom formats and `date_zones`
  for named offsets. Unzoned dates assume UTC. Dates over 24 hours ahead are reported.
- Use `article_selector` only when listing evidence is insufficient. The `max_articles` limit
  defaults to five articles per source per run. Live polls save progress across restarts. One-off reports
  do not advance it. Bound pagination with `max_pages`.
- Set `min_records` and `max_age_days` only where publication volume or cadence supports
  those expectations. Partial reads retain usable records and report the gap.
- A page without items is a failure. For a publisher that starts an empty list every January, set
  `empty_list` with the last day it may be empty (`until`) and text that proves it is the right
  page (`contains`). Any text matching `id_pattern` still makes it a failure.
- The first run and daily reconciliation request full listings where supported. A rolling
  feed can lose history during an outage. The [CVE reader](../config/sources/cve_publications.json)
  queues known pending records, but reconciliation cannot reconstruct missing change batches.
