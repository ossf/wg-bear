# Inherited supply chain risk: integration pilot

An initial, self-contained contribution for the
[BEAR mentorship project](https://mentorship.linuxfoundation.org/programs/fa3d8ae0-1ee1-4589-9d9e-00a9b3edd61a).
This directory is proposed for review; it does not establish an official research
methodology or assume that this working-group repository will host the final project.

The pilot connects versioned package graphs, independently scanned distribution
metadata, repository security practices and public vulnerability matches. The
three-project convenience sample validates integration across PyPI and npm. It
cannot establish how common inherited risk is across either ecosystem.

## What runs

1. Collect a resolved dependency graph for each pinned release from deps.dev.
   Preserve graph errors and compute shortest observed dependency depths.
2. Retrieve explicit package-to-source associations. Retain their provenance;
   conflicting repositories stay ambiguous. Registry metadata is not automatically
   proof of release provenance.
3. Download a wheel or npm archive for each returned package version and verify
   its registry digest. Extract only the wheel's `METADATA` or npm `package.json`.
   Do not install packages, run lifecycle scripts or build source distributions.
4. Generate native Syft JSON and CycloneDX SBOMs from those authentic metadata
   files. Record which graph identities were actually observed, normalizing npm
   package-name casing when comparing Syft pURLs (e.g. `JSONStream` vs
   `jsonstream`) while leaving other ecosystems unchanged. Preserve registry
   version aliases, such as a registry answering `3.20.0` with version `3.20`.
5. Retrieve available OpenSSF Scorecard results and query OSV for exact versioned
   package URLs. Preserve the request, response bytes, timestamps and SHA-256
   digests. Malformed or empty dependency graph responses are recorded with
   `status: "invalid"` and diagnostic errors so one unusable root does not abort
   collection for other roots. When an initial lowercase GitHub Scorecard lookup
   succeeds or returns HTTP 404, query `deps.dev` `GetProject` for
   `scorecard.repository.name`; if it resolves to the same GitHub repository
   with different casing, query the Scorecard API at that canonical path while
   preserving both lookup outcomes as evidence (never substituting the older
   embedded `GetProject` score). Canonical responses are selected only after
   validating response structure and repository identity: recovering from HTTP
   404 when valid, or superseding an `ok` lowercase lookup only when both
   responses have parseable `date` values and the canonical result is strictly
   newer. Because freshness comparison relies on reported `date` metadata, a
   canonical lookup with a missing/unparseable date or an equal date does not
   supersede the initial result. OSV batch responses are validated per entry when
   the returned result count matches the batch size so paginated, errored, or
   malformed items stay `unknown` without discarding valid sibling results (whole
   batches are still marked `unknown` on transport errors or length mismatches;
   paginated OSV entries are not automatically fetched across pages). A run
   reuses its saved responses; a new collection uses a new directory.
6. Analyse check scores, inherited signals, shared package versions, threshold
   sensitivity and optional dependency-depth limits.
7. Ingest a labelled, derived CycloneDX view into GUAC. Link the same snapshot's
   packages, repositories, Scorecards and positive OSV matches. Verify that GUAC
   returns the expected package versions and actual dependency edges.

The original Syft SBOM, deps.dev graph, and derived `joined.cdx.json` remain
separate. Dependency edges in the joined view come from deps.dev. None of these
outputs is claimed to be a complete installed-runtime SBOM.

## Requirements

- Python 3.11 or newer; no third-party Python packages.
- [Syft](https://github.com/anchore/syft), tested with **v1.57.2**.
- For graph ingestion, `guacone` and `guacgql` from
  [GUAC](https://github.com/guacsec/guac), tested with **v1.1.0**.
- Network access to deps.dev, api.securityscorecards.dev, api.osv.dev, PyPI,
  files.pythonhosted.org and registry.npmjs.org during collection.

Obtain binaries from the projects' releases and verify their published checksums.
No GitHub API token, BigQuery credentials, package installation, or paid service
is required by the collector. Binary installation is intentionally separate.

## Run from the repository root

```sh
python3 -m unittest discover -s research/inherited-risk -p 'test_*.py' -v

python3 research/inherited-risk/pilot.py collect \
  --sample research/inherited-risk/sample.json \
  --output research/inherited-risk/artifacts/my-run \
  --syft /path/to/syft

python3 research/inherited-risk/pilot.py analyze \
  --run research/inherited-risk/artifacts/my-run --good 7 --low 5

# Compare direct dependencies with the full observed graph.
python3 research/inherited-risk/pilot.py analyze \
  --run research/inherited-risk/artifacts/my-run --max-depth 1
```

Analysis is offline and overwrites `analysis.json` and `report.txt` in the selected
run. Collection refuses to overwrite an existing `dataset.json`. A failed
collection can resume using already saved HTTP responses; use a new run directory
to request fresh upstream evidence.

`example/dataset.json` is a portable snapshot of the live integration run. It
retains the evidence URLs, hashes, collection times, graph edges, check values,
mapping provenance and query outcomes needed to replay the analysis. Full HTTP
response bodies and distribution archives remain in the collecting user's
ignored `artifacts/` directory rather than being bundled in the repository.

```sh
# Copy first if you want to preserve the checked-in example reports.
python3 research/inherited-risk/pilot.py analyze \
  --run research/inherited-risk/example

# Export another run into a portable, analysis-replayable snapshot.
python3 research/inherited-risk/pilot.py export \
  --run research/inherited-risk/artifacts/my-run \
  --output /tmp/bear-example
```

## GUAC

Start a fresh disposable backend in one terminal, then ingest in another:

```sh
guacgql --gql-backend keyvalue --gql-listen-port 18787

python3 research/inherited-risk/guac.py \
  --run research/inherited-risk/artifacts/my-run \
  --endpoint http://127.0.0.1:18787/query \
  --guacone /path/to/guacone
```

The demo backend is in memory. Use a disposable local development environment and
stop it after the test. GUAC's server flag selects a port, not a loopback binding.
The client uses no automatic external enrichment: that would change the saved
evidence. Repository-level source associations do not assert that a package was
built from the particular commit scanned by Scorecard. That inspected commit
remains recorded in the raw Scorecard response and portable dataset.

GUAC v1.1.0's keyvalue `HasSourceAt` helper dereferences `packageInput` when an
ID-only package argument is used. The client supplies full package inputs to
avoid that integration error, canonicalizing both scoped npm namespaces and
package names (matching `pilot.py` while keeping versions and non-npm
ecosystems intact). `joined_sbom()` normalizes npm pURL casing when matching `syft.cdx.json`
components so `hashes` and original `bear:syft-purl` values are preserved, while
treating duplicate components with conflicting hashes (exact-pURL or mixed-case)
as ambiguous rather than selecting an arbitrary digest, and omitting edges for
conflicting duplicate project roots (`bear:conflicting-project-roots`). Scorecard
ingestion skips missing, `null`, or malformed checks (accepting integer scores
in `-1..10`, where `-1` represents undetermined) without inventing check data,
requires a valid upstream Scorecard scan `date` conforming to GUAC `Time!`
RFC3339 (expanding `YYYY-MM-DD` to `T00:00:00Z`, preserving explicit offsets and
fractional seconds, rejecting naive/non-RFC3339 dates, and never substituting
HTTP `collected_at`), and records `candidate_scorecards`, `expected_scorecards`,
`skipped_scorecards`, and `conflicting_project_roots` alongside
`missing_or_invalid_scorecard_scan_date` entries in `guac/verification.json`. Note
that GUAC ingestion checks on this branch run offline against mocked GraphQL and
`guacone` interfaces rather than a live GUAC v1.1.0 instance. Requests, responses,
ingestion logs and a final verification summary are written beneath the run's
`guac/` directory.

## Questions and interpretation

| Project question | Pilot output | Interpretation |
| --- | --- | --- |
| Which checks show gaps across ecosystems? | `checks_by_root_ecosystem` | Counts assessed repositories, zero scores and scores below ten. Negative, missing, `null`, or malformed checks are skipped safely without counting as passing or evaluated controls. A non-maximal score is not automatically a failed security control. |
| Do well-scored roots inherit signals? | Per-root counts and `threshold_sensitivity` | Root thresholds 6/7/8 and dependency thresholds 3/5 are illustrative definitions. `partial_graph_roots` and `unavailable_graph_roots` stay explicit outside `eligible_roots`; unknown dependency scores and unknown OSV outcomes remain explicit. |
| How do observed signals vary by depth? | `by_depth` per project | Breaks down `dependencies`, `low_scoring_dependencies`, `osv_matched_dependencies`, `unknown_scores`, `unknown_osv`, and `syft_unobserved_dependencies` by shortest observed dependency depth (`"1"`, `"2"`, ...). |
| Are weak points shared across roots? | `shared_observed_signals` | Includes only package versions observed beneath at least two sampled roots with a low score or public OSV match. It is not a centrality estimate for an ecosystem. |

### Depth stratification and filtering

- **`by_depth` scope:** Measures observed dependency counts, low Scorecard scores, public OSV matches, unknown Scorecard scores, unknown OSV outcomes, and Syft-unobserved dependencies at each integer depth.
- **Direct vs. transitive:** Depth `1` represents direct dependencies; depth `2` and beyond represent transitive dependencies.
- **Root exclusion:** Root packages (depth `0`) are excluded from inherited-risk and `by_depth` dependency metrics.
- **Unavailable and partial dependency graphs:** When `deps.dev` graph collection fails (`not_found`, `error`, `invalid`, or empty `nodes`), `graph_status` is preserved, `dependency_data_status` is marked `"unavailable"`, dependency-level metrics and `by_depth` are emitted as `null` (`unknown` in `report.txt`) rather than `0`, and `coverage` / `threshold_sensitivity` record `unavailable_dependency_graphs` / `unavailable_graph_roots`. Partial graphs (`dependency_data_status: "partial"`) remain excluded from `eligible_roots` and are reported explicitly via `partial_graph_roots` in `threshold_sensitivity`. `collect()` skips duplicate `(dependency_url, purl)` entries in `sample.json`, while `analyze_dataset()` and `guac.py` enforce canonical per-root deduplication: compatible duplicates keep one record and materially conflicting duplicates are marked `graph_status: "conflicting"` (`dependency_data_status: "unavailable"`, explicit `errors`, and excluded from eligible metrics). Successfully collected empty graphs (`status: "ok"` with a root `SELF` node) report `0` dependencies with `dependency_data_status: "complete"`.
- **Shortest observed path:** Dependency depth represents the shortest observed path from the root in the `deps.dev` graph.
- **`--max-depth` filtering:** Passing `--max-depth 1` restricts `by_depth` and inherited dependency counts to direct dependencies only.
- **Scorecard check summaries:** `checks_by_root_ecosystem` includes the root (depth `0`) and eligible dependency repositories within `--max-depth` (excluding deeper repositories beyond `--max-depth` when set).
- **Unknowns remain explicit:** Unknown Scorecard scores and OSV errors/incomplete responses are counted separately and are never treated as clean results.

The check table includes distinct root and dependency repositories, grouped by
the root's ecosystem (restricted to the root and eligible dependencies within
`--max-depth` when specified). A repository shared by several roots in that
ecosystem is counted once. It is not a comparison restricted to the three root
repositories.

Scorecard measures current repository practices, not the practices at the
dependency release's publication date. Its weighted aggregate is not a calibrated
probability of compromise. An OSV match is not proof of reachability or
exploitability, and an empty successful response does not prove a package safe.
Vulnerability aliases are not counted as independent vulnerability totals: the
report counts affected package versions instead.

Only public OSV advisory identifiers are collected. Any newly discovered
vulnerability should follow the repository's [security policy](../../SECURITY.md).
Reporting should identify evidence and opportunities for support, not blame
maintainers or publish a league table.

## Dependency graph availability and deps.dev retirement

### Announcement timeline

According to the Open Source Insights Team's [December 4, 2026 announcement](https://blog.deps.dev/graph-deprecation/) (tracked in [google/deps.dev#427](https://github.com/google/deps.dev/issues/427)):

- **From December 14, 2026:** `deps.dev` stops generating new resolved dependency graphs (and graph-derived dependent counts) for newly published package versions across **npm, Cargo, Maven, and PyPI** (`GetDependencies` and `v3alpha` `GetDependents`).
- **Until May 20, 2027:** Previously generated resolved dependency graphs remain accessible via the `deps.dev` API (`v3` and `v3alpha`) and web UI.
- **BigQuery historical retention:** After May 20, 2027, tables in `bigquery-public-data.deps_dev_v1` (`DependencyGraphEdges`, `DependencyGraphEdgesLatest`, `Dependencies`, `Dependents`, and `DependentsLatest`) stop receiving new resolved graphs, while historical graph data remains available in the BigQuery dataset indefinitely.
- **Direct dependency requirements remain supported:** `GetRequirements` (unresolved manifest requirements) continues to be served via both the `v3` API and BigQuery across **Cargo, Go, Maven, npm, NuGet, PyPI, and RubyGems**.

### Impact on this pilot: current functionality vs. known limitations

- **Current implemented functionality:**
  - `pilot.py collect` retrieves versioned dependency graphs exclusively from the `deps.dev` `GetDependencies` (`:dependencies`) endpoint.
  - `pilot.py analyze` (including `by_depth` depth-stratified metrics) runs offline against saved `dataset.json` snapshots and preserves `graph_status` (`ok`, `partial`, `not_found`, `error`, `invalid`) and `dependency_data_status` (`complete`, `partial`, `unavailable`).
  - When a graph is unavailable or its response contains no usable graph nodes (`not_found`, `error`, `invalid`, or an unusable empty response), dependency-derived metrics are recorded as `null` (`unknown` in `report.txt`). A successfully retrieved root-only graph remains a valid empty dependency graph, with dependency counts of zero. Coverage and threshold sensitivity report unavailable roots explicitly. An unavailable graph is never treated as zero dependencies or zero security risk.
  - Previously collected snapshots (such as `example/dataset.json`, collected `2026-12-05T05:05:25.447969Z`) remain replayable offline, provided their collection timestamp and source availability are documented alongside the results.
- **Known methodological limitations:**
  - Newly published package versions on or after December 14, 2026 may return no resolved graph from `deps.dev`, and existing API-served graphs expire on May 20, 2027.
  - Even when present, a precomputed `deps.dev` graph reflects a single generic resolution rather than the exact tree installed in any specific environment. Dependency resolution varies with operating system, architecture, package-manager version, registry state at install time, and other co-installed dependencies.
  - Consequently, conclusions from this pilot describe observed signals within the recorded `deps.dev` graph snapshot rather than every possible real-world installation.

### Future research and implementation possibilities (not implemented)

The pilot currently relies solely on `deps.dev` `GetDependencies` for graph construction; none of the alternative graph sources below are implemented in this repository today:

- Consuming application lockfiles.
- Importing SBOMs generated from real build or install environments by tools such as Syft.
- Using build records or environment-specific dependency resolution.
- Investigating `deps.dev` `GetRequirements` paired with native package-manager resolvers.
- Investigating historical `deps.dev` BigQuery graph tables (`bigquery-public-data.deps_dev_v1`) for retrospective snapshots.

## Validation and remaining research work

The offline regression suite currently contains 81 tests covering identity
normalization, conflicting mappings, cycles, shortest paths, invalid or empty
graphs, mismatched releases, missing or null Scorecard checks, OSV errors and
per-item pagination isolation, conditional denominators, partial-graph reporting,
root versus inherited advisory counts, duplicate-root deduplication, graph
availability, casing recovery, cross-platform report encoding, and GUAC
enrichment and ingestion validation.

The initial pilot validation passed 22 offline tests, and its live study run
matched all 80 package versions in Syft and verified all 139 collected
dependency edges, 80 repository associations and 59 available Scorecards in a
fresh GUAC backend. The extra file node and its containment edges represent the
study SBOM itself. See `example/guac-verification.json` for the graph counts.

`validation-sample.json` deliberately selects an old Requests release as a
positive advisory control. It is separate from the study sample and must not be
included in study estimates:

```sh
python3 research/inherited-risk/pilot.py collect \
  --sample research/inherited-risk/validation-sample.json \
  --output research/inherited-risk/artifacts/osv-control --syft /path/to/syft
```

The control verified 38 package/advisory associations in a separate fresh GUAC
backend. Those include aliases and must not be interpreted as 38 distinct
vulnerabilities. The checked-in control verification is separate from the study
dataset and study summaries.

The mentorship's research work remains: mentor-approved sampling and ecosystem
coverage; a review of earlier Scorecard/vulnerability research; validation of
repository associations and environment-specific graphs; broader depth/threshold
comparisons; and the final dataset, research report, user guide and presentation.
This pilot supplies a runnable starting point and evidence of the integration
limits rather than claiming those outcomes complete.

## References

- [deps.dev API](https://docs.deps.dev/api/v3/)
- [deps.dev graph deprecation announcement (December 4, 2026)](https://blog.deps.dev/graph-deprecation/)
- [deps.dev graph deprecation tracking issue (google/deps.dev#427)](https://github.com/google/deps.dev/issues/427)
- [OSV batch API](https://google.github.io/osv.dev/post-v1-querybatch/)
- [OpenSSF Scorecard](https://github.com/ossf/scorecard)
- [Syft](https://github.com/anchore/syft)
- [GUAC ingestion](https://docs.guac.sh/guac/ingesting-sboms/)
- [GUAC v1.1.0 GraphQL schemas](https://github.com/guacsec/guac/tree/v1.1.0/pkg/assembler/graphql/schema)
