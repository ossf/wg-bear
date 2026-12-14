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
2. Retrieve explicit package-to-source associations from `deps.dev` `SOURCE_REPO` relations and preserve candidate provenance. Distinguish `verified` attestations (e.g. `PYPI_PUBLISH_ATTESTATION`, `SLSA_ATTESTATION`) from `inferred` (`UNVERIFIED_METADATA`), `ambiguous`, `conflicting`, `invalid`, `missing`, and `unknown` associations. Conflicting or ambiguous associations never produce a single arbitrary repository claim, never generate verified GUAC `HasSourceAt` links, and never inherit Scorecard scores.
3. Download a wheel (`.whl`) or npm tarball (`.tgz`) over HTTPS through the bounded HTTP client (`MAX_DOWNLOAD = 30 MiB` enforced incrementally on the stream without trusting `Content-Length`), verify its registry digest, and inspect metadata statically without installing packages, importing modules, running `setup.py`, or executing lifecycle scripts. PyPI wheels enforce bounded entry counts (`10,000`), uncompressed size (`256 MiB`), compression ratio (`100:1`), and `METADATA` byte limits (`4 MiB`), rejecting path traversal and symlinks while validating `Name` and `Version`. npm tarballs accept a single safe top-level directory containing `package.json`.
4. Generate native Syft JSON and CycloneDX SBOMs from those authentic metadata files. Track `original_purl` alongside ecosystem-aware `normalized_purl` (normalizing npm scoped/mixed-case names and PyPI PEP 503 names while preserving case-sensitivity in ecosystems such as Cargo/Maven and keeping distinct versions and material identity qualifiers separate). Unsupported or malformed pURLs are rejected safely rather than fabricating joins. Record registry version aliases, such as a registry answering `3.20.0` with `3.20`.
5. Retrieve available OpenSSF Scorecard results and query OSV for exact versioned package names using bounded, failure-safe HTTP caching, host allowlisting during `collect`, connection-time numeric IP pinning (resolving DNS, validating against non-public/loopback/link-local/IPv4-mapped IPv6 ranges, and connecting via `AI_NUMERICHOST` while keeping full TLS SNI and hostname certificate verification; when an explicit OS proxy is configured, egress DNS resolution delegates to the proxy), redirect limits (`max_redirects = 5`, blocking protocol downgrades and prohibited redirects, and stripping `Authorization` headers across cross-origin redirects), and transient-error retries (honoring `Retry-After` on HTTP 429 and never retrying HTTP 401/403/404 blindly). Cache keys incorporate method, URL, payload, and request headers; cached responses re-validate schema/checksums and current URL policy, and failed responses are never converted into clean results. When an initial Scorecard lookup succeeds or returns HTTP 404, query `deps.dev` `GetProject` for canonical repository casing and retry at most once only when canonical GitHub identity differs meaningfully and validates against the expected repository (never letting a failed retry overwrite a valid initial result). OSV `/v1/querybatch` requests preserve original npm package casing across bounded continuation pages (up to `max_pages = 20` with cycle detection), isolate per-entry errors, and record first-seen per-advisory SHA-256 provenance while keeping `incomplete` partial results distinct from clean or `unknown` results.
6. Analyse check scores, inherited signals, shared package versions, mapping diagnostics, methodology denominators, threshold sensitivity, and optional dependency-depth limits, and emit a `artifact-integrity.json` SHA-512 manifest verifying generated files independently from OSV/GUAC SHA-256 provenance.
7. Ingest a labelled, derived CycloneDX view (`joined.cdx.json`) into GUAC. Link only valid, unambiguous packages, repositories, dated Scorecards, and validated per-advisory OSV matches, verifying exact backend identities in `guac/verification.json`.

The original Syft SBOM, deps.dev graph, and derived `joined.cdx.json` remain
separate. Dependency edges in the joined view come from deps.dev. None of these
outputs is claimed to be a complete installed-runtime SBOM.

## Requirements and cross-platform execution

- **Python:** Targets Python **3.11 or newer**; zero third-party Python dependencies (standard library only). The latest **152-test offline suite** passed on **Windows using Python 3.13.7** (with Python 3.11 AST syntax parsing passing); Python **3.11** runtime, **Linux**, and **macOS** execution have not yet been re-verified against the current commit.
- **Deterministic text and paths:** All JSON manifests, analysis outputs, text reports, and GUAC logs read and write explicit **UTF-8** with normalized **LF (`\n`)** line endings and handle Unicode/space paths cleanly via `pathlib.Path` (`resolve_executable()` resolves both `/` and `\` binary paths). Subprocess outputs use explicit UTF-8 decoding with replacement for invalid terminal bytes.
- [Syft](https://github.com/anchore/syft): historical live captured integration baseline used **v1.57.2** on **December 5, 2026** (required only for live `collect`; current-branch tests exercise mocked/offline Syft outputs).
- For graph ingestion, `guacone` and `guacgql` from
  [GUAC](https://github.com/guacsec/guac): historical live captured integration baseline used **v1.1.0** on **December 5, 2026** (required only for live `guac.py` runs; current-branch integration tests mock both offline).
- Network access to `api.deps.dev`, `api.securityscorecards.dev`, `api.osv.dev`, `pypi.org`,
  `files.pythonhosted.org`, and `registry.npmjs.org` is required **only** during live `collect`. Analysis, export, integrity verification, and the full unit-test suite run completely offline.

Obtain binaries from the projects' releases and verify their published checksums.
No GitHub API token, PyPI token, BigQuery credentials, package installation, or paid service
is required by the collector, analyzer, or tests. Binary installation is intentionally separate.

## Offline vs. online commands (from repository root)

### Offline commands (no network or external binaries required)

```sh
# Run the complete offline regression test suite (Python 3.11+; latest run verified on Windows Python 3.13.7)
python3 -m unittest discover -s research/inherited-risk -p 'test_*.py' -v

# Replay offline analysis on a copy of the checked-in example run
# (copy first if you want to keep the repository's example/analysis.json untouched)
python3 research/inherited-risk/pilot.py analyze --run /tmp/bear-example --good 7 --low 5

# Compare direct dependencies with the full observed graph (--max-depth 1)
python3 research/inherited-risk/pilot.py analyze --run /tmp/bear-example --max-depth 1

# Export a collected snapshot into a portable snapshot and write artifact-integrity.json
python3 research/inherited-risk/pilot.py export --run /tmp/bear-example --output /tmp/bear-export

# Independently verify generated artifacts against the SHA-512 integrity manifest
python3 research/inherited-risk/pilot.py verify-artifacts --run /tmp/bear-export
```

### Online / external-tool commands

```sh
# Collect live evidence (requires network access + Syft binary)
python3 research/inherited-risk/pilot.py collect \
  --sample research/inherited-risk/sample.json \
  --output research/inherited-risk/artifacts/my-run \
  --syft /path/to/syft
```

`analyze` runs offline and overwrites `analysis.json`, `report.txt`, and `artifact-integrity.json` in the selected run directory. Collection refuses to overwrite an existing `dataset.json`. On Windows PowerShell, substitute `python` (or your Python 3.11+ path) for `python3`.

`example/dataset.json` is a portable snapshot of the live integration run (`2026-12-05T05:05:25.447969Z`). It retains evidence URLs, SHA-256 digests, collection times, graph edges, check values, mapping provenance, and query outcomes needed to replay the analysis offline. See [`fixture_catalog.json`](fixture_catalog.json) for the complete provenance inventory distinguishing captured snapshots from synthetic, historical, partial, and malformed test fixtures.

## Artifact integrity (SHA-512) vs. evidence provenance (SHA-256)

The pipeline separates two distinct hash responsibilities:

- **Evidence provenance (SHA-256):** Upstream HTTP responses and metadata (`evidence["sha256"]`, `archive_sha256`, and GUAC `documentRef: "sha256:..."`) use exact 64-character hexadecimal SHA-256 digests validating raw API responses collected during `collect`.
- **Generated artifact integrity (SHA-512):** `collect`, `analyze`, `export`, and `verify-artifacts` produce and verify `artifact-integrity.json` using streamed chunked **SHA-512** (`sha512_file()`, 128-hex digests + `size_bytes`) with constant-time digest comparison (`hmac.compare_digest`). Verification explicitly fails and distinguishes `manifest_missing`, `malformed_manifest`, `unsupported_algorithm`, `unsafe_artifact_path`, `artifact_missing`, `invalid_digest`, `size_mismatch`, and `digest_mismatch`.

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

### Methodology, units of analysis, and denominators (`methodology_audit`)

`analysis.json` separates distinct units of analysis under `methodology_audit` instead of reusing one global denominator across unrelated metrics:

- **Units of analysis:**
  - `root_packages`: unique deduplicated root packages (`complete` + `partial` + `unavailable`/`conflicting`/`invalid`).
  - `dependency_observations`: descendant `(root, node)` pairs across `ok` and `partial` graphs within `--max-depth`. Shared dependencies appear once per root exposure.
  - `unique_dependency_versions`: distinct version-specific canonical dependency identities across eligible graphs within `--max-depth` (shared dependencies are counted once here, while distinct versions like `@1.0.0` vs `@2.0.0` remain separate).
  - `unique_dependency_packages`: distinct versionless `(ecosystem, namespace, name)` packages.
  - `unique_usable_mapped_repositories`: distinct GitHub repositories mapped across eligible dependencies (`depth >= 1`) within `--max-depth`. In `methodology_audit["denominators"]["scorecard_coverage"]`, explicit sub-denominators separate `verified_only` (positively attested provenance), `legacy_unverified_only` (historical `status="mapped"` snapshots replayed with preserved observations), and `exploratory_inferred_excluded` (inferred mappings, which never receive verified Scorecard attribution in analysis, even when pre-populated Scorecards exist); `including_root_depth_0` includes root repositories (`depth 0` to `--max-depth`, matching `checks_by_root_ecosystem`).
- **Distinct evidence states:** The pipeline separates `verified`/`complete` (`ok`), `failed`, `unknown`, `unavailable`, `incomplete` (e.g. truncated OSV pagination keeping first-seen advisories without claiming completeness), and `not_applicable`. Missing, `incomplete`, or `unknown` evidence never enters clean/no-advisory numerators, and no composite security score is fabricated combining repository health, freshness, vulnerability evidence, and depth.
- **Explicit exclusions and permutation determinism:** Conflicting roots, invalid graphs, `depth=None` unreachable nodes, nodes beyond `--max-depth`, and ambiguous/conflicting/inferred source mappings are tracked explicitly in `methodology_audit.exclusions` and `source_mappings["verification_tier_counts"]` rather than silently contaminating verified Scorecard attribution. Aggregated denominator counts, `shared_dependencies`, `source_mappings`, `checks_by_root_ecosystem`, and `threshold_sensitivity` are invariant to input ordering of projects, nodes, edges, packages, and Scorecards.
- **Checked-in example vs. current analysis schema:** Checked-in [`example/analysis.json`](example/analysis.json) preserves the historical Phase 1–4b baseline output (`collected_at: 2026-12-05T05:05:25.447969Z`, without `methodology_audit` or `source_mappings`); running `pilot.py analyze` or `pilot.py export` into a fresh directory emits the current schema including `methodology_audit`, `source_mappings`, and `artifact-integrity.json`.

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

The offline regression suite currently contains **152 tests** across [`test_pilot.py`](test_pilot.py) and [`test_guac.py`](test_guac.py) covering:

- Mixed-case and scoped npm OSV/deps.dev/Syft identity handling (Phases 1 & 11) and ecosystem-specific pURL normalization with preserved original pURLs and material qualifiers;
- GUAC evidence identity verification, strict SHA-256 metadata provenance, and malformed SBOM/dataset isolation (Phases 2 & 4b);
- Bounded OSV `/v1/querybatch` pagination with token-cycle guards and first-seen per-advisory provenance (Phase 3);
- Imported dataset graph validation, cycle/shortest-path calculation, and denominator isolation (Phases 4a & 13);
- Controlled Scorecard canonical repository normalization, mismatch rejection, and non-overwriting retries (Phase 5);
- Cross-platform UTF-8/LF encoding, Unicode/space paths, and subprocess encoding verified on Windows Python 3.13.7 with path/subprocess safeguards targeting Windows, Linux, and macOS (Phase 6; Linux/macOS runtime not yet re-verified on the current commit);
- Chunked SHA-512 artifact integrity manifests and tampered/truncated/malformed failure detection (Phase 7);
- Bounded static PyPI wheel `METADATA` inspection without code execution (Phase 8);
- HTTP cache key isolation, stale/error cache handling, redirect scheme/loopback guards, and bounded retries (Phase 9);
- Explicit source-mapping confidence/ambiguity (`verified`, `inferred`, `ambiguous`, `conflicting`, `invalid`, `missing`), verified-only Scorecard/GUAC source association filtering, and monorepo vs ambiguous-candidate isolation (Phase 10);
- Fixture provenance cataloging and offline replay verification against `example/dataset.json` (Phase 12).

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
