# Multi-Ecosystem Inherited Supply Chain Risk Pilot (PyPI, npm, Maven)

Generated: 2026-12-23 08:36 UTC

Sample: 27 widely used open-source packages across **MAVEN (9)**, **NPM (9)**, **PYPI (9)**, queried live against `deps.dev` v3, OpenSSF Scorecard REST API, and OSV batch API, with CycloneDX 1.6 SBOM exports under `results/sboms/`.

![Ecosystem Coverage and Weak Dependency Summary](results/ecosystem_risk_summary.svg)

## 1. Per-Ecosystem Summary

| Ecosystem | Roots (No Graph) | Good Roots (>= 6.0, w/ Graph) | Good w/ Inherited Risk | Deps Analyzed | Scored (Stale >90d) / No Repo / No Scorecard | Weak Deps (<6.0) [Direct / Transitive] | OSV Vuln Deps [Direct / Transitive] |
|---|---:|---:|---:|---:|---|---:|---:|
| MAVEN | 9 (3) | 4 (7 total) | 4 | 63 | 56 (1) / 6 / 1 | 26 (25 / 1) | 7 (7 / 0) |
| NPM | 9 (2) | 5 (7 total) | 5 | 205 | 171 (13) / 2 / 32 | 122 (53 / 69) | 3 (3 / 0) |
| PYPI | 9 (0) | 8 (8 total) | 5 | 52 | 45 (0) / 0 / 7 | 16 (10 / 6) | 0 (0 / 0) |

## 2. Root Package Breakdown

| Ecosystem | Package | Version | Root Scorecard | Root OSV | Deps (Direct / Transitive) | Scored Deps | Weak Deps (<6.0) | Vuln Deps |
|---|---|---|---:|---:|---:|---:|---:|---:|
| PYPI | `requests` | `2.34.2` | 7.7 | 0 | 4 (4 / 0) | 4 | 0 | 0 |
| PYPI | `flask` | `3.1.3` | 7.1 | 0 | 6 (6 / 0) | 5 | 2 | 0 |
| PYPI | `pytest` | `9.2.0` | 7.9 | 0 | 4 (4 / 0) | 3 | 1 | 0 |
| PYPI | `aiohttp` | `3.14.5` | 6.7 | 0 | 8 (7 / 1) | 6 | 0 | 0 |
| PYPI | `celery` | `5.7.0` | 7.1 | 0 | 14 (9 / 5) | 12 | 7 | 0 |
| PYPI | `pydantic` | `2.14.4` | 6.8 | 0 | 4 (4 / 0) | 3 | 1 | 0 |
| PYPI | `httpx` | `0.29.0` | 5.7 | 0 | 6 (4 / 2) | 6 | 3 | 0 |
| PYPI | `rich` | `15.0.0` | 6.4 | 0 | 3 (2 / 1) | 3 | 2 | 0 |
| PYPI | `pandas` | `3.1.2` | 7.9 | 0 | 3 (2 / 1) | 3 | 0 | 0 |
| NPM | `express` | `5.3.0` | 8.9 | 0 | 40 (28 / 12) | 38 | 15 | 0 |
| NPM | `mocha` | `12.0.3` | 6.2 | 0 | 24 (16 / 8) | 24 | 21 | 2 |
| NPM | `nodemon` | `3.1.14` | 4.0 | 0 | 28 (10 / 18) | 27 | 25 | 1 |
| NPM | `supertest` | `7.3.2` | no_scorecard | 0 | 40 (3 / 37) | 26 | 24 | 0 |
| NPM | `socket.io` | `4.8.4` | 6.7 | 0 | 20 (6 / 14) | 20 | 5 | 0 |
| NPM | `axios` | `1.23.0` | 7.4 | 0 | no_graph | 0 | 0 | 0 |
| NPM | `eslint` | `10.17.0` | 6.8 | 0 | 40 (30 / 10) | 23 | 19 | 0 |
| NPM | `webpack` | `5.114.2` | 6.9 | 0 | no_graph | 0 | 0 | 0 |
| NPM | `yargs` | `18.2.1` | 7.2 | 0 | 13 (6 / 7) | 13 | 13 | 0 |
| MAVEN | `com.fasterxml.jackson.core:jackson-databind` | `2.23.1` | 7.9 | 0 | no_graph | 0 | 0 | 0 |
| MAVEN | `io.netty:netty-handler` | `4.2.22.Final` | 8.1 | 0 | no_graph | 0 | 0 | 0 |
| MAVEN | `org.apache.logging.log4j:log4j-core` | `2.26.1` | 8.3 | 0 | 9 (7 / 2) | 6 | 2 | 0 |
| MAVEN | `org.apache.kafka:kafka-clients` | `4.4.0` | no_repo | 0 | 4 (4 / 0) | 4 | 3 | 2 |
| MAVEN | `org.apache.spark:spark-core_2.13` | `4.3.0` | 5.6 | 0 | 40 (40 / 0) | 36 | 16 | 5 |
| MAVEN | `com.google.guava:guava` | `33.8.0-jre` | 8.7 | 0 | 5 (5 / 0) | 5 | 2 | 0 |
| MAVEN | `org.apache.httpcomponents.client5:httpclient5` | `5.7` | 7.4 | 0 | no_graph | 0 | 0 | 0 |
| MAVEN | `com.squareup.okhttp3:okhttp` | `5.5.1` | 7.0 | 0 | 4 (2 / 2) | 4 | 2 | 0 |
| MAVEN | `io.dropwizard.metrics:metrics-core` | `4.2.40` | 7.4 | 0 | 1 (1 / 0) | 1 | 1 | 0 |

## 3. Most Common Failing Scorecard Checks (Score < 5, excluding -1)

- **MAVEN:** `CII-Best-Practices` (63), `Code-Review` (44), `Fuzzing` (38), `SAST` (37), `Branch-Protection` (34), `Token-Permissions` (27)
- **NPM:** `CII-Best-Practices` (176), `Fuzzing` (176), `SAST` (132), `Code-Review` (131), `Branch-Protection` (127), `Maintained` (118)
- **PYPI:** `CII-Best-Practices` (50), `SAST` (32), `Pinned-Dependencies` (27), `Token-Permissions` (26), `Branch-Protection` (24), `Code-Review` (21)

## 4. Shared Weak or Vulnerable Dependencies Across Roots

| Ecosystem | Dependency | Dependent Roots | Weak Versions (<6.0) | OSV-Affected Versions |
|---|---|---:|---|---|
| NPM | `debug` | 6 | 4.4.3 | — |
| NPM | `ms` | 5 | 2.1.3 | — |
| NPM | `minimatch` | 3 | — | 10.2.6 (GHSA-c859-jr93-m5j4,GHSA-g3hv-75wg-m249) |
| MAVEN | `at.yawk.lz4:lz4-java` | 2 | — | 1.11.0 (GHSA-343h-94h5-c4wr,GHSA-4v53-57pg-c464,GHSA-6cx8-rjf8-pr8g,GHSA-gm45-99xc-r7wv,GHSA-mcr4-qmvw-px4g,GHSA-xx22-p4ch-683r), 1.11.2 (GHSA-343h-94h5-c4wr,GHSA-gm45-99xc-r7wv,GHSA-mcr4-qmvw-px4g) |
| MAVEN | `com.github.luben:zstd-jni` | 2 | 1.5.7-17, 1.5.7-7 | — |
| MAVEN | `org.jspecify:jspecify` | 2 | 1.0.0, 1.0.1 | — |
| MAVEN | `org.slf4j:slf4j-api` | 2 | 1.7.36 | — |
| NPM | `balanced-match` | 2 | 4.0.4 | — |
| NPM | `chokidar` | 2 | 3.6.0, 5.0.0 | — |
| NPM | `cookie-signature` | 2 | 1.2.2 | — |
| NPM | `glob-parent` | 2 | 5.1.2, 6.0.2 | — |
| NPM | `has-flag` | 2 | 3.0.0, 4.0.0 | — |
| NPM | `is-glob` | 2 | 4.0.3 | — |
| NPM | `once` | 2 | 1.4.0 | — |
| NPM | `qs` | 2 | 6.17.2 | — |
| NPM | `readdirp` | 2 | 3.6.0, 5.1.1 | — |
| NPM | `supports-color` | 2 | 5.5.0, 8.1.1 | — |
| PYPI | `pygments` | 2 | 2.21.0 | — |

## 5. Pilot Takeaways for BEAR Open Design Questions

1. **Missing data cannot be ignored or mapped to zero:** Repositories without a `SOURCE_REPO` link or Scorecard entry (`no_repo` / `no_scorecard`) are reported as distinct coverage categories rather than penalized as 0.0 or dropped.
2. **Check-level vs. aggregate score:** Even high-scoring projects frequently fail specific checks (e.g., `Pinned-Dependencies`, `Fuzzing`, `Signed-Releases`), so check-level failure counts provide sharper remediation signals than overall scores alone.
3. **Cross-ecosystem generalization:** Extending beyond npm/PyPI to **Maven** confirms the pipeline pattern generalizes cleanly, while highlighting differences in tree depth and repository-URL resolution completeness across package managers.
4. **Version isolation for shared packages:** Package-level grouping identifies shared dependencies across roots while keeping OSV advisories strictly pinned to exact `name@version` nodes.
5. **Canonical casing, Maven POM `<scm>`, and staleness:** Resolving GitHub canonical casing first (with raw-ID fallback for moved repos), parsing Maven Central POM `<scm>` URLs (including Apache GitBox mirrors) when `deps.dev` omits `SOURCE_REPO`, filtering pre-release `isDefault` versions, and flagging Scorecards older than 90 days substantially reduces false-negative coverage gaps.
