# Optional Dependencies and Inherited Supply Chain Risk (PyPI PoC)

## Summary

**Yes — optional dependencies (`extras`) can significantly alter a Python package's inherited supply chain risk.** Across a 6-package PyPI sample (`81` unique resolved dependency versions across `68` identifiable GitHub repositories, evaluated on Python 3.10.11 / Windows-10 AMD64 on 2026-12-16), enabling a single documented extra increased resolved dependency count by up to **+445.5%** (`fastapi` -> `fastapi[standard]`), introduced **known high-severity OSV vulnerabilities** (`fastapi[standard]` and `pydantic[email]`), lowered **minimum OpenSSF Scorecard** scores by up to **1.8 points**, and reduced Scorecard observability due to unindexed or unmapped dependencies.

At the same time, the impact is uneven: some extras introduce zero additional packages on a given platform (`sqlalchemy[asyncio]`), and mean Scorecard scores alone can mask new weak links when high-scoring libraries are added alongside low-scoring ones.

---

## Methodology

1. **Reproducible comparison script:** [`compare_configs.py`](./compare_configs.py) resolves both default (`<pkg>`) and extra-enabled (`<pkg>[<extra>]`) specs via `pip install --dry-run --ignore-installed --report` (excluding the root package itself when measuring inherited dependencies).
2. **Vulnerability lookup:** Every unique `(package, version)` is queried in batch against the OSV API (`https://api.osv.dev/v1/querybatch` and `/v1/vulns/<id>`).
3. **Upstream Scorecard lookup:** Repository URLs are extracted from package metadata (`project_url` / `home_page`, with PyPI JSON API fallback), normalized to `github.com/<owner>/<repo>`, and queried via `https://api.scorecard.dev/projects/...`.
4. **Structured dataset:** Full per-dependency and aggregate metrics are stored in [`dataset.json`](./dataset.json).

To reproduce:

```bash
python optional-deps-poc/compare_configs.py --output optional-deps-poc/dataset.json
```

---

## Results

| Package (Version) | Extra | Default Deps | Extra Deps | Delta | Default -> Extra OSV Vulns | Default -> Extra Mean Scorecard | Default -> Extra Min Scorecard | Default -> Extra Scorecard Coverage |
| --- | --- | ---: | ---: | ---: | :---: | :---: | :---: | :---: |
| `fastapi` (`0.162.5`) | `standard` | 11 | 60 | +49 (+445.5%) | 0 -> 2 | 6.84 -> 6.63 (-0.21) | 5.1 -> 3.3 (-1.8) | 72.7% -> 65.0% |
| `pydantic` (`2.14.4`) | `email` | 4 | 7 | +3 (+75.0%) | 0 -> 2 | 6.90 -> 7.08 (+0.18) | 5.2 -> 5.2 (0.0) | 75.0% -> 71.4% |
| `httpx` (`0.29.0`) | `http2` | 7 | 10 | +3 (+42.9%) | 0 -> 0 | 6.24 -> 5.49 (-0.75) | 4.4 -> 3.3 (-1.1) | 100.0% -> 100.0% |
| `requests` (`2.34.2`) | `socks` | 4 | 5 | +1 (+25.0%) | 0 -> 0 | 8.25 -> 8.25 (0.00) | 6.7 -> 6.7 (0.0) | 100.0% -> 80.0% |
| `celery` (`5.7.0`) | `redis` | 16 | 19 | +3 (+18.8%) | 0 -> 0 | 5.61 -> 5.82 (+0.21) | 2.2 -> 2.2 (0.0) | 87.5% -> 89.5% |
| `sqlalchemy` (`2.0.59`) | `asyncio` | 2 | 2 | +0 (0.0%) | 0 -> 0 | 6.70 -> 6.70 (0.00) | 4.7 -> 4.7 (0.0) | 100.0% -> 100.0% |

### Key Observations

1. **Large transitive expansion in convenience extras:**
   `fastapi` expands from `11` dependencies to `60` under `fastapi[standard]` (`+49` packages), pulling in CLI tooling, telemetry (`opentelemetry-*`, `sentry-sdk`), HTTP clients, templating, and validation stacks that a default-only scan completely misses.
2. **Known vulnerabilities introduced exclusively by optional dependencies:**
   Both `fastapi[standard]` and `pydantic[email]` transition from **0 to 2** OSV vulnerabilities (`GHSA-45c3-73f7-pv4m` / `CVE-2026-114605` and `GHSA-vvf4-9x63-8xvv` / `CVE-2026-128089`, both `HIGH` severity) via transitive dependency `dnspython==2.8.0` (pulled in by `email-validator==2.4.0`).
3. **Lower-scoring "weakest links" hidden behind averages:**
   * `httpx[http2]` adds `hyperframe` (`3.3`), `hpack` (`3.8`), and `h2` (`4.1`), dropping the minimum Scorecard from `4.4` to `3.3` and the mean from `6.24` to `5.49`.
   * `fastapi[standard]` adds 5 indexed dependencies scoring below `5.0` (`shellingham` `3.3`, `mdurl` `3.4`, `colorama` `4.1`, `h11` `4.4`, `httpcore` `4.7`), dropping the minimum from `5.1` to `3.3`.
   * `celery[redis]` raises the mean Scorecard (`5.61` -> `5.82`) because `redis` (`8.0`) and `packaging` (`8.8`) score highly, yet still introduces `async-timeout` (`3.6`).
4. **Reduced observability / Scorecard coverage:**
   `fastapi[standard]` adds `18` dependencies without Scorecard data (`14` `not_indexed`, `4` `no_github_repo`), and `requests[socks]` drops coverage from `100%` to `80%` due to `pysocks==1.7.1` (`not_indexed`).
5. **Configuration and platform sensitivity:**
   `sqlalchemy[asyncio]` produced zero delta (`2` -> `2`) in this environment because `greenlet` was already resolved in the default set on Windows/CPython 3.10.11.

---

## Recommendation for the Working Group

**Yes — configuration-aware dependency analysis is a worthwhile extension to the inherited supply chain risk study.** Relying solely on default installations systematically undercounts transitive exposure, known CVEs, and low-Scorecard dependencies for packages whose real-world users commonly install extras (such as `[standard]`, `[email]`, `[http2]`, or broker/backend extras).

For scaling beyond this PoC:
* Track **minimum / low-percentile Scorecard scores** and **unindexed dependency counts** alongside mean scores.
* Prioritize commonly used or documentation-recommended extras rather than all combinatorial subsets.
* Record exact Python version and OS/platform markers alongside resolved trees, since environment markers affect both default and extra-enabled resolution.
