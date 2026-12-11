# Version Lag vs. HEAD-Only Scorecard Check

Reproducible companion experiment for [ossf/wg-bear#86](https://github.com/ossf/wg-bear/issues/86).

## What This Checks

OpenSSF Scorecard evaluates a repository's current `HEAD`, while resolved dependency graphs frequently pull older or major-version-lagging releases. Using 30 seed packages (15 npm, 15 PyPI; 25 resolved default-version roots covering **630 unique dependency versions** and **1,244 edges**), this check compares:

- `published_at` release age and major-version lag against the package's `isDefault` (`latest`) version from `deps.dev`
- Current `HEAD` OpenSSF Scorecard scores and `Maintained` check scores
- Exact-version `OSV` advisories and intra-tree multi-version diamonds

## Replay Offline (Zero Network Calls)

Requires Python 3.10+ (standard library only).

```bash
python research/version-lag-check/analyze_version_lag.py --replay research/version-lag-check/snapshot.json
python -m unittest discover -s research/version-lag-check -v
```

To collect a fresh snapshot against live APIs:

```bash
python research/version-lag-check/analyze_version_lag.py --collect research/version-lag-check/snapshot.json
```

## Snapshot Summary (`2026-12-11T18:34:17Z`)

| Ecosystem | Roots | Unique Deps | Scorecard `< 5.0` | Outdated | `>= 1` Major Behind | Published `>= 3y` Ago | OSV Hits |
|---|---:|---:|---:|---:|---:|---:|---:|
| npm | 12 | 564 | 250 / 389 (64.3%) | 200 (35.5%) | 154 (27.3%) | 213 (37.8%) | 4 |
| PyPI | 13 | 66 | 16 / 51 (31.4%) | 2 (3.0%) | 1 (1.5%) | 3 (4.5%) | 0 |
| **Total** | **25** | **630** | **266 / 440 (60.5%)** | **202 (32.1%)** | **155 (24.6%)** | **216 (34.3%)** | **4** |

- **4 / 4** OSV-vulnerable dependency versions (`glob@10.5.0`, `glob@13.0.7`, `minimatch@9.0.9`, `minimatch@10.2.6`) are **1–5 major versions behind** latest, while all 4 map to repositories with `HEAD` Scorecard **5.8–6.1** and **`Maintained = 10/10`**.
- **25 / 216 (11.6%)** dependencies published 3+ years ago (`164` are 5+ years old) still show `HEAD` `Maintained >= 8/10`.
- **3 / 12** npm roots (`jest@30.5.2`: 19 packages, `koa@3.3.0`: 6 packages, `winston@3.19.0`: 1 package) contain multi-version diamonds of the same package inside a single resolved tree.
