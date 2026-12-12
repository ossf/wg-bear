<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Source-host visibility gaps in inherited supply-chain risk

I investigated how missing repository security evaluations affect the visibility
of public vulnerability matches in a small dependency sample. The question is
relevant to BEAR's inherited-risk study: how much observable dependency exposure
falls outside the Scorecard results available to a collector?

This is supplementary exploratory research, not an approved mentorship baseline.
Repository placement remains a proposal.

## Sample and method

I used nine pinned root projects, three each from npm, PyPI and Go: Express,
Fastify, ESLint, OpenAI's Python SDK, Scrapy, FastAPI, Gin, Prometheus's Go client
and urfave/cli. The December 11, 2026 capture contains 330 package versions and
541 root-scoped dependency edges.
Excluding roots and unreachable components leaves 317 unique reachable
dependency versions. Shared versions count once in the table below.

The standalone [bear-risk-poc implementation][implementation] combines native
dependency resolution, CycloneDX SBOMs, published Scorecard API results,
exact-version OSV queries and GUAC graph verification. Syft inventories are
reconciled separately; their discrepancies do not replace the native graph.
Scorecard describes repository practices at its scan date, while OSV queries
refer to the captured package version.

## Observations

| Scorecard evaluation | Reachable dependency versions | Versions with OSV matches | Observed match rate |
| --- | ---: | ---: | ---: |
| Unavailable | 91 | 8 | 8.79% |
| Available | 226 | 3 | 1.33% |
| Total | 317 | 11 | 3.47% |

All eight matched versions without Scorecard evaluations are Go dependencies.
Seven resolve to repositories on `go.googlesource.com`. The remaining version
maps to a GitHub repository without a published Scorecard API result in this
capture. Missing evaluations therefore include both source-host coverage and
API availability gaps; they are not all failed repository lookups.

The ecosystem breakdown helps interpret the pooled comparison:

| Ecosystem | OSV matches / unavailable Scorecard versions | OSV matches / available Scorecard versions |
| --- | ---: | ---: |
| Go | 8/23 | 3/47 |
| npm | 0/53 | 0/132 |
| PyPI | 0/15 | 0/47 |

An unavailable Scorecard is not evidence that a dependency is safe or insecure.
Restricting the joint Scorecard–OSV analysis to dependencies with available
Scorecard evaluations would exclude eight of the eleven versions with public
OSV matches in this sample. OSV matching itself remains independent of Scorecard
availability.

## Interpretation and limits

These are exploratory observations from nine purposively selected roots, not
estimates of ecosystem-wide vulnerability prevalence. Ecosystem and source host
confound the pooled comparison. Versions can share repositories, and roots can
share dependencies, so observations are not independent. The rates do not show
that missing evaluations cause vulnerabilities or predict exploitability.
The Go graph describes resolved module requirements, not necessarily modules
used by a specific binary. The Python capture is marker-filtered for Python
3.13.5 on Windows; these graph scopes are not interchangeable.

The collector uses published GitHub Scorecard API results. Its coverage does not
describe every supported Scorecard evaluation method. I kept mirror-derived
observations separate from authoritative upstream results; a GitHub mirror's
process checks are not automatically equivalent to its upstream's governance.
No recovered mirror score is substituted into these counts. Zero OSV matches in
the npm and PyPI subsets do not establish an absence of security risk.

This adds a source-host breakdown to related discussions about
[sampling and missing data][sampling-discussion],
[missing Scorecard results][coverage-discussion],
[OSV matches among dependencies without Scorecard results][osv-discussion] and
[repository versus package-version coverage][weighting-discussion]. I make no
claim of scientific priority. A useful next study would sample more independent
roots, report missingness by source host and reason, and compare supported
evaluation methods with explicit provenance.

## Evidence and reproduction

The implementation and evidence remain in the standalone repository, pinned to
[commit `0b90c2e`][implementation]. The [focused report][report] and
[machine-readable results][results] record the denominators, package identities,
root attribution, source-host breakdown and limitations. The
[publication provenance][provenance] distinguishes the frozen capture from
metadata redacted for publication.

To reproduce the saved calculations locally:

```sh
git clone https://github.com/Shaunakrane914/bear-risk-poc.git
cd bear-risk-poc
git checkout 0b90c2ea8c0c8c49257b2a4cc2040ee14019e129
uv sync --locked
uv run --offline --locked --no-sync python -m bear_poc.research --capture data/captures/final --out-dir replay/final
uv run --offline --locked --no-sync python -m scripts.verify_final
```

Dependency setup can require network access. The subsequent commands replay
frozen evidence without calling Scorecard, OSV, GUAC or Syft services. The
[hosted CI run for this implementation commit][ci] passed 63 tests, offline
report reproduction and report/capture drift checks. Those checks validate the
standalone prototype; they do not make this sample representative.

I developed the standalone prototype with substantial assistance from Gemini and
Codex. I subsequently reviewed the implementation, methodology, research
findings, and verification evidence.
Codex also assisted with drafting this note and the PR description.

[implementation]: https://github.com/Shaunakrane914/bear-risk-poc/tree/0b90c2ea8c0c8c49257b2a4cc2040ee14019e129
[report]: https://github.com/Shaunakrane914/bear-risk-poc/blob/0b90c2ea8c0c8c49257b2a4cc2040ee14019e129/reports/visibility-bias.md
[results]: https://github.com/Shaunakrane914/bear-risk-poc/blob/0b90c2ea8c0c8c49257b2a4cc2040ee14019e129/reports/research-results.json
[provenance]: https://github.com/Shaunakrane914/bear-risk-poc/blob/0b90c2ea8c0c8c49257b2a4cc2040ee14019e129/PUBLICATION-PROVENANCE.json
[ci]: https://github.com/Shaunakrane914/bear-risk-poc/actions/runs/48819840354
[coverage-discussion]: https://github.com/ossf/wg-bear/issues/60
[weighting-discussion]: https://github.com/ossf/wg-bear/issues/65
[sampling-discussion]: https://github.com/ossf/wg-bear/issues/44
[osv-discussion]: https://github.com/ossf/wg-bear/issues/61
