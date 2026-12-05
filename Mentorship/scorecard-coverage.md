# Proposed Scorecard coverage reporting

For each root project, report how many distinct dependency versions at the
chosen depth have a usable repository-level Scorecard aggregate. Put that count
and the total observed dependency count alongside the low-score count.

A published aggregate of `0` counts as scored. A missing report, unresolved
repository, or inconclusive aggregate still counts in the total and is recorded
as unknown. For a low-score rate, divide the low-score count by the scored count.
Leave the rate undefined when the scored count is zero.
[Scorecard scoring specification](https://github.com/ossf/scorecard/blob/main/openspec/specs/aggregate-scoring/spec.md)

## Worked example

In the [contributor pilot snapshot](https://github.com/Nitir4/wg-bear/blob/d315571abb629344bdd277d411e89dd3e9b74bab/research/inherited-risk/example/analysis.json),
the scored count is `dependencies - unknown_scores`. The low-score column uses
the pilot's example cutoff of an aggregate below `5`.

| Root release | Scored / observed dependencies | Unknown scores | Low scores |
| --- | ---: | ---: | ---: |
| Flask 3.1.3 | 2 / 6 | 4 | 0 |
| Requests 2.34.2 | 4 / 4 | 0 | 0 |
| Express 5.3.0 | 50 / 67 | 17 | 20 |
