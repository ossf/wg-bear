# Multi-Ecosystem Inherited Supply Chain Risk Pilot (OpenSSF BEAR)

A reproducible, zero-dependency Python pilot built to explore the OpenSSF BEAR Mentorship research questions across **PyPI**, **npm**, and **Maven** using live `deps.dev`, OpenSSF Scorecard, and OSV data, with **CycloneDX 1.6** SBOM export/ingestion and pure-Python SVG reporting.

See [PROPOSAL.md](PROPOSAL.md) for the full 12-week mentorship plan.

## Research Questions Explored
1. **Common security gaps:** Which Scorecard checks fail most often across PyPI, npm, and Maven?
2. **Hidden dependency risk:** How often do well-scored packages (`Scorecard >= 6.0`) depend on weak (`< 6.0`) or OSV-vulnerable dependencies across direct (`depth = 1`) and transitive (`depth >= 2`) layers?
3. **Shared weak points:** Which dependencies recur across multiple roots, while keeping OSV findings strictly isolated to exact `name@version` tuples?

## Quick Start

Run unit tests (offline fixtures):
```bash
pytest
```

Run the live 27-package study (writes `REPORT.md`, `results/study_results.json`, `results/ecosystem_risk_summary.svg`, and `results/sboms/*.cdx.json`):
```bash
python -m bear_pilot.cli --out-dir . --max-deps 40
```
