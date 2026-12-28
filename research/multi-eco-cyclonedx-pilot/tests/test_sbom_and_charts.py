# SPDX-License-Identifier: Apache-2.0
"""Tests for CycloneDX 1.6 SBOM round-tripping and SVG chart generation."""

from bear_pilot.analyzer import DependencyRecord, RootAnalysis, compute_node_depths
from bear_pilot.charts import render_ecosystem_svg
from bear_pilot.sbom import export_cyclonedx_sbom, parse_cyclonedx_sbom, parse_purl


def test_parse_purl_handles_maven_scoped_npm_and_pypi():
    assert parse_purl("pkg:pypi/requests@2.32.3") == ("PYPI", "requests", "2.32.3")
    assert parse_purl("pkg:npm/%40scope/pkg@1.2.3") == ("NPM", "@scope/pkg", "1.2.3")
    assert parse_purl("pkg:maven/com.google.guava/guava@33.0.0-jre") == (
        "MAVEN",
        "com.google.guava:guava",
        "33.0.0-jre",
    )


def test_cyclonedx_export_and_two_pass_parse_preserve_depths():
    root = RootAnalysis(
        system="NPM",
        name="demo-root",
        version="1.0.0",
        source_repo="github.com/org/demo-root",
        scorecard_status="scored",
        scorecard_score=8.1,
        failing_checks=(),
        osv_ids=(),
        dependencies=(
            DependencyRecord(
                system="NPM",
                name="direct-lib",
                version="2.0.0",
                depth=1,
                source_repo="github.com/org/direct-lib",
                scorecard_status="scored",
                scorecard_score=4.5,
                failing_checks=("Fuzzing",),
                osv_ids=(),
            ),
            DependencyRecord(
                system="NPM",
                name="deep-lib",
                version="0.9.1",
                depth=2,
                source_repo=None,
                scorecard_status="no_repo",
                scorecard_score=None,
                failing_checks=(),
                osv_ids=("GHSA-xxxx",),
            ),
        ),
    )

    sbom = export_cyclonedx_sbom(root)
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.6"

    # Reverse component and dependency entry order to verify two-pass BFS resilience
    sbom["components"] = list(reversed(sbom["components"]))
    sbom["dependencies"] = list(reversed(sbom["dependencies"]))
    nodes, edges = parse_cyclonedx_sbom(sbom)
    depths = compute_node_depths(nodes, edges)

    depth_by_name = {
        nodes[idx]["versionKey"]["name"]: d for idx, d in depths.items()
    }
    assert depth_by_name["demo-root"] == 0
    assert depth_by_name["direct-lib"] == 1
    assert depth_by_name["deep-lib"] == 2


def test_render_ecosystem_svg_outputs_valid_markup():
    summary = {
        "ecosystems": {
            "NPM": {
                "dependencies_total": 100,
                "scorecard_coverage": {"scored": 80, "no_scorecard": 15, "no_repo": 5},
                "weak_dependencies": {"total": 40, "direct": 15, "transitive": 25},
            }
        }
    }
    svg = render_ecosystem_svg(summary)
    assert svg.startswith("<svg ")
    assert "NPM" in svg
    assert "80/100 scored" in svg
    assert svg.endswith("</svg>")
