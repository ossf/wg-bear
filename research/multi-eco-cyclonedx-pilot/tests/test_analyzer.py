# SPDX-License-Identifier: Apache-2.0
from bear_pilot.analyzer import (
    analyze_root_package,
    compute_node_depths,
    extract_failing_checks,
    summarize_study,
)
from bear_pilot.clients import ScorecardResult


class FakeProvider:
    def __init__(self, graphs, repos, scorecards, osv):
        self.graphs = graphs
        self.repos = repos
        self.scorecards = scorecards
        self.osv = osv

    def fetch_source_repo(self, system, name, version):
        return self.repos.get((system, name, version))

    def fetch_dependency_graph(self, system, name, version):
        return self.graphs.get((system, name, version), ([], []))

    def fetch_scorecard(self, project_id):
        return self.scorecards.get(project_id)

    def fetch_osv_batch(self, packages, chunk_size=100):
        return {pkg: self.osv.get(pkg, []) for pkg in packages}


def test_compute_node_depths_bfs_and_fallback():
    nodes = [
        {"versionKey": {"name": "root"}, "relation": "SELF"},
        {"versionKey": {"name": "direct-a"}, "relation": "DIRECT"},
        {"versionKey": {"name": "trans-b"}, "relation": "INDIRECT"},
        {"versionKey": {"name": "orphan"}, "relation": "INDIRECT"},
    ]
    edges = [{"fromNode": 0, "toNode": 1}, {"fromNode": 1, "toNode": 2}]
    assert compute_node_depths(nodes, edges) == {0: 0, 1: 1, 2: 2, 3: 2}


def test_extract_failing_checks_ignores_unavailable_minus_one():
    sc = ScorecardResult(
        score=7.5,
        checks={"Pinned-Dependencies": 0, "Fuzzing": 3, "Maintained": 10, "Packaging": -1},
    )
    assert extract_failing_checks(sc, check_threshold=5) == (
        "Fuzzing",
        "Pinned-Dependencies",
    )


def test_analyze_and_summarize_tracks_missing_coverage_and_version_isolated_osv():
    graphs = {
        ("MAVEN", "app-a", "1.0.0"): (
            [
                {"versionKey": {"system": "MAVEN", "name": "app-a", "version": "1.0.0"}, "relation": "SELF"},
                {"versionKey": {"system": "MAVEN", "name": "shared-lib", "version": "1.0.0"}, "relation": "DIRECT"},
                {"versionKey": {"system": "MAVEN", "name": "unmapped-lib", "version": "0.1.0"}, "relation": "INDIRECT"},
            ],
            [{"fromNode": 0, "toNode": 1}, {"fromNode": 1, "toNode": 2}],
        ),
        ("MAVEN", "app-b", "2.0.0"): (
            [
                {"versionKey": {"system": "MAVEN", "name": "app-b", "version": "2.0.0"}, "relation": "SELF"},
                {"versionKey": {"system": "MAVEN", "name": "shared-lib", "version": "2.0.0"}, "relation": "DIRECT"},
            ],
            [{"fromNode": 0, "toNode": 1}],
        ),
    }
    repos = {
        ("MAVEN", "app-a", "1.0.0"): "github.com/org/app-a",
        ("MAVEN", "app-b", "2.0.0"): "github.com/org/app-b",
        ("MAVEN", "shared-lib", "1.0.0"): "github.com/org/shared-lib",
        ("MAVEN", "shared-lib", "2.0.0"): "github.com/org/shared-lib",
    }
    scorecards = {
        "github.com/org/app-a": ScorecardResult(score=8.0, checks={"Fuzzing": 10}),
        "github.com/org/app-b": ScorecardResult(score=7.0, checks={"Fuzzing": 2}),
        "github.com/org/shared-lib": ScorecardResult(
            score=4.2, checks={"Pinned-Dependencies": 0}
        ),
    }
    osv = {
        ("MAVEN", "shared-lib", "1.0.0"): ["GHSA-1111"],
        ("MAVEN", "shared-lib", "2.0.0"): [],
    }
    provider = FakeProvider(graphs, repos, scorecards, osv)

    root_a = analyze_root_package(provider, "MAVEN", "app-a", "1.0.0")
    root_b = analyze_root_package(provider, "MAVEN", "app-b", "2.0.0")
    summary = summarize_study([root_a, root_b])

    eco = summary["ecosystems"]["MAVEN"]
    assert eco["good_roots_count"] == 2
    assert eco["good_roots_with_inherited_risk"] == 2
    assert eco["scorecard_coverage"] == {"scored": 2, "no_repo": 1, "no_scorecard": 0}
    assert eco["weak_dependencies"] == {"total": 2, "direct": 2, "transitive": 0}
    assert eco["vulnerable_dependencies"] == {"total": 1, "direct": 1, "transitive": 0}

    shared = summary["shared_weak_points"]
    assert len(shared) == 1
    assert shared[0]["name"] == "shared-lib"
    assert shared[0]["weak_scorecard_versions"] == ["1.0.0", "2.0.0"]
    # OSV hit stays strictly isolated to 1.0.0, never propagated to 2.0.0.
    assert shared[0]["vulnerable_versions"] == {"1.0.0": ["GHSA-1111"]}
