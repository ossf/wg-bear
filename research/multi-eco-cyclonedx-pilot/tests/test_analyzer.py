# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone

from bear_pilot.analyzer import (
    analyze_root_package,
    compute_node_depths,
    extract_failing_checks,
    is_scorecard_stale,
    summarize_study,
)
from bear_pilot.clients import (
    ScorecardResult,
    SecurityDataClient,
    is_prerelease_version,
    normalize_scm_url,
    parse_pom_scm_and_parent,
)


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
    assert eco["scorecard_coverage"] == {
        "scored": 2,
        "stale_over_90d": 0,
        "no_repo": 1,
        "no_scorecard": 0,
    }
    assert eco["weak_dependencies"] == {"total": 2, "direct": 2, "transitive": 0}
    assert eco["vulnerable_dependencies"] == {"total": 1, "direct": 1, "transitive": 0}

    shared = summary["shared_weak_points"]
    assert len(shared) == 1
    assert shared[0]["name"] == "shared-lib"
    assert shared[0]["weak_scorecard_versions"] == ["1.0.0", "2.0.0"]
    # OSV hit stays strictly isolated to 1.0.0, never propagated to 2.0.0.
    assert shared[0]["vulnerable_versions"] == {"1.0.0": ["GHSA-1111"]}


def test_scm_pom_normalization_and_parent_extraction():
    assert (
        normalize_scm_url("https://gitbox.apache.org/repos/asf?p=commons-lang.git")
        == "github.com/apache/commons-lang"
    )
    assert (
        normalize_scm_url("scm:git:git@github.com:FasterXML/jackson-databind.git")
        == "github.com/FasterXML/jackson-databind"
    )
    assert (
        normalize_scm_url("scm:git:https://github.com/FasterXML/jackson-databind.git")
        == "github.com/FasterXML/jackson-databind"
    )

    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <parent>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-parent</artifactId>
        <version>69</version>
      </parent>
      <scm>
        <connection>scm:git:https://gitbox.apache.org/repos/asf/commons-io.git</connection>
      </scm>
    </project>"""
    repo, parent, props = parse_pom_scm_and_parent(pom)
    assert repo == "github.com/apache/commons-io"
    assert parent == ("org.apache.commons", "commons-parent", "69")
    assert props["project.artifactId"] == "commons-io" if "project.artifactId" in props else True

    # Nested property defined in child POM should substitute into parent POM's <scm> template.
    child_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <parent>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-parent</artifactId>
        <version>98</version>
      </parent>
      <artifactId>commons-io</artifactId>
      <properties><commons.componentid>io</commons.componentid></properties>
    </project>"""
    parent_pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
      <properties><commons.repo.name>commons-${commons.componentid}</commons.repo.name></properties>
      <scm><url>https://github.com/apache/${commons.repo.name}.git</url></scm>
    </project>"""
    _, _, child_props = parse_pom_scm_and_parent(child_pom)
    resolved_repo, _, _ = parse_pom_scm_and_parent(parent_pom, inherited_props=child_props)
    assert resolved_repo == "github.com/apache/commons-io"

    # Unexpanded ${...} properties must never be emitted as literal repo names.
    assert normalize_scm_url("https://github.com/apache/${unmapped.prop}") is None


def test_prerelease_detection_and_default_version_fallback():
    assert is_prerelease_version("5.0.0.Alpha2")
    assert is_prerelease_version("3.0.0-beta3")
    assert is_prerelease_version("1.0.0.dev6")
    assert not is_prerelease_version("4.1.115.Final")
    assert not is_prerelease_version("2.23.1")

    client = SecurityDataClient()
    client._json_cache["https://api.deps.dev/v3/systems/maven/packages/io.netty%3Anetty-handler"] = {
        "versions": [
            {"versionKey": {"version": "4.1.115.Final"}, "isDefault": False},
            {"versionKey": {"version": "4.2.22.Final"}, "isDefault": False},
            {"versionKey": {"version": "4.2.9.Final"}, "isDefault": False},
            {"versionKey": {"version": "5.0.0.Alpha2"}, "isDefault": True},
        ]
    }
    assert client.fetch_default_version("MAVEN", "io.netty:netty-handler") == "4.2.22.Final"
    assert (
        client.fetch_default_version("MAVEN", "io.netty:netty-handler", allow_prerelease=True)
        == "5.0.0.Alpha2"
    )


def test_fetch_scorecard_uses_canonical_casing_with_raw_moved_repo_fallback():
    client = SecurityDataClient()
    client._canonical_repo_cache["github.com/fasterxml/jackson-databind"] = (
        "github.com/FasterXML/jackson-databind"
    )
    client._json_cache[
        "https://api.securityscorecards.dev/projects/github.com/FasterXML/jackson-databind"
    ] = {"score": 7.8, "date": "2026-12-10T00:00:00Z", "checks": []}
    sc = client.fetch_scorecard("github.com/fasterxml/jackson-databind")
    assert sc is not None
    assert sc.score == 7.8

    # Moved repo indexed only under older org name should still fall back cleanly
    client._canonical_repo_cache["github.com/square/okhttp"] = "github.com/lysine-dev/okhttp"
    client._json_cache[
        "https://api.securityscorecards.dev/projects/github.com/lysine-dev/okhttp"
    ] = None
    client._json_cache[
        "https://api.securityscorecards.dev/projects/github.com/square/okhttp"
    ] = {"score": 7.0, "date": "2024-04-22T00:00:00Z", "checks": []}
    moved_sc = client.fetch_scorecard("github.com/square/okhttp")
    assert moved_sc is not None
    assert moved_sc.score == 7.0

    ref = datetime(2026, 12, 22, tzinfo=timezone.utc)
    assert is_scorecard_stale(moved_sc.date, max_age_days=90, reference_now=ref) is True
    assert is_scorecard_stale(sc.date, max_age_days=90, reference_now=ref) is False

    # Alias lookup recovers moved org repos when canonical and raw IDs both 404.
    client._canonical_repo_cache["github.com/lysine-dev/okhttp"] = "github.com/lysine-dev/okhttp"
    client._json_cache["https://api.securityscorecards.dev/projects/github.com/lysine-dev/okhttp"] = None
    alias_sc = client.fetch_scorecard("github.com/lysine-dev/okhttp")
    assert alias_sc is not None
    assert alias_sc.score == 7.0


def test_no_graph_roots_excluded_from_clean_denominator():
    provider = FakeProvider(
        graphs={},
        repos={("MAVEN", "no-graph-root", "2.0.0"): "github.com/org/no-graph-root"},
        scorecards={"github.com/org/no-graph-root": ScorecardResult(score=8.5, checks={})},
        osv={},
    )
    root = analyze_root_package(provider, "MAVEN", "no-graph-root", "2.0.0")
    assert root.graph_status == "no_graph"
    summary = summarize_study([root])
    eco = summary["ecosystems"]["MAVEN"]
    assert eco["roots_analyzed"] == 1
    assert eco["roots_no_graph"] == 1
    assert eco["good_roots_count"] == 1
    assert eco["good_roots_with_graph"] == 0
    assert eco["good_roots_with_inherited_risk"] == 0


def test_urlopen_does_not_cache_429_as_404(monkeypatch):
    import io
    import urllib.error

    client = SecurityDataClient()
    calls = 0

    def fake_urlopen(req, timeout=15.0):
        nonlocal calls
        calls += 1
        raise urllib.error.HTTPError(
            req.full_url, 429, "Too Many Requests", {"Retry-After": "0"}, io.BytesIO(b"")
        )

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr("time.sleep", lambda _s: None)
    try:
        client._get_json("https://api.securityscorecards.dev/projects/github.com/org/repo")
        assert False, "Expected HTTPError on persistent 429"
    except urllib.error.HTTPError as exc:
        assert exc.code == 429
    assert calls == 3
    assert "https://api.securityscorecards.dev/projects/github.com/org/repo" not in client._json_cache


def test_fetch_version_with_graph_falls_back_to_newest_stable_with_graph():
    client = SecurityDataClient()
    client._json_cache["https://api.deps.dev/v3/systems/npm/packages/axios"] = {
        "versions": [
            {"versionKey": {"version": "1.21.0"}, "isDefault": False},
            {"versionKey": {"version": "1.22.0"}, "isDefault": False},
            {"versionKey": {"version": "1.23.0-rc.1"}, "isDefault": False},
            {"versionKey": {"version": "1.23.0"}, "isDefault": True},
        ]
    }
    # 1.23.0 lacks a graph yet; 1.22.0 has one (1.23.0-rc.1 is skipped as prerelease).
    client._json_cache[
        "https://api.deps.dev/v3/systems/npm/packages/axios/versions/1.23.0:dependencies"
    ] = None
    client._json_cache[
        "https://api.deps.dev/v3/systems/npm/packages/axios/versions/1.22.0:dependencies"
    ] = {
        "nodes": [{"versionKey": {"system": "NPM", "name": "axios", "version": "1.22.0"}, "relation": "SELF"}],
        "edges": [],
    }
    selected, fallback_from = client.fetch_version_with_graph("NPM", "axios")
    assert selected == "1.22.0"
    assert fallback_from == "1.23.0"

    # When no candidate has a graph, preserve preferred version without claiming fallback.
    client._json_cache[
        "https://api.deps.dev/v3/systems/npm/packages/axios/versions/1.22.0:dependencies"
    ] = None
    client._json_cache[
        "https://api.deps.dev/v3/systems/npm/packages/axios/versions/1.21.0:dependencies"
    ] = None
    selected_none, fallback_none = client.fetch_version_with_graph("NPM", "axios")
    assert selected_none == "1.23.0"
    assert fallback_none is None


def test_render_report_notes_version_fallback():
    from bear_pilot.cli import render_report

    provider = FakeProvider(
        graphs={
            ("NPM", "axios", "1.22.0"): (
                [
                    {"versionKey": {"system": "NPM", "name": "axios", "version": "1.22.0"}, "relation": "SELF"},
                    {"versionKey": {"system": "NPM", "name": "follow-redirects", "version": "1.15.9"}, "relation": "DIRECT"},
                ],
                [{"fromNode": 0, "toNode": 1}],
            )
        },
        repos={("NPM", "axios", "1.22.0"): "github.com/axios/axios"},
        scorecards={"github.com/axios/axios": ScorecardResult(score=7.4, checks={})},
        osv={},
    )
    root = analyze_root_package(
        provider, "NPM", "axios", "1.22.0", fallback_from_version="1.23.0"
    )
    summary = summarize_study([root])
    report = render_report([root], summary)
    assert "`1.22.0` (from `1.23.0`)" in report
    assert "Version Fallback Note:" in report
    assert "`axios` (`1.23.0` -> `1.22.0`)" in report


def test_scorecard_stale_404_retries_with_cache_buster(monkeypatch):
    import io
    import json
    import urllib.error

    client = SecurityDataClient()
    client._canonical_repo_cache["github.com/pytest-dev/pytest"] = "github.com/pytest-dev/pytest"
    seen_urls: list[str] = []

    class DummyResponse:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return self._payload

    def fake_urlopen(req, timeout=15.0):
        seen_urls.append(req.full_url)
        if "?t=" not in req.full_url:
            raise urllib.error.HTTPError(
                req.full_url, 404, "Not Found", {"Age": "335969"}, io.BytesIO(b"")
            )
        return DummyResponse(json.dumps({"score": 7.9, "checks": []}).encode("utf-8"))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    sc = client.fetch_scorecard("github.com/pytest-dev/pytest")
    assert sc is not None
    assert sc.score == 7.9
    assert len(seen_urls) == 2
    assert seen_urls[0] == "https://api.securityscorecards.dev/projects/github.com/pytest-dev/pytest"
    assert "?t=" in seen_urls[1]


def test_urlopen_retries_transient_urlerror(monkeypatch):
    import json
    import urllib.error

    client = SecurityDataClient()
    calls = 0

    class DummyResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return json.dumps({"ok": True}).encode("utf-8")

    def fake_urlopen(req, timeout=15.0):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise urllib.error.URLError(ConnectionResetError("reset"))
        return DummyResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setattr("time.sleep", lambda _s: None)
    assert client._get_json("https://api.deps.dev/v3/test") == {"ok": True}
    assert calls == 2
