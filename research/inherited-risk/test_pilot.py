# SPDX-License-Identifier: Apache-2.0
"""Offline regression cases for mistakes that would change research conclusions."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import pilot


def key(name, version="1.0", system="PYPI"):
    return {"system": system, "name": name, "version": version}


def graph_data():
    return {"nodes": [{"versionKey": key("root"), "relation": "SELF"},
                      {"versionKey": key("direct"), "relation": "DIRECT"},
                      {"versionKey": key("indirect"), "relation": "INDIRECT"}],
            "edges": [{"fromNode": 0, "toNode": 1}, {"fromNode": 1, "toNode": 2},
                      {"fromNode": 2, "toNode": 1}]}


class Identities(unittest.TestCase):
    def test_pypi_names_normalize_without_changing_version(self):
        self.assertEqual(pilot.purl(key("Some_Pkg.Name", "3.20.0")), "pkg:pypi/some-pkg-name@3.20.0")

    def test_scoped_npm_and_version_encoding(self):
        self.assertEqual(pilot.purl(key("@scope/package", "1.0+build", "NPM")), "pkg:npm/%40scope/package@1.0%2Bbuild")

    def test_dependency_url_preserves_capitalized_npm_name(self):
        npm_key = key("JSONStream", "1.3.5", "NPM")
        self.assertEqual(
            pilot.dependency_url(npm_key),
            "https://api.deps.dev/v3/systems/NPM/packages/JSONStream/versions/1.3.5",
        )
        self.assertEqual(pilot.canonical_name("NPM", "JSONStream"), "jsonstream")
        self.assertEqual(pilot.purl(npm_key), "pkg:npm/jsonstream@1.3.5")

    def test_dependency_url_handles_lowercase_npm_name(self):
        npm_key = key("express", "5.3.0", "NPM")
        self.assertEqual(
            pilot.dependency_url(npm_key),
            "https://api.deps.dev/v3/systems/NPM/packages/express/versions/5.3.0",
        )
        self.assertEqual(pilot.purl(npm_key), "pkg:npm/express@5.3.0")

    def test_dependency_url_preserves_scoped_npm_casing_and_url_encoding(self):
        npm_key = key("@Scope/Package-Name", "1.0+build", "NPM")
        self.assertEqual(
            pilot.dependency_url(npm_key),
            "https://api.deps.dev/v3/systems/NPM/packages/%40Scope%2FPackage-Name/versions/1.0%2Bbuild",
        )
        self.assertEqual(pilot.purl(npm_key), "pkg:npm/%40scope/package-name@1.0%2Bbuild")

    def test_dependency_url_preserves_non_npm_canonicalization(self):
        pypi_key = key("Some_Pkg.Name", "3.20.0", "PYPI")
        self.assertEqual(
            pilot.dependency_url(pypi_key),
            "https://api.deps.dev/v3/systems/PYPI/packages/some-pkg-name/versions/3.20.0",
        )
        self.assertEqual(pilot.canonical_name("OTHER", "MixedCase"), "mixedcase")
        self.assertEqual(
            pilot.dependency_url(key("MixedCase", "1.0", "OTHER")),
            "https://api.deps.dev/v3/systems/OTHER/packages/mixedcase/versions/1.0",
        )

    def test_collect_uses_original_npm_casing_for_deps_dev_urls(self):
        npm_key = key("JSONStream", "1.3.5", "NPM")
        deps_url = "https://api.deps.dev/v3/systems/NPM/packages/JSONStream/versions/1.3.5:dependencies"
        meta_url = "https://api.deps.dev/v3/systems/NPM/packages/JSONStream/versions/1.3.5"
        lower_deps_url = "https://api.deps.dev/v3/systems/NPM/packages/jsonstream/versions/1.3.5:dependencies"
        osv_url = "https://api.osv.dev/v1/querybatch"
        sc_url = pilot.scorecard_url("github.com/dominictarr/jsonstream")
        gp_url = pilot.project_url("github.com/dominictarr/jsonstream")
        ev = {"url": "", "http_status": 200, "error": None, "collected_at": "2026-12-08T00:00:00Z", "sha256": "abc"}
        responses = {
            lower_deps_url: {"status": "not_found", "evidence": {**ev, "url": lower_deps_url, "http_status": 404, "error": "HTTP 404"}, "data": None},
            deps_url: {
                "status": "ok",
                "evidence": {**ev, "url": deps_url},
                "data": {"nodes": [{"versionKey": npm_key, "relation": "SELF"}], "edges": []},
            },
            meta_url: {
                "status": "ok",
                "evidence": {**ev, "url": meta_url},
                "data": {"relatedProjects": [{"projectKey": {"id": "github.com/dominictarr/JSONStream"}, "relationType": "SOURCE_REPO"}]},
            },
            sc_url: {"status": "ok", "evidence": {**ev, "url": sc_url}, "data": {"score": 4.2, "checks": []}},
            gp_url: {
                "status": "ok",
                "evidence": {**ev, "url": gp_url},
                "data": {"scorecard": {"repository": {"name": "github.com/dominictarr/jsonstream"}}},
            },
            osv_url: {"status": "ok", "evidence": {**ev, "url": osv_url}, "data": {"results": [{}]}},
        }
        mock_http = MockHTTP(responses)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [npm_key]}))
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(json.dumps({"artifacts": [{"purl": "pkg:npm/jsonstream@1.3.5"}]}))
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}))
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=mock_http), \
                 patch.object(pilot, "artifact_metadata", return_value={"status": "ok", "registry_purl": "pkg:npm/jsonstream@1.3.5"}), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)
            saved = pilot.read_json(out_dir / "dataset.json")

        self.assertIn(deps_url, mock_http.calls)
        self.assertIn(meta_url, mock_http.calls)
        self.assertNotIn(lower_deps_url, mock_http.calls)
        self.assertEqual(saved["projects"][0]["status"], "ok")
        self.assertIn("pkg:npm/jsonstream@1.3.5", saved["packages"])
        self.assertEqual(saved["packages"]["pkg:npm/jsonstream@1.3.5"]["key"]["name"], "JSONStream")

    def test_collect_observes_mixed_case_npm_syft_purl(self):
        npm_key = key("JSONStream", "1.3.5", "NPM")
        pypi_key = key("requests", "2.32.3", "PYPI")
        missing_key = key("left-pad", "1.3.0", "NPM")
        unscanned_key = key("docopt", "0.6.2", "PYPI")
        ev = {"url": "", "http_status": 200, "error": None, "collected_at": "2026-12-10T00:00:00Z", "sha256": "abc"}
        responses = {
            pilot.dependency_url(npm_key) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {
                    "nodes": [
                        {"versionKey": npm_key, "relation": "SELF"},
                        {"versionKey": pypi_key, "relation": "DIRECT"},
                        {"versionKey": missing_key, "relation": "DIRECT"},
                        {"versionKey": unscanned_key, "relation": "DIRECT"},
                    ],
                    "edges": [
                        {"fromNode": 0, "toNode": 1},
                        {"fromNode": 0, "toNode": 2},
                        {"fromNode": 0, "toNode": 3},
                    ],
                },
            },
            pilot.dependency_url(npm_key): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            pilot.dependency_url(pypi_key): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            pilot.dependency_url(missing_key): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            pilot.dependency_url(unscanned_key): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            "https://api.osv.dev/v1/querybatch": {"status": "ok", "evidence": ev, "data": {"results": [{}, {}, {}, {}]}},
        }
        mock_http = MockHTTP(responses)
        artifacts = {
            "JSONStream": {"status": "ok", "registry_purl": "pkg:npm/jsonstream@1.3.5"},
            "requests": {"status": "ok", "registry_purl": "pkg:pypi/requests@2.32.3"},
            "left-pad": {"status": "ok", "registry_purl": "pkg:npm/left-pad@1.3.0"},
            "docopt": {"status": "unavailable", "reason": "No wheel"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [npm_key]}))
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(
                    json.dumps({
                        "artifacts": [
                            {"purl": "pkg:npm/JSONStream@1.3.5"},
                            {"purl": "pkg:pypi/requests@2.32.3"},
                        ]
                    })
                )
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}))
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=mock_http), \
                 patch.object(pilot, "artifact_metadata", side_effect=lambda http, pkg_key, dst: artifacts[pkg_key["name"]]), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)
            saved = pilot.read_json(out_dir / "dataset.json")

        self.assertIs(saved["packages"]["pkg:npm/jsonstream@1.3.5"]["syft_observed"], True)
        self.assertIs(saved["packages"]["pkg:pypi/requests@2.32.3"]["syft_observed"], True)
        self.assertIs(saved["packages"]["pkg:npm/left-pad@1.3.0"]["syft_observed"], False)
        self.assertIsNone(saved["packages"]["pkg:pypi/docopt@0.6.2"]["syft_observed"])

    def test_canonical_syft_purl_normalizes_npm_casing_only(self):
        self.assertEqual(pilot.canonical_syft_purl("pkg:npm/JSONStream@1.3.5"), "pkg:npm/jsonstream@1.3.5")
        self.assertEqual(
            pilot.canonical_syft_purl("pkg:npm/%40Scope/Package-Name@1.0%2Bbuild?vcs_url=https://example.com"),
            "pkg:npm/%40scope/package-name@1.0%2Bbuild",
        )
        self.assertEqual(
            pilot.canonical_syft_purl("pkg:npm/@Scope/Package-Name@1.0.0"),
            "pkg:npm/%40scope/package-name@1.0.0",
        )
        self.assertEqual(pilot.canonical_syft_purl("pkg:pypi/Requests@2.32.3"), "pkg:pypi/Requests@2.32.3")

    def test_conflicting_repository_metadata_stays_ambiguous(self):
        response = {"status": "ok", "data": {"relatedProjects": [
            {"projectKey": {"id": "github.com/a/project"}, "relationType": "SOURCE_REPO"},
            {"projectKey": {"id": "github.com/b/project"}, "relationType": "SOURCE_REPO"}]}}
        self.assertEqual(pilot.repository_mapping(response)["status"], "ambiguous")
        self.assertIsNone(pilot.repository_mapping(response)["repository"])

    def test_issue_tracker_is_not_a_source_repository(self):
        response = {"status": "ok", "data": {"relatedProjects": [
            {"projectKey": {"id": "github.com/a/project"}, "relationType": "ISSUE_TRACKER"}]}}
        self.assertIsNone(pilot.repository_mapping(response)["repository"])


class Graphs(unittest.TestCase):
    def test_cycles_terminate_with_shortest_depth(self):
        graph = pilot.normalize_graph(graph_data(), key("root"))
        self.assertEqual([n["depth"] for n in graph["nodes"]], [0, 1, 2])

    def test_shared_child_direct_from_root_has_depth_one(self):
        data = graph_data()
        data["edges"].append({"fromNode": 0, "toNode": 2})
        self.assertEqual(pilot.normalize_graph(data, key("root"))["nodes"][2]["depth"], 1)

    def test_negative_and_boolean_indices_are_rejected(self):
        for index in (-1, True, 3):
            data = graph_data()
            data["edges"][0]["toNode"] = index
            with self.assertRaises(ValueError):
                pilot.normalize_graph(data, key("root"))

    def test_wrong_release_is_rejected(self):
        with self.assertRaises(ValueError):
            pilot.normalize_graph(graph_data(), key("root", "2.0"))

    def test_unreachable_and_error_nodes_make_graph_partial(self):
        data = graph_data()
        data["edges"] = []
        data["nodes"][1]["errors"] = ["unresolved"]
        self.assertEqual(pilot.normalize_graph(data, key("root"))["status"], "partial")


class MissingData(unittest.TestCase):
    def test_zero_score_is_valid_but_missing_and_negative_are_not(self):
        self.assertEqual(pilot.scorecard_value({"status": "ok", "data": {"score": 0}}), 0)
        for value in (None, -1, 11, True, float("nan")):
            self.assertIsNone(pilot.scorecard_value({"status": "ok", "data": {"score": value}}))
        self.assertIsNone(pilot.scorecard_value({"status": "not_found", "data": None}))

    def test_empty_successful_osv_result_is_distinct_from_error(self):
        self.assertEqual(pilot.valid_osv_results({"status": "ok", "data": {"results": [{}]}}, 1), [{}])
        self.assertIsNone(pilot.valid_osv_results({"status": "error", "data": None}, 1))

    def test_truncated_paginated_and_wrong_length_results_are_unknown(self):
        for results in ([], [{"next_page_token": "more"}], [{"error": "bad"}], [{"vulns": [None]}]):
            self.assertIsNone(pilot.valid_osv_results({"status": "ok", "data": {"results": results}}, 1))

    def test_invalid_json_is_not_a_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = pilot.HTTP(tmp)
            client.fetch = lambda *args: (b"not JSON", {"error": None})
            self.assertEqual(client.json("https://example.invalid")["status"], "invalid")


class Analysis(unittest.TestCase):
    def dataset(self):
        graph = pilot.normalize_graph(graph_data(), key("root"))
        packages = {}
        for node in graph["nodes"]:
            name = node["key"]["name"]
            packages[node["purl"]] = {"key": node["key"], "mapping": {"repository": "github.com/test/" + name, "status": "mapped"},
                "osv": {"status": "unknown", "ids": None}, "artifact": {"status": "ok"}, "syft_observed": True}
        return {"collected_at": "2026-12-05T00:00:00Z", "projects": [graph], "packages": packages,
                "scorecards": {"github.com/test/root": {"status": "ok", "data": {"score": 8, "checks": [{"name": "Maintained", "score": -1}]}},
                               "github.com/test/direct": {"status": "not_found", "data": None},
                               "github.com/test/indirect": {"status": "ok", "data": {"score": 0, "checks": [{"name": "Maintained", "score": 0}]}}}}

    def test_unknown_is_not_low_score_or_no_advisory(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(self.dataset(), tmp, 7, 5)
        root = result["projects"][0]
        self.assertEqual((root["unknown_scores"], root["unknown_osv"], root["low_scoring_dependencies"]), (1, 2, 1))
        self.assertEqual(result["checks_by_root_ecosystem"]["PYPI"]["Maintained"]["assessed_repositories"], 1)

    def test_root_advisory_is_not_counted_as_inherited_risk(self):
        data = self.dataset()
        data["packages"]["pkg:pypi/root@1.0"]["osv"] = {"status": "ok", "ids": ["TEST-ROOT"]}
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(data, tmp, 7, 5)
        self.assertEqual(result["projects"][0]["osv_matched_dependencies"], 0)

    def test_partial_graph_is_excluded_from_sensitivity_denominator(self):
        data = self.dataset()
        data["projects"][0]["status"] = "partial"
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(data, tmp, 7, 5)
        self.assertEqual(result["projects"][0]["dependency_data_status"], "partial")
        self.assertTrue(all(row["eligible_roots"] == 0 for row in result["threshold_sensitivity"]))

    def test_depth_limit_excludes_indirect_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(self.dataset(), tmp, 7, 5, max_depth=1)
        self.assertEqual(result["projects"][0]["dependencies"], 1)
        self.assertEqual(result["projects"][0]["low_scoring_dependencies"], 0)

    def test_single_root_signal_is_not_labelled_shared(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(self.dataset(), tmp, 7, 5)
        self.assertEqual(result["shared_observed_signals"], [])

    def test_depth_stratification_separates_direct_and_transitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(self.dataset(), tmp, 7, 5)
        by_depth = result["projects"][0]["by_depth"]
        self.assertNotIn("0", by_depth)
        self.assertEqual(by_depth["1"]["dependencies"], 1)
        self.assertEqual(by_depth["1"]["unknown_scores"], 1)
        self.assertEqual(by_depth["1"]["unknown_osv"], 1)
        self.assertEqual(by_depth["1"]["low_scoring_dependencies"], 0)
        self.assertEqual(by_depth["2"]["dependencies"], 1)
        self.assertEqual(by_depth["2"]["low_scoring_dependencies"], 1)
        self.assertEqual(by_depth["2"]["unknown_scores"], 0)
        self.assertEqual(by_depth["2"]["unknown_osv"], 1)

    def test_depth_stratification_respects_max_depth(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(self.dataset(), tmp, 7, 5, max_depth=1)
        by_depth = result["projects"][0]["by_depth"]
        self.assertEqual(list(by_depth.keys()), ["1"])
        self.assertEqual(by_depth["1"]["dependencies"], 1)

    def test_depth_metrics_match_aggregate_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(self.dataset(), tmp, 7, 5)
        project = result["projects"][0]
        by_depth = project["by_depth"]
        for field in (
            "dependencies",
            "low_scoring_dependencies",
            "osv_matched_dependencies",
            "unknown_scores",
            "unknown_osv",
            "syft_unobserved_dependencies",
            "syft_not_evaluated_dependencies",
        ):
            self.assertEqual(
                sum(item[field] for item in by_depth.values()),
                project[field],
            )

    def test_max_depth_filters_scorecard_check_summary(self):
        data = self.dataset()
        data["scorecards"]["github.com/test/root"] = {
            "status": "ok",
            "data": {
                "score": 8,
                "checks": [{"name": "RootCheck", "score": 8}],
            },
        }
        data["scorecards"]["github.com/test/direct"] = {
            "status": "ok",
            "data": {
                "score": 7,
                "checks": [{"name": "DirectCheck", "score": 7}],
            },
        }
        data["scorecards"]["github.com/test/indirect"] = {
            "status": "ok",
            "data": {
                "score": 0,
                "checks": [{"name": "IndirectCheck", "score": 0}],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(
                data, tmp, 7, 5, max_depth=1
            )
        checks = result["checks_by_root_ecosystem"]["PYPI"]
        self.assertIn("RootCheck", checks)
        self.assertIn("DirectCheck", checks)
        self.assertNotIn("IndirectCheck", checks)

    def test_unreachable_node_excluded_from_scorecard_check_summary_without_max_depth(self):
        graph = pilot.normalize_graph(
            {
                "nodes": [
                    {"versionKey": key("root"), "relation": "SELF"},
                    {"versionKey": key("direct"), "relation": "DIRECT"},
                    {"versionKey": key("orphan"), "relation": "INDIRECT"},
                ],
                "edges": [{"fromNode": 0, "toNode": 1}],
            },
            key("root"),
        )
        self.assertIsNone(graph["nodes"][2]["depth"])
        packages = {
            node["purl"]: {
                "key": node["key"],
                "mapping": {"repository": "github.com/test/" + node["key"]["name"], "status": "mapped"},
                "osv": {"status": "ok", "ids": []},
                "artifact": {"status": "ok"},
                "syft_observed": True,
            }
            for node in graph["nodes"]
        }
        data = {
            "collected_at": "2026-12-05T00:00:00Z",
            "projects": [graph],
            "packages": packages,
            "scorecards": {
                "github.com/test/root": {
                    "status": "ok",
                    "data": {"score": 8, "checks": [{"name": "RootCheck", "score": 8}]},
                },
                "github.com/test/direct": {
                    "status": "ok",
                    "data": {"score": 7, "checks": [{"name": "DirectCheck", "score": 7}]},
                },
                "github.com/test/orphan": {
                    "status": "ok",
                    "data": {"score": 2, "checks": [{"name": "OrphanCheck", "score": 2}]},
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(data, tmp, 7, 5, max_depth=None)
        checks = result["checks_by_root_ecosystem"]["PYPI"]
        self.assertIn("RootCheck", checks)
        self.assertIn("DirectCheck", checks)
        self.assertNotIn("OrphanCheck", checks)

    def test_depth_keys_are_sorted_numerically_in_serialized_json(self):
        nodes = [{"versionKey": key("root"), "relation": "SELF"}]
        for depth in range(1, 11):
            relation = "DIRECT" if depth == 1 else "INDIRECT"
            nodes.append({"versionKey": key(f"dep{depth}"), "relation": relation})
        edges = [{"fromNode": index, "toNode": index + 1} for index in range(10)]
        graph = pilot.normalize_graph({"nodes": nodes, "edges": edges}, key("root"))
        packages = {
            node["purl"]: {
                "key": node["key"],
                "mapping": {"repository": None, "status": "unmapped"},
                "osv": {"status": "ok", "ids": []},
                "artifact": {"status": "ok"},
                "syft_observed": True,
            }
            for node in graph["nodes"]
        }
        data = {
            "collected_at": "2026-12-06T00:00:00Z",
            "projects": [graph],
            "packages": packages,
            "scorecards": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            pilot.analyze_dataset(data, tmp, 7, 5)
            with open(Path(tmp) / "analysis.json", encoding="utf-8") as file:
                saved = json.load(file)
        depths = list(saved["projects"][0]["by_depth"].keys())
        self.assertEqual(
            depths,
            [str(depth) for depth in range(1, 11)],
        )

    def test_missing_dependency_graph_is_distinct_from_empty_graph(self):
        empty_graph = pilot.normalize_graph(
            {"nodes": [{"versionKey": key("empty"), "relation": "SELF"}], "edges": []},
            key("empty"),
        )
        missing_graph = {
            "root": "pkg:pypi/missing@1.0",
            "status": "not_found",
            "nodes": [],
            "edges": [],
            "errors": ["Dependency graph unavailable"],
        }
        data = {
            "collected_at": "2026-12-08T00:00:00Z",
            "projects": [empty_graph, missing_graph],
            "packages": {
                "pkg:pypi/empty@1.0": {
                    "key": key("empty"),
                    "mapping": {"repository": "github.com/test/empty", "status": "mapped"},
                    "osv": {"status": "ok", "ids": []},
                    "artifact": {"status": "ok"},
                    "syft_observed": True,
                }
            },
            "scorecards": {
                "github.com/test/empty": {"status": "ok", "data": {"score": 8, "checks": []}},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(data, tmp, 7, 5)
            report = (Path(tmp) / "report.txt").read_text(encoding="utf-8")

        empty_row, missing_row = result["projects"]
        self.assertEqual(empty_row["graph_status"], "ok")
        self.assertEqual(empty_row["dependency_data_status"], "complete")
        self.assertEqual(empty_row["dependencies"], 0)
        self.assertEqual(empty_row["unknown_scores"], 0)
        self.assertEqual(empty_row["by_depth"], {})

        self.assertEqual(missing_row["graph_status"], "not_found")
        self.assertEqual(missing_row["dependency_data_status"], "unavailable")
        for field in (
            "dependencies",
            "direct",
            "transitive",
            "low_scoring_dependencies",
            "osv_matched_dependencies",
            "unknown_scores",
            "unknown_osv",
            "syft_unobserved_dependencies",
            "syft_not_evaluated_dependencies",
            "by_depth",
        ):
            self.assertIsNone(missing_row[field])
        self.assertIn("pkg:pypi/missing@1.0 | not_found | None | unknown | unknown | unknown | unknown/unknown", report)
        self.assertIn("pkg:pypi/empty@1.0 | ok | 8 | 0 (0/0) | 0 | 0 | 0/0", report)

    def test_unavailable_graph_aggregates_do_not_treat_missing_as_clean(self):
        data = self.dataset()
        data["projects"].append({
            "root": "pkg:pypi/unavailable@1.0",
            "status": "error",
            "nodes": [],
            "edges": [],
            "errors": ["Dependency graph unavailable"],
        })
        data["packages"]["pkg:pypi/unavailable@1.0"] = {
            "key": key("unavailable"),
            "mapping": {"repository": "github.com/test/unavailable", "status": "mapped"},
            "osv": {"status": "ok", "ids": []},
            "artifact": {"status": "ok"},
            "syft_observed": True,
        }
        data["scorecards"]["github.com/test/unavailable"] = {
            "status": "ok",
            "data": {"score": 9.0, "checks": []},
        }
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(data, tmp, 7, 5)

        unavailable_row = result["projects"][1]
        self.assertEqual(unavailable_row["repository_score"], 9.0)
        self.assertEqual(unavailable_row["graph_status"], "error")
        self.assertEqual(unavailable_row["dependency_data_status"], "unavailable")
        self.assertIsNone(unavailable_row["dependencies"])
        self.assertEqual(result["coverage"]["projects"], 2)
        self.assertEqual(result["coverage"]["graph_status"], {"ok": 1, "error": 1})
        self.assertEqual(result["coverage"]["unavailable_dependency_graphs"], 1)
        self.assertTrue(all(row["eligible_roots"] == 1 for row in result["threshold_sensitivity"]))
        self.assertTrue(all(row["unavailable_graph_roots"] == 1 for row in result["threshold_sensitivity"]))

    def test_ok_status_with_no_nodes_is_treated_as_unavailable(self):
        data = {
            "collected_at": "2026-12-08T00:00:00Z",
            "projects": [{"root": "pkg:pypi/malformed@1.0", "status": "ok", "nodes": [], "edges": []}],
            "packages": {},
            "scorecards": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(data, tmp, 7, 5)
        row = result["projects"][0]
        self.assertEqual(row["dependency_data_status"], "unavailable")
        self.assertIsNone(row["dependencies"])
        self.assertIsNone(row["unknown_scores"])
        self.assertEqual(result["coverage"]["unavailable_dependency_graphs"], 1)
        self.assertTrue(all(item["eligible_roots"] == 0 for item in result["threshold_sensitivity"]))

    def test_unavailable_artifact_is_not_counted_as_syft_unobserved(self):
        data = self.dataset()
        direct = data["projects"][0]["nodes"][1]["purl"]
        data["packages"][direct]["artifact"] = {"status": "unavailable"}
        data["packages"][direct]["syft_observed"] = None
        with tempfile.TemporaryDirectory() as tmp:
            result = pilot.analyze_dataset(data, tmp, 7, 5)
        project = result["projects"][0]
        depth = project["by_depth"]["1"]
        self.assertEqual(project["syft_unobserved_dependencies"], 0)
        self.assertEqual(project["syft_not_evaluated_dependencies"], 1)
        self.assertEqual(depth["syft_unobserved_dependencies"], 0)
        self.assertEqual(depth["syft_not_evaluated_dependencies"], 1)
        self.assertEqual(result["coverage"]["syft_observed"], 2)
        self.assertEqual(result["coverage"]["syft_unobserved"], 0)
        self.assertEqual(result["coverage"]["syft_not_evaluated"], 1)

    def test_legacy_false_for_unavailable_artifact_is_treated_as_unknown(self):
        package = {
            "artifact": {"status": "error"},
            "syft_observed": False,
        }
        self.assertIsNone(pilot.syft_observation(package))

    def test_syft_observation_distinguishes_all_three_states(self):
        self.assertIs(
            pilot.syft_observation({
                "artifact": {"status": "ok"},
                "syft_observed": True,
            }),
            True,
        )
        self.assertIs(
            pilot.syft_observation({
                "artifact": {"status": "ok"},
                "syft_observed": False,
            }),
            False,
        )
        self.assertIsNone(
            pilot.syft_observation({
                "artifact": {"status": "unavailable"},
                "syft_observed": None,
            })
        )


class NpmArchiveRoots(unittest.TestCase):
    def make_archive(self, entries):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, content in entries:
                info = tarfile.TarInfo(name)
                if content is None:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    archive.addfile(info)
                else:
                    info.size = len(content)
                    archive.addfile(info, io.BytesIO(content))
        return buffer.getvalue()

    def run_artifact_metadata(self, tmp, archive_blob, name="@types/node"):
        tarball_url = "https://registry.npmjs.org/test-package/-/test-package-1.0.0.tgz"
        registry = {
            "status": "ok",
            "data": {
                "dist": {
                    "tarball": tarball_url,
                    "shasum": hashlib.sha1(archive_blob).hexdigest(),
                },
                "version": "1.0.0",
            },
        }

        class FakeHTTP:
            def json(self, url):
                return registry

            def fetch(self, url):
                return archive_blob, {"error": None, "url": url}

        return pilot.artifact_metadata(
            FakeHTTP(),
            key(name, "1.0.0", "NPM"),
            Path(tmp) / "metadata",
        )

    def test_accepts_standard_package_root(self):
        blob = self.make_archive([("package/package.json", b'{"name":"pkg","version":"1.0.0"}')])
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_artifact_metadata(tmp, blob, name="pkg")
            self.assertEqual(result["status"], "ok")
            self.assertEqual(
                (Path(tmp) / "metadata" / "node_modules" / "package" / "package.json").read_bytes(),
                b'{"name":"pkg","version":"1.0.0"}',
            )

    def test_accepts_package_specific_root_such_as_node(self):
        blob = self.make_archive([("node/package.json", b'{"name":"@types/node","version":"1.0.0"}')])
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_artifact_metadata(tmp, blob, name="@types/node")
            self.assertEqual(result["status"], "ok")
            self.assertEqual(
                (Path(tmp) / "metadata" / "node_modules" / "package" / "package.json").read_bytes(),
                b'{"name":"@types/node","version":"1.0.0"}',
            )

    def test_rejects_multiple_top_level_roots(self):
        blob = self.make_archive([
            ("package/package.json", b'{"name":"pkg","version":"1.0.0"}'),
            ("extra/README.md", b"hi"),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "single npm archive root"):
                self.run_artifact_metadata(tmp, blob)

    def test_rejects_missing_or_multiple_manifests(self):
        missing_blob = self.make_archive([("package/index.js", b"console.log(1)")])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "single npm archive root"):
                self.run_artifact_metadata(tmp, missing_blob)

    def test_rejects_unsafe_member_paths(self):
        for unsafe_name in ("../evil/package.json", "/abs/package.json", "pkg\\package.json", "./package/package.json"):
            blob = self.make_archive([(unsafe_name, b'{"name":"pkg"}')])
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(ValueError, "Unsafe npm archive member path"):
                    self.run_artifact_metadata(tmp, blob)

    def test_rejects_non_regular_file_manifest(self):
        blob = self.make_archive([("package/package.json", None)])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "Expected bounded npm package.json"):
                self.run_artifact_metadata(tmp, blob)


class MockHTTP:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def json(self, url, payload=None):
        self.calls.append(url)
        return self.responses[url]


class ScorecardCasingRecovery(unittest.TestCase):
    def evidence(self, url, http_status):
        return {"url": url, "http_status": http_status, "error": None if http_status == 200 else f"HTTP {http_status}",
                "collected_at": "2026-12-08T00:00:00Z", "sha256": "abc"}

    def ok_scorecard(self, url, score=2.1, checks=None, date=None, repo=None):
        data = {"score": score, "checks": checks or [{"name": "Maintained", "score": 0}]}
        if date is not None:
            data["date"] = date
        if repo is not None:
            data["repo"] = {"name": repo} if isinstance(repo, str) else repo
        return {"status": "ok", "evidence": self.evidence(url, 200), "data": data}

    def not_found(self, url):
        return {"status": "not_found", "evidence": self.evidence(url, 404), "data": None}

    def test_lowercase_lookup_succeeds_without_recovery(self):
        repo = "github.com/expressjs/express"
        sc_url = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        http = MockHTTP({
            sc_url: self.ok_scorecard(sc_url, score=8.9, date="2026-12-01", repo=repo),
            gp_url: {
                "status": "ok",
                "evidence": self.evidence(gp_url, 200),
                "data": {"scorecard": {"repository": {"name": repo}}},
            },
        })
        result = pilot.fetch_scorecard(http, repo)

        self.assertEqual(http.calls, [sc_url, gp_url])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(pilot.scorecard_value(result), 8.9)
        self.assertTrue(result["casing_recovery"]["attempted"])
        self.assertFalse(result["casing_recovery"]["retry_attempted"])
        self.assertEqual(result["casing_recovery"]["selected"], "initial")
        self.assertEqual(result["casing_recovery"]["selection_reason"], "canonical_repository_identical")
        self.assertEqual(result["casing_recovery"]["get_project_status"], "ok")
        self.assertEqual(result["casing_recovery"]["original_repository"], repo)
        self.assertIsNone(result["casing_recovery"]["retry_result"])

    def test_lowercase_404_recovers_with_original_casing_and_ignores_get_project_score(self):
        repo = "github.com/chalker/safer-buffer"
        original_repo = "github.com/ChALkeR/safer-buffer"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        sc_orig = pilot.scorecard_url(original_repo)
        http = MockHTTP({
            sc_lower: self.not_found(sc_lower),
            gp_url: {
                "status": "ok",
                "evidence": self.evidence(gp_url, 200),
                "data": {
                    "projectKey": {"id": repo},
                    "scorecard": {
                        "date": "2024-01-01T00:00:00Z",
                        "repository": {"name": original_repo},
                        "overallScore": 9.9,
                    },
                },
            },
            sc_orig: self.ok_scorecard(sc_orig, score=2.1),
        })

        result = pilot.fetch_scorecard(http, repo)
        self.assertEqual(http.calls, [sc_lower, gp_url, sc_orig])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(pilot.scorecard_value(result), 2.1)
        self.assertEqual(result["evidence"]["url"], sc_orig)
        recovery = result["casing_recovery"]
        self.assertTrue(recovery["attempted"])
        self.assertTrue(recovery["retry_attempted"])
        self.assertEqual(recovery["initial_result"]["status"], "not_found")
        self.assertIsNone(recovery["initial_result"]["score"])
        self.assertEqual(recovery["get_project_status"], "ok")
        self.assertEqual(recovery["original_repository"], original_repo)
        self.assertEqual(recovery["retry_result"]["status"], "ok")
        self.assertEqual(recovery["retry_result"]["score"], 2.1)

        # Verify analyze_dataset picks up recovered score from the lowercase key.
        graph = pilot.normalize_graph(graph_data(), key("root"))
        packages = {}
        for node in graph["nodes"]:
            node_repo = repo if node["key"]["name"] == "direct" else "github.com/test/" + node["key"]["name"]
            packages[node["purl"]] = {
                "key": node["key"],
                "mapping": {"repository": node_repo, "status": "mapped"},
                "osv": {"status": "ok", "ids": []},
                "artifact": {"status": "ok"},
                "syft_observed": True,
            }
        data = {
            "collected_at": "2026-12-08T00:00:00Z",
            "projects": [graph],
            "packages": packages,
            "scorecards": {
                "github.com/test/root": self.ok_scorecard(pilot.scorecard_url("github.com/test/root"), score=8.0),
                repo: result,
                "github.com/test/indirect": self.ok_scorecard(pilot.scorecard_url("github.com/test/indirect"), score=7.5),
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            analysis = pilot.analyze_dataset(data, tmp, 7, 5)
        project = analysis["projects"][0]
        self.assertEqual(project["unknown_scores"], 0)
        self.assertEqual(project["low_scoring_dependencies"], 1)
        self.assertEqual(project["by_depth"]["1"]["low_scoring_dependencies"], 1)

    def test_get_project_without_original_repository_name_skips_retry(self):
        repo = "github.com/test/missing-name"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        http = MockHTTP({
            sc_lower: self.not_found(sc_lower),
            gp_url: {"status": "ok", "evidence": self.evidence(gp_url, 200), "data": {"projectKey": {"id": repo}, "scorecard": {}}},
        })
        result = pilot.fetch_scorecard(http, repo)

        self.assertEqual(http.calls, [sc_lower, gp_url])
        self.assertEqual(result["status"], "not_found")
        self.assertIsNone(pilot.scorecard_value(result))
        self.assertTrue(result["casing_recovery"]["attempted"])
        self.assertFalse(result["casing_recovery"]["retry_attempted"])
        self.assertEqual(result["casing_recovery"]["get_project_status"], "ok")
        self.assertIsNone(result["casing_recovery"]["original_repository"])
        self.assertIsNone(result["casing_recovery"]["retry_result"])

    def test_get_project_failure_preserves_not_found_without_retry(self):
        repo = "github.com/test/gp-error"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        http = MockHTTP({
            sc_lower: self.not_found(sc_lower),
            gp_url: {"status": "error", "evidence": self.evidence(gp_url, 503), "data": None},
        })
        result = pilot.fetch_scorecard(http, repo)

        self.assertEqual(http.calls, [sc_lower, gp_url])
        self.assertEqual(result["status"], "not_found")
        self.assertIsNone(pilot.scorecard_value(result))
        self.assertTrue(result["casing_recovery"]["attempted"])
        self.assertFalse(result["casing_recovery"]["retry_attempted"])
        self.assertEqual(result["casing_recovery"]["get_project_status"], "error")
        self.assertIsNone(result["casing_recovery"]["original_repository"])
        self.assertIsNone(result["casing_recovery"]["retry_result"])

    def test_identical_casing_does_not_retry_scorecard(self):
        repo = "github.com/test/same-case"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        http = MockHTTP({
            sc_lower: self.not_found(sc_lower),
            gp_url: {
                "status": "ok",
                "evidence": self.evidence(gp_url, 200),
                "data": {"scorecard": {"repository": {"name": repo}, "overallScore": 6.0}},
            },
        })
        result = pilot.fetch_scorecard(http, repo)

        self.assertEqual(http.calls, [sc_lower, gp_url])
        self.assertEqual(result["status"], "not_found")
        self.assertIsNone(pilot.scorecard_value(result))
        self.assertTrue(result["casing_recovery"]["attempted"])
        self.assertFalse(result["casing_recovery"]["retry_attempted"])
        self.assertEqual(result["casing_recovery"]["original_repository"], repo)
        self.assertIsNone(result["casing_recovery"]["retry_result"])

    def test_retry_also_returns_404_preserves_unknown_and_both_outcomes(self):
        repo = "github.com/raynos/function-bind"
        original_repo = "github.com/Raynos/function-bind"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        sc_orig = pilot.scorecard_url(original_repo)
        http = MockHTTP({
            sc_lower: self.not_found(sc_lower),
            gp_url: {
                "status": "ok",
                "evidence": self.evidence(gp_url, 200),
                "data": {"scorecard": {"repository": {"name": original_repo}, "overallScore": 4.5}},
            },
            sc_orig: self.not_found(sc_orig),
        })
        result = pilot.fetch_scorecard(http, repo)

        self.assertEqual(http.calls, [sc_lower, gp_url, sc_orig])
        self.assertEqual(result["status"], "not_found")
        self.assertIsNone(pilot.scorecard_value(result))
        recovery = result["casing_recovery"]
        self.assertTrue(recovery["attempted"])
        self.assertTrue(recovery["retry_attempted"])
        self.assertEqual(recovery["initial_result"]["status"], "not_found")
        self.assertEqual(recovery["initial_result"]["evidence"]["url"], sc_lower)
        self.assertEqual(recovery["retry_result"]["status"], "not_found")
        self.assertEqual(recovery["retry_result"]["evidence"]["url"], sc_orig)
        self.assertIsNone(recovery["retry_result"]["score"])

    def test_non_404_scorecard_error_does_not_trigger_recovery(self):
        repo = "github.com/test/server-error"
        sc_lower = pilot.scorecard_url(repo)
        for status, http_code in (("error", 500), ("invalid", 200)):
            http = MockHTTP({
                sc_lower: {"status": status, "evidence": self.evidence(sc_lower, http_code), "data": None},
            })
            result = pilot.fetch_scorecard(http, repo)
            self.assertEqual(http.calls, [sc_lower])
            self.assertEqual(result["status"], status)
            self.assertIsNone(pilot.scorecard_value(result))
            self.assertFalse(result["casing_recovery"]["attempted"])
            self.assertFalse(result["casing_recovery"]["retry_attempted"])
            self.assertIsNone(result["casing_recovery"]["get_project_status"])

    def test_different_repository_or_host_does_not_retry(self):
        repo = "github.com/chalker/safer-buffer"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        for candidate, expected_orig in (
            ("github.com/other/safer-buffer", "github.com/other/safer-buffer"),
            ("gitlab.com/ChALkeR/safer-buffer", None),
        ):
            http = MockHTTP({
                sc_lower: self.not_found(sc_lower),
                gp_url: {
                    "status": "ok",
                    "evidence": self.evidence(gp_url, 200),
                    "data": {"scorecard": {"repository": {"name": candidate}, "overallScore": 5.0}},
                },
            })
            result = pilot.fetch_scorecard(http, repo)
            self.assertEqual(http.calls, [sc_lower, gp_url])
            self.assertEqual(result["status"], "not_found")
            self.assertIsNone(pilot.scorecard_value(result))
            self.assertTrue(result["casing_recovery"]["attempted"])
            self.assertFalse(result["casing_recovery"]["retry_attempted"])
            self.assertEqual(result["casing_recovery"]["original_repository"], expected_orig)
            self.assertIsNone(result["casing_recovery"]["retry_result"])

    def test_stale_lowercase_ok_recovers_newer_canonical_result(self):
        repo = "github.com/microsoft/tslib"
        canonical_repo = "github.com/Microsoft/tslib"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        sc_canon = pilot.scorecard_url(canonical_repo)
        http = MockHTTP({
            sc_lower: self.ok_scorecard(sc_lower, score=3.5, date="2024-01-15", repo=repo),
            gp_url: {
                "status": "ok",
                "evidence": self.evidence(gp_url, 200),
                "data": {"scorecard": {"repository": {"name": canonical_repo}}},
            },
            sc_canon: self.ok_scorecard(
                sc_canon,
                score=8.2,
                date="2026-11-30",
                repo=canonical_repo,
                checks=[{"name": "Maintained", "score": 10}],
            ),
        })

        result = pilot.fetch_scorecard(http, repo)
        self.assertEqual(http.calls, [sc_lower, gp_url, sc_canon])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(pilot.scorecard_value(result), 8.2)
        self.assertEqual(result["evidence"]["url"], sc_canon)
        recovery = result["casing_recovery"]
        self.assertTrue(recovery["attempted"])
        self.assertTrue(recovery["retry_attempted"])
        self.assertEqual(recovery["selected"], "retry")
        self.assertEqual(recovery["selection_reason"], "canonical_result_newer")
        self.assertEqual(recovery["original_repository"], canonical_repo)
        self.assertEqual(recovery["initial_result"]["score"], 3.5)
        self.assertEqual(recovery["initial_result"]["date"], "2024-01-15")
        self.assertEqual(recovery["initial_result"]["repository"], repo)
        self.assertEqual(recovery["initial_result"]["evidence"]["url"], sc_lower)
        self.assertEqual(recovery["retry_result"]["score"], 8.2)
        self.assertEqual(recovery["retry_result"]["date"], "2026-11-30")
        self.assertEqual(recovery["retry_result"]["repository"], canonical_repo)
        self.assertEqual(recovery["retry_result"]["evidence"]["url"], sc_canon)

    def test_current_or_newer_lowercase_ok_keeps_initial_when_canonical_is_not_newer(self):
        repo = "github.com/qix-/color"
        canonical_repo = "github.com/Qix-/color"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        sc_canon = pilot.scorecard_url(canonical_repo)
        for canon_date in ("2025-05-01", "2026-12-01"):
            http = MockHTTP({
                sc_lower: self.ok_scorecard(sc_lower, score=7.4, date="2026-12-01", repo=repo),
                gp_url: {
                    "status": "ok",
                    "evidence": self.evidence(gp_url, 200),
                    "data": {"scorecard": {"repository": {"name": canonical_repo}}},
                },
                sc_canon: self.ok_scorecard(sc_canon, score=4.0, date=canon_date, repo=canonical_repo),
            })
            result = pilot.fetch_scorecard(http, repo)
            self.assertEqual(http.calls, [sc_lower, gp_url, sc_canon])
            self.assertEqual(pilot.scorecard_value(result), 7.4)
            self.assertEqual(result["evidence"]["url"], sc_lower)
            self.assertEqual(result["casing_recovery"]["selected"], "initial")
            self.assertEqual(result["casing_recovery"]["selection_reason"], "initial_result_current_or_newer")
            self.assertEqual(result["casing_recovery"]["retry_result"]["score"], 4.0)

    def test_canonical_retry_validation_rejects_mismatch_malformed_or_failed_responses(self):
        repo = "github.com/reactivex/rxjs"
        canonical_repo = "github.com/ReactiveX/RxJS"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        sc_canon = pilot.scorecard_url(canonical_repo)
        cases = [
            (
                self.ok_scorecard(sc_canon, score=9.5, date="2026-12-01", repo="github.com/other/rxjs"),
                "canonical_retry_repository_mismatch",
            ),
            (
                self.ok_scorecard(sc_canon, score=9.5, date="not-a-date", repo=canonical_repo),
                "canonical_result_undated",
            ),
            (
                {"status": "ok", "evidence": self.evidence(sc_canon, 200), "data": {"score": 9.5, "date": "2026-12-01", "checks": "bad"}},
                "canonical_retry_invalid_checks",
            ),
            (
                {"status": "ok", "evidence": self.evidence(sc_canon, 200), "data": {"score": 9.5, "date": "2026-12-01", "checks": [{"score": 5}]}},
                "canonical_retry_invalid_checks",
            ),
            (
                self.not_found(sc_canon),
                "canonical_retry_status_not_found",
            ),
            (
                {"status": "error", "evidence": self.evidence(sc_canon, 503), "data": None},
                "canonical_retry_status_error",
            ),
        ]
        for retry_payload, expected_reason in cases:
            http = MockHTTP({
                sc_lower: self.ok_scorecard(sc_lower, score=6.1, date="2024-02-01", repo=repo),
                gp_url: {
                    "status": "ok",
                    "evidence": self.evidence(gp_url, 200),
                    "data": {"scorecard": {"repository": {"name": canonical_repo}}},
                },
                sc_canon: retry_payload,
            })
            result = pilot.fetch_scorecard(http, repo)
            self.assertEqual(pilot.scorecard_value(result), 6.1)
            self.assertEqual(result["evidence"]["url"], sc_lower)
            self.assertEqual(result["casing_recovery"]["selected"], "initial")
            self.assertEqual(result["casing_recovery"]["selection_reason"], expected_reason)

    def test_ok_initial_with_unavailable_get_project_preserves_initial_without_retry(self):
        repo = "github.com/microsoft/tslib"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        for gp_payload in (
            {"status": "error", "evidence": self.evidence(gp_url, 503), "data": None},
            {"status": "ok", "evidence": self.evidence(gp_url, 200), "data": {"scorecard": {}}},
        ):
            http = MockHTTP({
                sc_lower: self.ok_scorecard(sc_lower, score=6.5, date="2024-02-01", repo=repo),
                gp_url: gp_payload,
            })
            result = pilot.fetch_scorecard(http, repo)
            self.assertEqual(http.calls, [sc_lower, gp_url])
            self.assertEqual(pilot.scorecard_value(result), 6.5)
            self.assertFalse(result["casing_recovery"]["retry_attempted"])
            self.assertEqual(result["casing_recovery"]["selected"], "initial")
            self.assertEqual(result["casing_recovery"]["selection_reason"], "canonical_repository_unavailable")

    def test_fetch_scorecard_reuses_cached_http_responses_without_refetching(self):
        repo = "github.com/microsoft/tslib"
        canonical_repo = "github.com/Microsoft/tslib"
        sc_lower = pilot.scorecard_url(repo)
        gp_url = pilot.project_url(repo)
        sc_canon = pilot.scorecard_url(canonical_repo)
        bodies = {
            sc_lower: json.dumps({"score": 3.5, "date": "2024-01-15", "repo": {"name": repo}, "checks": []}).encode(),
            gp_url: json.dumps({"scorecard": {"repository": {"name": canonical_repo}}}).encode(),
            sc_canon: json.dumps({"score": 8.2, "date": "2026-11-30", "repo": {"name": canonical_repo}, "checks": []}).encode(),
        }
        calls = []

        class FakeResponse:
            def __init__(self, body):
                self.status = 200
                self._body = body

            def read(self, limit=None):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(request, timeout=30):
            calls.append(request.full_url)
            return FakeResponse(bodies[request.full_url])

        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp) / "raw"
            with patch.object(pilot, "urlopen", side_effect=fake_urlopen):
                first = pilot.fetch_scorecard(pilot.HTTP(raw_dir), repo)
            self.assertEqual(calls, [sc_lower, gp_url, sc_canon])
            with patch.object(pilot, "urlopen", side_effect=AssertionError("unexpected upstream fetch")):
                second = pilot.fetch_scorecard(pilot.HTTP(raw_dir), repo)

        self.assertEqual(first, second)
        self.assertEqual(pilot.scorecard_value(second), 8.2)
        self.assertEqual(second["casing_recovery"]["selection_reason"], "canonical_result_newer")


class EncodingAndLineEndings(unittest.TestCase):
    def fixture_dataset(self, root_name="pkg:pypi/café-α@1.0"):
        graph = pilot.normalize_graph(graph_data(), key("root"))
        graph["root"] = root_name
        packages = {
            node["purl"]: {
                "key": node["key"],
                "mapping": {"repository": None, "status": "unknown"},
                "metadata": {},
                "osv": {"status": "ok", "ids": [], "evidence": {}},
                "artifact": {"status": "ok"},
                "syft_observed": True,
            }
            for node in graph["nodes"]
        }
        return {
            "collected_at": "2026-12-08T00:00:00Z",
            "projects": [graph],
            "packages": packages,
            "scorecards": {},
        }

    def test_report_and_analysis_use_utf8_and_lf_with_non_ascii(self):
        data = self.fixture_dataset()
        with tempfile.TemporaryDirectory() as tmp:
            pilot.analyze_dataset(data, tmp, 7, 5)
            report_bytes = (Path(tmp) / "report.txt").read_bytes()
            analysis_bytes = (Path(tmp) / "analysis.json").read_bytes()
            parsed = pilot.read_json(Path(tmp) / "analysis.json")

        self.assertNotIn(b"\r", report_bytes)
        self.assertNotIn(b"\r", analysis_bytes)
        self.assertTrue(report_bytes.endswith(b"\n"))
        self.assertTrue(analysis_bytes.endswith(b"\n"))
        report_text = report_bytes.decode("utf-8")
        self.assertIn("—", report_text)
        self.assertIn("pkg:pypi/café-α@1.0", report_text)
        self.assertEqual(parsed["projects"][0]["root"], "pkg:pypi/café-α@1.0")

    def test_write_json_and_read_json_use_utf8_and_lf(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "written.json"
            pilot.write_json(out_path, {"note": "café — 日本語", "value": 1})
            raw = out_path.read_bytes()
            self.assertNotIn(b"\r", raw)
            self.assertTrue(raw.endswith(b"\n"))
            self.assertEqual(pilot.read_json(out_path), {"note": "café — 日本語", "value": 1})

            raw_utf8_path = Path(tmp) / "raw_utf8.json"
            raw_utf8_path.write_bytes('{"note": "café — 日本語"}\n'.encode("utf-8"))
            self.assertEqual(pilot.read_json(raw_utf8_path), {"note": "café — 日本語"})

    def test_export_writes_utf8_and_lf_outputs(self):
        data = self.fixture_dataset()
        data["note"] = "café — α"
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src"
            dst_dir = Path(tmp) / "dst"
            pilot.write_json(src_dir / "dataset.json", data)
            with patch.object(sys, "argv", ["pilot.py", "export", "--run", str(src_dir), "--output", str(dst_dir)]):
                pilot.main()
            for filename in ("dataset.json", "analysis.json", "report.txt"):
                raw = (dst_dir / filename).read_bytes()
                self.assertNotIn(b"\r", raw, filename)
                self.assertTrue(raw.endswith(b"\n"), filename)
                raw.decode("utf-8")


if __name__ == "__main__":
    unittest.main()
