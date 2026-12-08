# SPDX-License-Identifier: Apache-2.0
"""Offline regression cases for mistakes that would change research conclusions."""
import json
from pathlib import Path
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
