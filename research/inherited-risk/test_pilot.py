# SPDX-License-Identifier: Apache-2.0
"""Offline regression cases for mistakes that would change research conclusions."""
import copy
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

    def test_osv_query_uses_original_registry_name_and_ecosystem(self):
        haraka = key("Haraka", "2.8.8", "NPM")
        scoped = key("@Scope/Pkg", "1.0+build", "NPM")
        express = key("express", "5.3.0", "NPM")
        pypi_pkg = key("Some_Pkg.Name", "3.20.0", "PYPI")
        self.assertEqual(pilot.osv_query(haraka), {"package": {"name": "Haraka", "ecosystem": "npm"}, "version": "2.8.8"})
        self.assertEqual(pilot.osv_query(scoped), {"package": {"name": "@Scope/Pkg", "ecosystem": "npm"}, "version": "1.0+build"})
        self.assertEqual(pilot.osv_query(express), {"package": {"name": "express", "ecosystem": "npm"}, "version": "5.3.0"})
        self.assertEqual(pilot.osv_query(pypi_pkg), {"package": {"name": "Some_Pkg.Name", "ecosystem": "PyPI"}, "version": "3.20.0"})
        self.assertEqual(pilot.purl(haraka), "pkg:npm/haraka@2.8.8")
        self.assertEqual(pilot.purl(scoped), "pkg:npm/%40scope/pkg@1.0%2Bbuild")
        self.assertEqual(pilot.purl(express), "pkg:npm/express@5.3.0")
        self.assertEqual(pilot.purl(pypi_pkg), "pkg:pypi/some-pkg-name@3.20.0")

    def test_collect_sends_registry_names_to_osv_while_preserving_canonical_purls(self):
        haraka = key("Haraka", "2.8.8", "NPM")
        scoped = key("@Scope/Pkg", "1.0.0", "NPM")
        express = key("express", "5.3.0", "NPM")
        pypi_pkg = key("Requests", "2.32.3", "PYPI")
        all_keys = [haraka, scoped, express, pypi_pkg]
        nodes = [{"versionKey": haraka, "relation": "SELF"}] + [
            {"versionKey": dep, "relation": "DIRECT"} for dep in all_keys[1:]
        ]
        ev = {"url": "", "http_status": 200, "error": None, "collected_at": "2026-12-13T00:00:00Z", "sha256": "abc"}
        responses = {
            pilot.dependency_url(haraka) + ":dependencies": {
                "status": "ok",
                "evidence": {**ev, "url": pilot.dependency_url(haraka) + ":dependencies"},
                "data": {"nodes": nodes, "edges": [{"fromNode": 0, "toNode": i} for i in range(1, 4)]},
            },
            "https://api.osv.dev/v1/querybatch": {
                "status": "ok",
                "evidence": {**ev, "url": "https://api.osv.dev/v1/querybatch"},
                "data": {
                    "results": [
                        {},  # pkg:npm/%40scope/pkg@1.0.0
                        {},  # pkg:npm/express@5.3.0
                        {"vulns": [{"id": "GHSA-w5m8-5v9m-xhx5"}]},  # pkg:npm/haraka@2.8.8
                        {},  # pkg:pypi/requests@2.32.3
                    ]
                },
            },
        }
        for dep in all_keys:
            dep_url = pilot.dependency_url(dep)
            responses[dep_url] = {"status": "ok", "evidence": {**ev, "url": dep_url}, "data": {"relatedProjects": []}}

        osv_payloads = []

        class RecordingOsvHTTP(MockHTTP):
            def json(self, url, payload=None):
                if url == "https://api.osv.dev/v1/querybatch":
                    osv_payloads.append(copy.deepcopy(payload))
                return super().json(url, payload)

        mock_http = RecordingOsvHTTP(responses)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [haraka]}), encoding="utf-8")
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(json.dumps({"artifacts": []}), encoding="utf-8")
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}), encoding="utf-8")
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=mock_http), \
                 patch.object(pilot, "artifact_metadata", return_value={"status": "unavailable", "reason": "skip"}), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)
            saved = pilot.read_json(out_dir / "dataset.json")

        self.assertEqual(len(osv_payloads), 1)
        expected_order = [
            ("pkg:npm/%40scope/pkg@1.0.0", {"package": {"name": "@Scope/Pkg", "ecosystem": "npm"}, "version": "1.0.0"}),
            ("pkg:npm/express@5.3.0", {"package": {"name": "express", "ecosystem": "npm"}, "version": "5.3.0"}),
            ("pkg:npm/haraka@2.8.8", {"package": {"name": "Haraka", "ecosystem": "npm"}, "version": "2.8.8"}),
            ("pkg:pypi/requests@2.32.3", {"package": {"name": "Requests", "ecosystem": "PyPI"}, "version": "2.32.3"}),
        ]
        self.assertEqual(list(sorted(saved["packages"])), [item[0] for item in expected_order])
        self.assertEqual(osv_payloads[0], {"queries": [item[1] for item in expected_order]})
        for q in osv_payloads[0]["queries"]:
            self.assertNotIn("purl", q["package"])
        self.assertEqual(saved["packages"]["pkg:npm/haraka@2.8.8"]["osv"]["ids"], ["GHSA-w5m8-5v9m-xhx5"])
        self.assertEqual(saved["packages"]["pkg:npm/haraka@2.8.8"]["key"], haraka)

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

    def test_malformed_and_missing_graph_fields_raise_value_error(self):
        bad_payloads = [
            [],
            None,
            {"nodes": [], "edges": []},
            {"edges": []},
            {"nodes": "bad", "edges": []},
            {"nodes": [{"relation": "SELF"}]},
            {"nodes": [{"versionKey": {"system": "UNKNOWN", "name": "a", "version": "1.0"}, "relation": "SELF"}]},
            {"nodes": [{"versionKey": key("root"), "relation": "SELF"}], "edges": "bad"},
            {"nodes": [{"versionKey": key("root"), "relation": "SELF"}], "edges": [None]},
        ]
        for payload in bad_payloads:
            with self.assertRaises(ValueError):
                pilot.normalize_graph(payload, key("root"))

    def test_collect_isolates_empty_or_malformed_graphs_without_aborting(self):
        empty_root = key("emptyroot", "1.0")
        malformed_root = key("malformed", "1.0")
        missing_fields_root = key("missingfields", "1.0")
        valid_root = key("goodroot", "1.0")
        root_only_root = key("leafroot", "1.0")
        dep_key = key("gooddep", "1.0")
        ev = {"url": "", "http_status": 200, "error": None, "collected_at": "2026-12-11T00:00:00Z", "sha256": "abc"}
        responses = {
            pilot.dependency_url(empty_root) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {"nodes": [], "edges": []},
            },
            pilot.dependency_url(malformed_root) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": ["unexpected-list"],
            },
            pilot.dependency_url(missing_fields_root) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {"nodes": [{"relation": "SELF"}]},
            },
            pilot.dependency_url(valid_root) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {
                    "nodes": [
                        {"versionKey": valid_root, "relation": "SELF"},
                        {"versionKey": dep_key, "relation": "DIRECT"},
                    ],
                    "edges": [{"fromNode": 0, "toNode": 1}],
                },
            },
            pilot.dependency_url(root_only_root) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {
                    "nodes": [{"versionKey": root_only_root, "relation": "SELF"}],
                    "edges": [],
                },
            },
            pilot.dependency_url(valid_root): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            pilot.dependency_url(dep_key): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            pilot.dependency_url(root_only_root): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            "https://api.osv.dev/v1/querybatch": {"status": "ok", "evidence": ev, "data": {"results": [{}, {}, {}]}},
        }
        mock_http = MockHTTP(responses)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({
                "projects": [empty_root, malformed_root, missing_fields_root, valid_root, root_only_root]
            }))
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(json.dumps({"artifacts": []}))
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}))
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=mock_http), \
                 patch.object(pilot, "artifact_metadata", return_value={"status": "unavailable", "reason": "No wheel"}), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)
            saved = pilot.read_json(out_dir / "dataset.json")
            analysis = pilot.read_json(out_dir / "analysis.json")

        statuses = {p["root"]: p["status"] for p in saved["projects"]}
        self.assertEqual(statuses["pkg:pypi/emptyroot@1.0"], "invalid")
        self.assertEqual(statuses["pkg:pypi/malformed@1.0"], "invalid")
        self.assertEqual(statuses["pkg:pypi/missingfields@1.0"], "invalid")
        self.assertEqual(statuses["pkg:pypi/goodroot@1.0"], "ok")
        self.assertEqual(statuses["pkg:pypi/leafroot@1.0"], "ok")
        self.assertIn("pkg:pypi/gooddep@1.0", saved["packages"])
        by_root = {row["root"]: row for row in analysis["projects"]}
        self.assertEqual(by_root["pkg:pypi/emptyroot@1.0"]["dependency_data_status"], "unavailable")
        self.assertIsNone(by_root["pkg:pypi/emptyroot@1.0"]["dependencies"])
        self.assertEqual(by_root["pkg:pypi/goodroot@1.0"]["dependencies"], 1)
        self.assertEqual(by_root["pkg:pypi/leafroot@1.0"]["dependencies"], 0)

    def test_collect_narrows_graph_exception_handling_to_value_error(self):
        bad_root = key("badroot", "1.0")
        ev = {"url": "", "http_status": 200, "error": None, "collected_at": "2026-12-11T00:00:00Z", "sha256": "abc"}
        mock_http = MockHTTP({
            pilot.dependency_url(bad_root) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {"nodes": [], "edges": []},
            }
        })
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [bad_root]}))
            args = type("Args", (), {"sample": str(sample_path), "output": str(tmp_path / "run"), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=mock_http), \
                 patch.object(pilot, "normalize_graph", side_effect=KeyError("unexpected internal bug")):
                with self.assertRaises(KeyError):
                    pilot.collect(args)

    def test_collect_skips_duplicate_identical_sample_roots(self):
        root_a = key("Requests", "1.0")
        root_b = key("requests", "1.0")
        ev = {"url": "", "http_status": 200, "error": None, "collected_at": "2026-12-11T00:00:00Z", "sha256": "abc"}
        mock_http = MockHTTP({
            pilot.dependency_url(root_a) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {"nodes": [{"versionKey": root_b, "relation": "SELF"}], "edges": []},
            },
            pilot.dependency_url(root_b): {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}},
            "https://api.osv.dev/v1/querybatch": {"status": "ok", "evidence": ev, "data": {"results": [{}]}},
        })
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [root_a, root_b]}))
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(json.dumps({"artifacts": []}))
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}))
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=mock_http), \
                 patch.object(pilot, "artifact_metadata", return_value={"status": "unavailable", "reason": "No wheel"}), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)
            saved = pilot.read_json(out_dir / "dataset.json")

        dep_calls = [u for u in mock_http.calls if isinstance(u, str) and u.endswith(":dependencies")]
        self.assertEqual(len(dep_calls), 1)
        self.assertEqual(len(saved["projects"]), 1)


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

    def test_osv_batch_entries_isolates_paginated_error_and_malformed_items(self):
        # 100 entries: 99 valid (including an advisory) + 1 paginated entry.
        entries_100 = [{} for _ in range(100)]
        entries_100[0] = {"vulns": [{"id": "GHSA-0001"}]}
        entries_100[50] = {"next_page_token": "page-2"}
        parsed = pilot.osv_batch_entries({"status": "ok", "data": {"results": entries_100}}, 100)
        self.assertEqual(len(parsed), 100)
        self.assertEqual(parsed[0], {"vulns": [{"id": "GHSA-0001"}]})
        self.assertEqual(parsed[99], {})
        self.assertIsNone(parsed[50])

        # Item-level error, malformed entry, and None entry do not poison sibling items.
        mixed = [
            {"vulns": [{"id": "CVE-2026-1"}]},
            {"error": "rate limited"},
            {"vulns": "invalid"},
            None,
            {},
        ]
        isolated = pilot.osv_batch_entries({"status": "ok", "data": {"results": mixed}}, 5)
        self.assertEqual(isolated[0], {"vulns": [{"id": "CVE-2026-1"}]})
        self.assertIsNone(isolated[1])
        self.assertIsNone(isolated[2])
        self.assertIsNone(isolated[3])
        self.assertEqual(isolated[4], {})

        # Wrong total length breaks positional alignment, so the batch is rejected.
        self.assertIsNone(pilot.osv_batch_entries({"status": "ok", "data": {"results": [{}, {}]}}, 3))

    def test_valid_osv_entry_rejects_falsy_errors_and_blank_vuln_ids(self):
        self.assertTrue(pilot.valid_osv_entry({}))
        for bad in (
            {"error": ""},
            {"error": 0},
            {"error": False},
            {"vulns": [{"id": ""}]},
            {"vulns": [{"id": "   "}]},
        ):
            self.assertFalse(pilot.valid_osv_entry(bad))
        batch = [
            {},
            {"error": ""},
            {"error": 0},
            {"vulns": [{"id": "   "}]},
            {"vulns": [{"id": "GHSA-valid"}]},
        ]
        entries = pilot.osv_batch_entries({"status": "ok", "data": {"results": batch}}, 5)
        self.assertEqual(entries[0], {})
        self.assertIsNone(entries[1])
        self.assertIsNone(entries[2])
        self.assertIsNone(entries[3])
        self.assertEqual(entries[4], {"vulns": [{"id": "GHSA-valid"}]})

    def test_collect_isolates_osv_item_failures_in_100_package_batch(self):
        root_key = key("root", "1.0")
        nodes = [{"versionKey": root_key, "relation": "SELF"}]
        edges = []
        for idx in range(1, 100):
            dep = key(f"dep{idx:03d}", "1.0")
            nodes.append({"versionKey": dep, "relation": "DIRECT"})
            edges.append({"fromNode": 0, "toNode": idx})
        ev = {"url": "", "http_status": 200, "error": None, "collected_at": "2026-12-11T00:00:00Z", "sha256": "abc"}
        responses = {
            pilot.dependency_url(root_key) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {"nodes": nodes, "edges": edges},
            }
        }
        for node in nodes:
            responses[pilot.dependency_url(node["versionKey"])] = {
                "status": "ok",
                "evidence": ev,
                "data": {"relatedProjects": []},
            }
        osv_results = [{} for _ in range(100)]
        # Identifiers are sorted lexicographically: dep001..dep099 then root.
        osv_results[0] = {"vulns": [{"id": "GHSA-first"}]}
        osv_results[42] = {"next_page_token": "more-pages"}
        osv_results[43] = {"error": "package lookup failed"}
        osv_results[99] = {"vulns": [{"id": "GHSA-root"}]}

        class OsvMockHTTP(MockHTTP):
            def json(self, url, payload=None):
                if url == "https://api.osv.dev/v1/querybatch":
                    self.calls.append((url, payload))
                    return {"status": "ok", "evidence": ev, "data": {"results": osv_results}}
                return super().json(url, payload)

        mock_http = OsvMockHTTP(responses)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [root_key]}))
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(json.dumps({"artifacts": []}))
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}))
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=mock_http), \
                 patch.object(pilot, "artifact_metadata", return_value={"status": "unavailable", "reason": "No wheel"}), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)
            saved = pilot.read_json(out_dir / "dataset.json")

        osv_calls = [call for call in mock_http.calls if isinstance(call, tuple) and call[0] == "https://api.osv.dev/v1/querybatch"]
        self.assertEqual(len(osv_calls), 2)
        sent_queries = osv_calls[0][1]["queries"]
        self.assertEqual(len(sent_queries), 100)
        packages = saved["packages"]
        sorted_ids = sorted(packages)
        self.assertEqual(sent_queries, [pilot.osv_query(packages[identifier]["key"]) for identifier in sorted_ids])
        self.assertEqual(
            osv_calls[1][1]["queries"],
            [{**pilot.osv_query(packages[sorted_ids[42]]["key"]), "page_token": "more-pages"}],
        )
        self.assertEqual(sent_queries[0], {"package": {"name": "dep001", "ecosystem": "PyPI"}, "version": "1.0"})
        self.assertEqual(sent_queries[99], {"package": {"name": "root", "ecosystem": "PyPI"}, "version": "1.0"})
        self.assertEqual(packages[sorted_ids[0]]["osv"]["status"], "ok")
        self.assertEqual(packages[sorted_ids[0]]["osv"]["ids"], ["GHSA-first"])
        self.assertNotIn("page_evidence", packages[sorted_ids[0]]["osv"])
        self.assertNotIn("advisory_evidence", packages[sorted_ids[0]]["osv"])
        self.assertEqual(packages[sorted_ids[42]]["osv"]["status"], "unknown")
        self.assertIsNone(packages[sorted_ids[42]]["osv"]["ids"])
        self.assertEqual(packages[sorted_ids[43]]["osv"]["status"], "unknown")
        self.assertIsNone(packages[sorted_ids[43]]["osv"]["ids"])
        self.assertEqual(packages[sorted_ids[99]]["osv"]["status"], "ok")
        self.assertEqual(packages[sorted_ids[99]]["osv"]["ids"], ["GHSA-root"])
        for idx in range(1, 99):
            if idx in (42, 43):
                continue
            self.assertEqual(packages[sorted_ids[idx]]["osv"]["status"], "ok")
            self.assertEqual(packages[sorted_ids[idx]]["osv"]["ids"], [])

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

    def test_scorecard_checks_null_missing_empty_and_malformed_do_not_crash(self):
        for card_data in (
            {"score": 8.0, "checks": None},
            {"score": 8.0},
            {"score": 8.0, "checks": []},
            {"score": 8.0, "checks": "bad"},
            {"score": 8.0, "checks": [None, {"score": 5}, {"name": 123, "score": 5}, {"name": "SAST", "score": "bad"}]},
            None,
        ):
            data = self.dataset()
            data["scorecards"]["github.com/test/root"] = {"status": "ok", "data": card_data}
            data["scorecards"]["github.com/test/direct"] = {"status": "not_found", "data": None}
            data["scorecards"]["github.com/test/indirect"] = {
                "status": "ok",
                "data": {"score": 4.0, "checks": [{"name": "Maintained", "score": 6}]},
            }
            with tempfile.TemporaryDirectory() as tmp:
                result = pilot.analyze_dataset(data, tmp, 7, 5)
            checks = result["checks_by_root_ecosystem"]["PYPI"]
            self.assertEqual(checks["Maintained"]["assessed_repositories"], 1)
            self.assertEqual(set(checks.keys()), {"Maintained"})

    def test_threshold_sensitivity_reports_partial_and_unavailable_graph_roots(self):
        # All roots complete.
        complete_data = self.dataset()
        with tempfile.TemporaryDirectory() as tmp:
            complete = pilot.analyze_dataset(complete_data, tmp, 7, 5)
        self.assertTrue(all(row["partial_graph_roots"] == 0 for row in complete["threshold_sensitivity"]))
        self.assertTrue(all(row["unavailable_graph_roots"] == 0 for row in complete["threshold_sensitivity"]))
        self.assertTrue(all(row["eligible_roots"] == 1 for row in complete["threshold_sensitivity"]))

        # One complete eligible root + two partial roots + one unavailable root + one ineligible complete root.
        mixed = self.dataset()
        for suffix, graph_status, root_score in (
            ("partial-one", "partial", 9.0),
            ("partial-two", "partial", 8.5),
            ("low-complete", "ok", 2.0),
        ):
            root_k = key(suffix)
            g = pilot.normalize_graph({"nodes": [{"versionKey": root_k, "relation": "SELF"}], "edges": []}, root_k)
            g["status"] = graph_status
            mixed["projects"].append(g)
            mixed["packages"][g["root"]] = {
                "key": root_k,
                "mapping": {"repository": f"github.com/test/{suffix}", "status": "mapped"},
                "osv": {"status": "ok", "ids": []},
                "artifact": {"status": "ok"},
                "syft_observed": True,
            }
            mixed["scorecards"][f"github.com/test/{suffix}"] = {
                "status": "ok",
                "data": {"score": root_score, "checks": []},
            }
        mixed["projects"].append({
            "root": "pkg:pypi/missing-root@1.0",
            "status": "not_found",
            "nodes": [],
            "edges": [],
        })
        with tempfile.TemporaryDirectory() as tmp:
            res = pilot.analyze_dataset(mixed, tmp, 7, 5)
        for row in res["threshold_sensitivity"]:
            self.assertEqual(row["partial_graph_roots"], 2)
            self.assertEqual(row["unavailable_graph_roots"], 1)
            self.assertEqual(row["eligible_roots"], 1)

        # No eligible roots.
        no_eligible = self.dataset()
        no_eligible["projects"][0]["status"] = "partial"
        with tempfile.TemporaryDirectory() as tmp:
            res_none = pilot.analyze_dataset(no_eligible, tmp, 7, 5)
        for row in res_none["threshold_sensitivity"]:
            self.assertEqual(row["eligible_roots"], 0)
            self.assertEqual(row["partial_graph_roots"], 1)

    def test_shared_observed_signals_deduplicates_duplicate_roots_deterministically(self):
        shared_dep = key("weakshared", "1.0")
        root_a = key("alpha", "1.0")
        root_b = key("beta", "1.0")

        def make_graph(rk):
            return pilot.normalize_graph(
                {
                    "nodes": [{"versionKey": rk, "relation": "SELF"}, {"versionKey": shared_dep, "relation": "DIRECT"}],
                    "edges": [{"fromNode": 0, "toNode": 1}],
                },
                rk,
            )

        graph_a = make_graph(root_a)
        graph_b = make_graph(root_b)
        base_packages = {
            pilot.purl(root_a): {"key": root_a, "mapping": {"repository": "github.com/test/alpha", "status": "mapped"}, "osv": {"status": "ok", "ids": []}, "artifact": {"status": "ok"}, "syft_observed": True},
            pilot.purl(root_b): {"key": root_b, "mapping": {"repository": "github.com/test/beta", "status": "mapped"}, "osv": {"status": "ok", "ids": []}, "artifact": {"status": "ok"}, "syft_observed": True},
            pilot.purl(shared_dep): {"key": shared_dep, "mapping": {"repository": "github.com/test/weakshared", "status": "mapped"}, "osv": {"status": "ok", "ids": []}, "artifact": {"status": "ok"}, "syft_observed": True},
        }
        scorecards = {
            "github.com/test/alpha": {"status": "ok", "data": {"score": 9.0, "checks": []}},
            "github.com/test/beta": {"status": "ok", "data": {"score": 9.0, "checks": []}},
            "github.com/test/weakshared": {"status": "ok", "data": {"score": 1.0, "checks": []}},
        }

        # Duplicate single root must NOT create a shared signal and counts as 1 project.
        single_dup = {"collected_at": "2026-12-11T00:00:00Z", "projects": [graph_a, copy.deepcopy(graph_a)], "packages": base_packages, "scorecards": scorecards}
        with tempfile.TemporaryDirectory() as tmp:
            res_single = pilot.analyze_dataset(single_dup, tmp, 7, 5)
        self.assertEqual(res_single["shared_observed_signals"], [])
        self.assertEqual(res_single["coverage"]["projects"], 1)
        self.assertTrue(all(row["eligible_roots"] == 1 for row in res_single["threshold_sensitivity"]))
        self.assertTrue(all(row["roots_with_observed_signal"] == 1 for row in res_single["threshold_sensitivity"]))

        # Distinct roots + duplicates produce identical deduplicated metrics regardless of order.
        order_one = {"collected_at": "2026-12-11T00:00:00Z", "projects": [graph_a, graph_b, copy.deepcopy(graph_a)], "packages": base_packages, "scorecards": scorecards}
        order_two = {"collected_at": "2026-12-11T00:00:00Z", "projects": [graph_b, graph_a, copy.deepcopy(graph_b)], "packages": base_packages, "scorecards": scorecards}
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            full_one = pilot.analyze_dataset(order_one, tmp1, 7, 5)
            full_two = pilot.analyze_dataset(order_two, tmp2, 7, 5)
        self.assertEqual(full_one["shared_observed_signals"], full_two["shared_observed_signals"])
        self.assertEqual(len(full_one["shared_observed_signals"]), 1)
        self.assertEqual(full_one["shared_observed_signals"][0]["roots"], ["pkg:pypi/alpha@1.0", "pkg:pypi/beta@1.0"])
        self.assertEqual(full_one["coverage"]["projects"], 2)
        self.assertEqual(full_two["coverage"]["projects"], 2)
        self.assertEqual(full_one["threshold_sensitivity"], full_two["threshold_sensitivity"])
        self.assertTrue(all(row["eligible_roots"] == 2 for row in full_one["threshold_sensitivity"]))

    def test_duplicate_roots_with_conflicting_graphs_are_reported_explicitly(self):
        dep_a = key("depa", "1.0")
        dep_b = key("depb", "1.0")
        npm_mixed = key("JSONStream", "1.0.0", "NPM")
        npm_lower = key("jsonstream", "1.0.0", "NPM")
        graph_ok = pilot.normalize_graph(
            {
                "nodes": [{"versionKey": npm_mixed, "relation": "SELF"}, {"versionKey": dep_a, "relation": "DIRECT"}],
                "edges": [{"fromNode": 0, "toNode": 1}],
            },
            npm_mixed,
        )
        graph_conflict = pilot.normalize_graph(
            {
                "nodes": [{"versionKey": npm_lower, "relation": "SELF"}, {"versionKey": dep_b, "relation": "DIRECT"}],
                "edges": [{"fromNode": 0, "toNode": 1}],
            },
            npm_lower,
        )
        graph_conflict["status"] = "partial"
        packages = {
            pilot.purl(npm_lower): {"key": npm_mixed, "mapping": {"repository": "github.com/test/jsonstream", "status": "mapped"}, "osv": {"status": "ok", "ids": []}, "artifact": {"status": "ok"}, "syft_observed": True},
            pilot.purl(dep_a): {"key": dep_a, "mapping": {"repository": "github.com/test/depa", "status": "mapped"}, "osv": {"status": "ok", "ids": []}, "artifact": {"status": "ok"}, "syft_observed": True},
            pilot.purl(dep_b): {"key": dep_b, "mapping": {"repository": "github.com/test/depb", "status": "mapped"}, "osv": {"status": "ok", "ids": []}, "artifact": {"status": "ok"}, "syft_observed": True},
        }
        scorecards = {
            "github.com/test/jsonstream": {"status": "ok", "data": {"score": 9.0, "checks": []}},
            "github.com/test/depa": {"status": "ok", "data": {"score": 1.0, "checks": []}},
            "github.com/test/depb": {"status": "ok", "data": {"score": 1.0, "checks": []}},
        }
        data_ab = {"collected_at": "2026-12-11T00:00:00Z", "projects": [graph_ok, graph_conflict], "packages": packages, "scorecards": scorecards}
        data_ba = {"collected_at": "2026-12-11T00:00:00Z", "projects": [graph_conflict, graph_ok], "packages": packages, "scorecards": scorecards}
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            res_ab = pilot.analyze_dataset(data_ab, tmp1, 7, 5)
            res_ba = pilot.analyze_dataset(data_ba, tmp2, 7, 5)
            report_ab = (Path(tmp1) / "report.txt").read_text(encoding="utf-8")
        self.assertEqual(res_ab, res_ba)
        self.assertEqual(res_ab["coverage"]["projects"], 1)
        self.assertEqual(res_ab["coverage"]["graph_status"], {"conflicting": 1})
        self.assertEqual(res_ab["projects"][0]["graph_status"], "conflicting")
        self.assertEqual(res_ab["projects"][0]["dependency_data_status"], "unavailable")
        self.assertEqual(res_ab["projects"][0]["errors"], ["Conflicting duplicate project records for root"])
        self.assertIsNone(res_ab["projects"][0]["dependencies"])
        self.assertIn("pkg:npm/jsonstream@1.0.0 | conflicting | 9.0 | unknown | unknown | unknown | unknown/unknown", report_ab)
        self.assertIn("Conflicting duplicate root records are excluded from eligible metrics and marked conflicting/unknown.", report_ab)
        self.assertTrue(all(row["eligible_roots"] == 0 for row in res_ab["threshold_sensitivity"]))
        self.assertTrue(all(row["unavailable_graph_roots"] == 1 for row in res_ab["threshold_sensitivity"]))
        self.assertTrue(all(row["partial_graph_roots"] == 0 for row in res_ab["threshold_sensitivity"]))

        # Sorting mixed None/int depths and None edge requirements inside duplicate records never raises TypeError.
        mixed_depths = {
            "root": "pkg:npm/jsonstream@1.0.0",
            "status": "partial",
            "nodes": [
                {"purl": "pkg:npm/jsonstream@1.0.0", "depth": 0},
                {"purl": "pkg:npm/JSONStream@1.0.0", "depth": None},
                {"purl": None, "depth": 1},
            ],
            "edges": [{"from": "pkg:npm/jsonstream@1.0.0", "to": None, "requirement": None}],
            "errors": [],
        }
        deduped = pilot.deduplicate_project_graphs([mixed_depths, copy.deepcopy(mixed_depths)])
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["status"], "partial")

    def test_export_handles_scorecard_check_without_score(self):
        graph = pilot.normalize_graph({"nodes": [{"versionKey": key("root"), "relation": "SELF"}], "edges": []}, key("root"))
        dataset = {
            "schema_version": 1,
            "collector_version": pilot.VERSION,
            "collected_at": "2026-12-11T00:00:00Z",
            "projects": [graph],
            "packages": {
                "pkg:pypi/root@1.0": {
                    "key": key("root"),
                    "mapping": {"repository": "github.com/test/root", "status": "mapped"},
                    "metadata": {"status": "ok", "data": {"extra": True}},
                    "osv": {"status": "ok", "ids": [], "evidence": {"request": {"queries": []}}},
                    "artifact": {"status": "ok"},
                    "syft_observed": True,
                }
            },
            "scorecards": {
                "github.com/test/root": {
                    "status": "ok",
                    "data": {
                        "score": 8.0,
                        "checks": [{"name": "Maintained"}, {"name": "SAST", "score": 8}],
                    },
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            out_dir = Path(tmp) / "export"
            pilot.write_json(run_dir / "dataset.json", dataset)
            with patch.object(sys, "argv", ["pilot.py", "export", "--run", str(run_dir), "--output", str(out_dir)]):
                pilot.main()
            exported = pilot.read_json(out_dir / "dataset.json")
            analysis = pilot.read_json(out_dir / "analysis.json")
        self.assertEqual(
            exported["scorecards"]["github.com/test/root"]["data"]["checks"],
            [{"name": "Maintained", "score": None}, {"name": "SAST", "score": 8}],
        )
        self.assertEqual(set(analysis["checks_by_root_ecosystem"]["PYPI"].keys()), {"SAST"})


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


class OsvBatchPagination(unittest.TestCase):
    @staticmethod
    def _ev(sha256, *, collected_at="2026-12-13T00:00:00Z", http_status=200, error=None, request=None):
        ev = {
            "url": "https://api.osv.dev/v1/querybatch",
            "http_status": http_status,
            "error": error,
            "collected_at": collected_at,
            "sha256": sha256,
        }
        if request is not None:
            ev["request"] = request
        return ev

    class RecordingHTTP:
        def __init__(self, handler):
            self.handler = handler
            self.calls = []

        def json(self, url, payload=None):
            self.calls.append((url, copy.deepcopy(payload)))
            return self.handler(url, payload)

    def test_one_paginated_query_and_non_paginated_record_shape(self):
        identifiers = [f"pkg:npm/dep-{i:03d}@1.0.0" for i in range(100)]
        p1 = self._ev("p1", collected_at="2026-12-13T00:00:01Z")
        p2 = self._ev("p2", collected_at="2026-12-13T00:00:02Z")
        calls = []

        def handler(url, payload):
            calls.append(payload)
            if len(calls) == 1:
                results = [{} for _ in range(100)]
                results[0] = {"vulns": [{"id": "GHSA-000"}]}
                results[42] = {"vulns": [{"id": "GHSA-042-a"}], "next_page_token": "tok-42"}
                results[99] = {"vulns": [{"id": "GHSA-099"}]}
                return {"status": "ok", "evidence": dict(p1), "data": {"results": results}}
            self.assertEqual(payload, {"queries": [{"package": {"purl": identifiers[42]}, "page_token": "tok-42"}]})
            return {"status": "ok", "evidence": dict(p2), "data": {"results": [{"vulns": [{"id": "GHSA-042-b"}]}]}}

        res = pilot.fetch_osv_batches(self.RecordingHTTP(handler), identifiers)
        self.assertEqual(len(calls), 2)
        # Non-paginated records keep exact existing shape (no page_evidence or advisory_evidence).
        self.assertEqual(set(res[identifiers[0]].keys()), {"status", "ids", "evidence"})
        self.assertEqual(res[identifiers[0]], {"status": "ok", "ids": ["GHSA-000"], "evidence": p1})
        self.assertEqual(set(res[identifiers[1]].keys()), {"status", "ids", "evidence"})
        self.assertEqual(res[identifiers[1]], {"status": "ok", "ids": [], "evidence": p1})
        self.assertEqual(res[identifiers[99]], {"status": "ok", "ids": ["GHSA-099"], "evidence": p1})
        # Paginated record retains page-specific provenance per advisory and points evidence to last successful page.
        paged = res[identifiers[42]]
        self.assertEqual(paged["status"], "ok")
        self.assertEqual(paged["ids"], ["GHSA-042-a", "GHSA-042-b"])
        self.assertEqual(paged["evidence"], p2)
        self.assertEqual(paged["page_evidence"], [p1, p2])
        self.assertEqual(paged["advisory_evidence"], {"GHSA-042-a": p1, "GHSA-042-b": p2})

    def test_mixed_case_and_scoped_npm_initial_and_continuation_use_osv_query(self):
        haraka = key("Haraka", "2.8.8", "NPM")
        scoped = key("@Scope/Pkg", "1.0.0", "NPM")
        clean_npm = key("express", "5.3.0", "NPM")
        pypi_pkg = key("Requests", "2.32.3", "PYPI")
        all_keys = [haraka, scoped, clean_npm, pypi_pkg]
        nodes = [{"versionKey": haraka, "relation": "SELF"}] + [
            {"versionKey": dep, "relation": "DIRECT"} for dep in all_keys[1:]
        ]
        ev = self._ev("meta-ev")
        p1 = self._ev("osv-p1", collected_at="2026-12-13T00:00:01Z")
        p2 = self._ev("osv-p2", collected_at="2026-12-13T00:00:02Z")
        osv_url = "https://api.osv.dev/v1/querybatch"
        responses = {
            pilot.dependency_url(haraka) + ":dependencies": {
                "status": "ok",
                "evidence": ev,
                "data": {"nodes": nodes, "edges": [{"fromNode": 0, "toNode": i} for i in range(1, 4)]},
            },
        }
        for dep in all_keys:
            responses[pilot.dependency_url(dep)] = {"status": "ok", "evidence": ev, "data": {"relatedProjects": []}}

        osv_payloads = []

        class CollectingHTTP(MockHTTP):
            def json(self, url, payload=None):
                if url == osv_url:
                    osv_payloads.append(copy.deepcopy(payload))
                    if len(osv_payloads) == 1:
                        # Sorted pURL order: @scope/pkg, express, haraka, requests
                        return {
                            "status": "ok",
                            "evidence": dict(p1),
                            "data": {
                                "results": [
                                    {"vulns": [{"id": "GHSA-scope-1"}], "next_page_token": "tok-scope"},
                                    {},
                                    {"vulns": [{"id": "GHSA-haraka-1"}], "next_page_token": "tok-haraka"},
                                    {},
                                ]
                            },
                        }
                    return {
                        "status": "ok",
                        "evidence": dict(p2),
                        "data": {
                            "results": [
                                {"vulns": [{"id": "GHSA-scope-2"}]},
                                {"vulns": [{"id": "GHSA-haraka-2"}]},
                            ]
                        },
                    }
                return super().json(url, payload)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_path = tmp_path / "sample.json"
            sample_path.write_text(json.dumps({"projects": [haraka]}), encoding="utf-8")
            out_dir = tmp_path / "run"

            def fake_run(cmd, **kwargs):
                if "version" in cmd:
                    return type("Proc", (), {"stdout": json.dumps({"version": "1.57.2"})})()
                (out_dir / "syft.json").write_text(json.dumps({"artifacts": []}))
                (out_dir / "syft.cdx.json").write_text(json.dumps({"components": []}))
                return type("Proc", (), {"stdout": ""})()

            args = type("Args", (), {"sample": str(sample_path), "output": str(out_dir), "syft": "syft"})()
            with patch.object(pilot, "HTTP", return_value=CollectingHTTP(responses)), \
                 patch.object(pilot, "artifact_metadata", return_value={"status": "unavailable", "reason": "skip"}), \
                 patch.object(pilot.subprocess, "run", side_effect=fake_run):
                pilot.collect(args)
            saved = pilot.read_json(out_dir / "dataset.json")

        self.assertEqual(len(osv_payloads), 2)
        self.assertEqual(
            osv_payloads[0],
            {
                "queries": [
                    {"package": {"name": "@Scope/Pkg", "ecosystem": "npm"}, "version": "1.0.0"},
                    {"package": {"name": "express", "ecosystem": "npm"}, "version": "5.3.0"},
                    {"package": {"name": "Haraka", "ecosystem": "npm"}, "version": "2.8.8"},
                    {"package": {"name": "Requests", "ecosystem": "PyPI"}, "version": "2.32.3"},
                ]
            },
        )
        self.assertEqual(
            osv_payloads[1],
            {
                "queries": [
                    {"package": {"name": "@Scope/Pkg", "ecosystem": "npm"}, "version": "1.0.0", "page_token": "tok-scope"},
                    {"package": {"name": "Haraka", "ecosystem": "npm"}, "version": "2.8.8", "page_token": "tok-haraka"},
                ]
            },
        )
        for req in osv_payloads[0]["queries"] + osv_payloads[1]["queries"]:
            self.assertNotIn("purl", req["package"])

        haraka_osv = saved["packages"]["pkg:npm/haraka@2.8.8"]["osv"]
        self.assertEqual(haraka_osv["status"], "ok")
        self.assertEqual(haraka_osv["ids"], ["GHSA-haraka-1", "GHSA-haraka-2"])
        self.assertEqual(haraka_osv["evidence"], p2)
        self.assertEqual(haraka_osv["advisory_evidence"], {"GHSA-haraka-1": p1, "GHSA-haraka-2": p2})
        scoped_osv = saved["packages"]["pkg:npm/%40scope/pkg@1.0.0"]["osv"]
        self.assertEqual(scoped_osv["advisory_evidence"], {"GHSA-scope-1": p1, "GHSA-scope-2": p2})

    def test_page_two_failure_preserves_page_one_as_primary_and_advisory_evidence(self):
        identifiers = ["pkg:npm/inc-hit@1.0.0", "pkg:npm/empty-fail@1.0.0", "pkg:npm/paged-ok@1.0.0"]
        p1 = self._ev("b1", collected_at="2026-12-13T00:00:01Z")
        p2 = self._ev("b2-err", collected_at="2026-12-13T00:00:02Z")
        step = [0]

        def handler(url, payload):
            step[0] += 1
            if step[0] == 1:
                return {
                    "status": "ok",
                    "evidence": dict(p1),
                    "data": {
                        "results": [
                            {"vulns": [{"id": "GHSA-part1"}], "next_page_token": "tok-hit"},
                            {"next_page_token": "tok-empty"},
                            {"vulns": [{"id": "GHSA-ok-1"}], "next_page_token": "tok-ok"},
                        ]
                    },
                }
            return {
                "status": "ok",
                "evidence": dict(p2),
                "data": {
                    "results": [
                        {"error": "continuation timed out"},
                        {"error": "continuation timed out"},
                        {"vulns": [{"id": "GHSA-ok-2"}]},
                    ]
                },
            }

        res = pilot.fetch_osv_batches(self.RecordingHTTP(handler), identifiers)
        inc_hit = res["pkg:npm/inc-hit@1.0.0"]
        self.assertEqual(inc_hit["status"], "incomplete")
        self.assertEqual(inc_hit["ids"], ["GHSA-part1"])
        self.assertEqual(inc_hit["evidence"], p1)
        self.assertEqual(inc_hit["page_evidence"], [p1, p2])
        self.assertEqual(inc_hit["advisory_evidence"], {"GHSA-part1": p1})

        empty_fail = res["pkg:npm/empty-fail@1.0.0"]
        self.assertEqual(empty_fail["status"], "unknown")
        self.assertIsNone(empty_fail["ids"])
        self.assertEqual(empty_fail["evidence"], p1)
        self.assertEqual(empty_fail["page_evidence"], [p1, p2])
        self.assertEqual(empty_fail["advisory_evidence"], {})

        paged_ok = res["pkg:npm/paged-ok@1.0.0"]
        self.assertEqual(paged_ok["status"], "ok")
        self.assertEqual(paged_ok["ids"], ["GHSA-ok-1", "GHSA-ok-2"])
        self.assertEqual(paged_ok["evidence"], p2)
        self.assertEqual(paged_ok["advisory_evidence"], {"GHSA-ok-1": p1, "GHSA-ok-2": p2})

    def test_duplicate_advisories_and_three_page_partial_retain_first_seen_and_last_ok_evidence(self):
        identifiers = ["pkg:npm/multi@1.0.0"]
        p1 = self._ev("p1", collected_at="2026-12-13T00:00:01Z")
        p2 = self._ev("p2", collected_at="2026-12-13T00:00:02Z")
        p3 = self._ev("p3-fail", collected_at="2026-12-13T00:00:03Z", http_status=503, error="HTTP 503")
        step = [0]

        def handler(url, payload):
            step[0] += 1
            if step[0] == 1:
                return {
                    "status": "ok",
                    "evidence": dict(p1),
                    "data": {"results": [{"vulns": [{"id": "GHSA-dup"}, {"id": "GHSA-one"}], "next_page_token": "t2"}]},
                }
            if step[0] == 2:
                return {
                    "status": "ok",
                    "evidence": dict(p2),
                    "data": {"results": [{"vulns": [{"id": "GHSA-dup"}, {"id": "GHSA-two"}], "next_page_token": "t3"}]},
                }
            return {"status": "error", "evidence": dict(p3), "data": None}

        res = pilot.fetch_osv_batches(self.RecordingHTTP(handler), identifiers)["pkg:npm/multi@1.0.0"]
        self.assertEqual(res["status"], "incomplete")
        self.assertEqual(res["ids"], ["GHSA-dup", "GHSA-one", "GHSA-two"])
        self.assertEqual(res["evidence"], p2)
        self.assertEqual(res["page_evidence"], [p1, p2, p3])
        self.assertEqual(res["advisory_evidence"], {"GHSA-dup": p1, "GHSA-one": p1, "GHSA-two": p2})

    def test_malformed_continuation_responses_preserve_page_one_and_partial_ids(self):
        identifiers = ["pkg:npm/with-hit@1.0.0", "pkg:npm/no-hit@1.0.0"]
        p1 = self._ev("i1", collected_at="2026-12-13T00:00:01Z")
        initial_ok = {
            "status": "ok",
            "evidence": dict(p1),
            "data": {
                "results": [
                    {"vulns": [{"id": "GHSA-partial"}], "next_page_token": "t1"},
                    {"next_page_token": "t2"},
                ]
            },
        }
        bad_continuations = [
            {"status": "error", "evidence": self._ev("err", http_status=503, error="HTTP 503"), "data": None},
            {"status": "invalid", "evidence": self._ev("inv", http_status=200, error="Invalid JSON"), "data": None},
            {"status": "ok", "evidence": self._ev("short"), "data": {"results": [{}]}},
            {"status": "ok", "evidence": self._ev("notlist"), "data": {"results": "bad"}},
            {
                "status": "ok",
                "evidence": self._ev("baditems"),
                "data": {"results": [{"vulns": [{"id": "  "}]}, {"next_page_token": "   "}]},
            },
        ]
        for bad in bad_continuations:
            step = [0]

            def handler(url, payload, bad_resp=bad):
                step[0] += 1
                return initial_ok if step[0] == 1 else copy.deepcopy(bad_resp)

            res = pilot.fetch_osv_batches(self.RecordingHTTP(handler), identifiers)
            hit = res["pkg:npm/with-hit@1.0.0"]
            self.assertEqual(hit["status"], "incomplete")
            self.assertEqual(hit["ids"], ["GHSA-partial"])
            self.assertEqual(hit["evidence"], p1)
            self.assertEqual(hit["page_evidence"], [p1, bad["evidence"]])
            self.assertEqual(hit["advisory_evidence"], {"GHSA-partial": p1})
            miss = res["pkg:npm/no-hit@1.0.0"]
            self.assertEqual(miss["status"], "unknown")
            self.assertIsNone(miss["ids"])
            self.assertEqual(miss["evidence"], p1)
            self.assertEqual(miss["page_evidence"], [p1, bad["evidence"]])
            self.assertEqual(miss["advisory_evidence"], {})

    def test_token_cycles_and_max_page_limit(self):
        c1 = self._ev("cy1", collected_at="2026-12-13T00:00:01Z")
        c2 = self._ev("cy2", collected_at="2026-12-13T00:00:02Z")
        cycle_calls = [0]

        def cycle_handler(url, payload):
            cycle_calls[0] += 1
            if cycle_calls[0] == 1:
                return {
                    "status": "ok",
                    "evidence": dict(c1),
                    "data": {
                        "results": [
                            {"vulns": [{"id": "GHSA-cy1"}], "next_page_token": "tok-loop"},
                            {"next_page_token": "tok-empty-loop"},
                        ]
                    },
                }
            return {
                "status": "ok",
                "evidence": dict(c2),
                "data": {
                    "results": [
                        {"vulns": [{"id": "GHSA-cy2"}], "next_page_token": "tok-loop"},
                        {"next_page_token": "tok-empty-loop"},
                    ]
                },
            }

        res_cycle = pilot.fetch_osv_batches(
            self.RecordingHTTP(cycle_handler),
            ["pkg:npm/cycle-hit@1.0.0", "pkg:npm/cycle-empty@1.0.0"],
            max_pages=10,
        )
        self.assertEqual(cycle_calls[0], 2)
        cy_hit = res_cycle["pkg:npm/cycle-hit@1.0.0"]
        self.assertEqual(cy_hit["status"], "incomplete")
        self.assertEqual(cy_hit["ids"], ["GHSA-cy1", "GHSA-cy2"])
        self.assertEqual(cy_hit["evidence"], c2)
        self.assertEqual(cy_hit["advisory_evidence"], {"GHSA-cy1": c1, "GHSA-cy2": c2})
        self.assertEqual(res_cycle["pkg:npm/cycle-empty@1.0.0"]["status"], "unknown")
        self.assertIsNone(res_cycle["pkg:npm/cycle-empty@1.0.0"]["ids"])

        cap_calls = [0]
        cap_evs = [self._ev(f"cap{i}", collected_at=f"2026-12-13T00:00:0{i}Z") for i in range(1, 5)]

        def cap_handler(url, payload):
            cap_calls[0] += 1
            n = cap_calls[0]
            return {
                "status": "ok",
                "evidence": dict(cap_evs[n - 1]),
                "data": {"results": [{"vulns": [{"id": f"GHSA-p{n}"}], "next_page_token": f"tok-{n}"}]},
            }

        res_cap = pilot.fetch_osv_batches(self.RecordingHTTP(cap_handler), ["pkg:npm/capped@1.0.0"], max_pages=3)
        self.assertEqual(cap_calls[0], 3)
        capped = res_cap["pkg:npm/capped@1.0.0"]
        self.assertEqual(capped["status"], "incomplete")
        self.assertEqual(capped["ids"], ["GHSA-p1", "GHSA-p2", "GHSA-p3"])
        self.assertEqual(capped["evidence"], cap_evs[2])
        self.assertEqual(
            capped["advisory_evidence"],
            {"GHSA-p1": cap_evs[0], "GHSA-p2": cap_evs[1], "GHSA-p3": cap_evs[2]},
        )

    def test_analyze_and_export_preserve_incomplete_results_and_strip_requests(self):
        self.assertFalse(pilot.has_osv_matches({"status": "ok", "ids": []}))
        self.assertTrue(pilot.has_osv_matches({"status": "ok", "ids": ["GHSA-full"]}))
        self.assertTrue(pilot.has_osv_matches({"status": "incomplete", "ids": ["GHSA-part"]}))
        self.assertFalse(pilot.has_osv_matches({"status": "incomplete", "ids": []}))
        self.assertFalse(pilot.has_osv_matches({"status": "unknown", "ids": None}))

        graph_a = {
            "root": "pkg:npm/root-a@1.0.0",
            "status": "ok",
            "errors": [],
            "nodes": [
                {"purl": "pkg:npm/root-a@1.0.0", "key": key("root-a", "1.0.0", "NPM"), "depth": 0},
                {"purl": "pkg:npm/clean@1.0.0", "key": key("clean", "1.0.0", "NPM"), "depth": 1},
                {"purl": "pkg:npm/part-hit@1.0.0", "key": key("part-hit", "1.0.0", "NPM"), "depth": 1},
                {"purl": "pkg:npm/part-empty@1.0.0", "key": key("part-empty", "1.0.0", "NPM"), "depth": 1},
            ],
            "edges": [
                {"from": "pkg:npm/root-a@1.0.0", "to": "pkg:npm/clean@1.0.0"},
                {"from": "pkg:npm/root-a@1.0.0", "to": "pkg:npm/part-hit@1.0.0"},
                {"from": "pkg:npm/root-a@1.0.0", "to": "pkg:npm/part-empty@1.0.0"},
            ],
        }
        graph_b = {
            "root": "pkg:npm/root-b@1.0.0",
            "status": "ok",
            "errors": [],
            "nodes": [
                {"purl": "pkg:npm/root-b@1.0.0", "key": key("root-b", "1.0.0", "NPM"), "depth": 0},
                {"purl": "pkg:npm/part-hit@1.0.0", "key": key("part-hit", "1.0.0", "NPM"), "depth": 1},
            ],
            "edges": [{"from": "pkg:npm/root-b@1.0.0", "to": "pkg:npm/part-hit@1.0.0"}],
        }
        req = {"queries": [{"package": {"name": "part-hit", "ecosystem": "npm"}, "version": "1.0.0"}]}
        p1 = self._ev("b1", collected_at="2026-12-13T00:00:01Z", request=req)
        p2 = self._ev("b2-err", collected_at="2026-12-13T00:00:02Z", http_status=503, error="HTTP 503", request=req)
        plain_osv_ev = self._ev("b0", request=req)
        get_ev = {"url": "https://api.deps.dev", "http_status": 200, "error": None, "collected_at": "2026-12-13T00:00:00Z", "sha256": "get0", "request": None}
        dataset = {
            "schema_version": 1,
            "collector_version": pilot.VERSION,
            "collected_at": "2026-12-13T00:00:00Z",
            "projects": [graph_a, graph_b],
            "packages": {
                "pkg:npm/root-a@1.0.0": {"key": key("root-a", "1.0.0", "NPM"), "mapping": {"repository": "github.com/org/high", "status": "mapped"}, "metadata": {"evidence": dict(get_ev)}, "osv": {"status": "ok", "ids": [], "evidence": dict(plain_osv_ev)}, "artifact": {"status": "ok"}, "syft_observed": True},
                "pkg:npm/root-b@1.0.0": {"key": key("root-b", "1.0.0", "NPM"), "mapping": {"repository": "github.com/org/high", "status": "mapped"}, "metadata": {"evidence": dict(get_ev)}, "osv": {"status": "ok", "ids": [], "evidence": dict(plain_osv_ev)}, "artifact": {"status": "ok"}, "syft_observed": True},
                "pkg:npm/clean@1.0.0": {"key": key("clean", "1.0.0", "NPM"), "mapping": {"repository": "github.com/org/high", "status": "mapped"}, "metadata": {"evidence": dict(get_ev)}, "osv": {"status": "ok", "ids": [], "evidence": dict(plain_osv_ev)}, "artifact": {"status": "ok"}, "syft_observed": True},
                "pkg:npm/part-hit@1.0.0": {
                    "key": key("part-hit", "1.0.0", "NPM"),
                    "mapping": {"repository": "github.com/org/high", "status": "mapped"},
                    "metadata": {"evidence": dict(get_ev)},
                    "osv": {
                        "status": "incomplete",
                        "ids": ["GHSA-partial"],
                        "evidence": dict(p1),
                        "page_evidence": [dict(p1), dict(p2)],
                        "advisory_evidence": {"GHSA-partial": dict(p1)},
                    },
                    "artifact": {"status": "ok"},
                    "syft_observed": True,
                },
                "pkg:npm/part-empty@1.0.0": {
                    "key": key("part-empty", "1.0.0", "NPM"),
                    "mapping": {"repository": "github.com/org/high", "status": "mapped"},
                    "metadata": {"evidence": dict(get_ev)},
                    "osv": {
                        "status": "incomplete",
                        "ids": [],
                        "evidence": dict(p1),
                        "page_evidence": [dict(p1), dict(p2)],
                        "advisory_evidence": {},
                    },
                    "artifact": {"status": "ok"},
                    "syft_observed": True,
                },
            },
            "scorecards": {
                "github.com/org/high": {"status": "ok", "data": {"score": 8.0, "date": "2026-12-01", "checks": []}, "evidence": dict(get_ev)},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            exp_dir = Path(tmp) / "export"
            pilot.write_json(run_dir / "dataset.json", dataset)
            analysis = pilot.analyze_dataset(dataset, run_dir, 7, 5)
            by_root = {p["root"]: p for p in analysis["projects"]}
            self.assertEqual(by_root["pkg:npm/root-a@1.0.0"]["osv_matched_dependencies"], 1)
            self.assertEqual(by_root["pkg:npm/root-a@1.0.0"]["unknown_osv"], 2)
            self.assertEqual(analysis["shared_observed_signals"][0]["purl"], "pkg:npm/part-hit@1.0.0")
            row = next(r for r in analysis["threshold_sensitivity"] if r["good_at_least"] == 7 and r["low_below"] == 5)
            self.assertEqual(row["eligible_roots"], 2)
            self.assertEqual(row["roots_with_observed_signal"], 2)
            self.assertEqual(row["eligible_roots_with_unknown_osv_results"], 2)

            with patch.object(sys, "argv", ["pilot.py", "export", "--run", str(run_dir), "--output", str(exp_dir)]):
                pilot.main()
            exported_text = (exp_dir / "dataset.json").read_text(encoding="utf-8")
            self.assertNotIn('"queries"', exported_text)
            exported_pkgs = pilot.read_json(exp_dir / "dataset.json")["packages"]
            for pkg in exported_pkgs.values():
                self.assertNotIn("request", pkg["osv"]["evidence"])
                for page_ev in pkg["osv"].get("page_evidence") or []:
                    self.assertNotIn("request", page_ev)
                for adv_ev in (pkg["osv"].get("advisory_evidence") or {}).values():
                    self.assertNotIn("request", adv_ev)
            exported_hit_osv = exported_pkgs["pkg:npm/part-hit@1.0.0"]["osv"]
            self.assertEqual(exported_hit_osv["evidence"]["sha256"], "b1")
            self.assertEqual(exported_hit_osv["page_evidence"][1]["sha256"], "b2-err")
            self.assertEqual(exported_hit_osv["advisory_evidence"]["GHSA-partial"]["sha256"], "b1")


class ImportedDatasetRobustness(unittest.TestCase):
    @staticmethod
    def _base_pkg(name="a", version="1.0", system="PYPI", repo="github.com/t/a"):
        return {
            "key": {"system": system, "name": name, "version": version},
            "mapping": {"repository": repo, "status": "mapped"},
            "osv": {"status": "ok", "ids": []},
            "artifact": {"status": "ok"},
            "syft_observed": True,
        }

    def test_valid_osv_record_and_weak_shared_reject_malformed_osv_without_clean_fallback(self):
        self.assertIs(pilot.valid_osv_record({"status": "ok", "ids": []}), True)
        self.assertIs(pilot.valid_osv_record({"status": "ok", "ids": ["GHSA-1"]}), True)
        self.assertIs(pilot.valid_osv_record({"status": "incomplete", "ids": ["GHSA-part1"]}), True)
        self.assertIs(pilot.valid_osv_record({"status": "incomplete", "ids": []}), True)
        for bad in (
            None,
            "bad",
            {},
            {"status": "unknown", "ids": []},
            {"status": "error", "ids": ["GHSA-1"]},
            {"status": "ok", "ids": None},
            {"status": "ok"},
            {"status": "ok", "ids": "GHSA-1"},
            {"status": "ok", "ids": [""]},
            {"status": "ok", "ids": ["   "]},
            {"status": "ok", "ids": [None]},
            {"status": "ok", "ids": ["GHSA-1", ""]},
        ):
            self.assertIs(pilot.valid_osv_record(bad), False)

        self.assertIs(pilot.has_osv_matches({"status": "ok", "ids": [""]}), False)
        self.assertIs(pilot.has_osv_matches({"status": "ok", "ids": [None]}), False)
        self.assertIs(pilot.has_osv_matches({"status": "ok", "ids": "GHSA-1"}), False)
        self.assertIs(pilot.has_osv_matches({"status": "incomplete", "ids": ["GHSA-part1"]}), True)

        root_a = "pkg:pypi/root-a@1.0"
        root_b = "pkg:pypi/root-b@1.0"
        bad_osv_dep = "pkg:pypi/bad-osv@1.0"
        inc_osv_dep = "pkg:pypi/inc-osv@1.0"
        packages = {
            root_a: self._base_pkg("root-a", repo="github.com/t/root-a"),
            root_b: self._base_pkg("root-b", repo="github.com/t/root-b"),
            "pkg:pypi/ids-none@1.0": {**self._base_pkg("ids-none"), "osv": {"status": "ok", "ids": None}},
            "pkg:pypi/ids-missing@1.0": {**self._base_pkg("ids-missing"), "osv": {"status": "ok"}},
            "pkg:pypi/ids-str@1.0": {**self._base_pkg("ids-str"), "osv": {"status": "ok", "ids": "GHSA-str"}},
            bad_osv_dep: {**self._base_pkg("bad-osv"), "osv": {"status": "ok", "ids": ["", "   "]}},
            inc_osv_dep: {**self._base_pkg("inc-osv"), "osv": {"status": "incomplete", "ids": ["GHSA-part1"]}},
            "pkg:pypi/osv-none@1.0": {**self._base_pkg("osv-none"), "osv": None},
        }
        graph_a = {
            "root": root_a,
            "status": "ok",
            "nodes": [
                {"purl": root_a, "depth": 0},
                {"purl": "pkg:pypi/ids-none@1.0", "depth": 1},
                {"purl": "pkg:pypi/ids-missing@1.0", "depth": 1},
                {"purl": "pkg:pypi/ids-str@1.0", "depth": 1},
                {"purl": bad_osv_dep, "depth": 1},
                {"purl": inc_osv_dep, "depth": 1},
                {"purl": "pkg:pypi/osv-none@1.0", "depth": 1},
            ],
            "edges": [],
        }
        graph_b = {
            "root": root_b,
            "status": "ok",
            "nodes": [
                {"purl": root_b, "depth": 0},
                {"purl": bad_osv_dep, "depth": 1},
                {"purl": inc_osv_dep, "depth": 1},
            ],
            "edges": [],
        }
        data = {
            "collected_at": "2026-12-13T00:00:00Z",
            "projects": [graph_a, graph_b],
            "packages": packages,
            "scorecards": {
                "github.com/t/root-a": {"status": "ok", "data": {"score": 8.0, "checks": []}},
                "github.com/t/root-b": {"status": "ok", "data": {"score": 8.0, "checks": []}},
                "github.com/t/a": {"status": "ok", "data": {"score": 8.0, "checks": []}},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            res = pilot.analyze_dataset(data, tmp, 7, 5)
        by_root = {p["root"]: p for p in res["projects"]}
        self.assertEqual(by_root[root_a]["osv_matched_dependencies"], 1)
        self.assertEqual(by_root[root_a]["unknown_osv"], 6)
        self.assertEqual(by_root[root_b]["osv_matched_dependencies"], 1)
        self.assertEqual(by_root[root_b]["unknown_osv"], 2)
        self.assertEqual([item["purl"] for item in res["shared_observed_signals"]], [inc_osv_dep])
        self.assertEqual(res["shared_observed_signals"][0]["osv_ids"], ["GHSA-part1"])

    def test_top_level_schema_validation_distinguishes_empty_from_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_res = pilot.analyze_dataset(
                {"collected_at": "2026-12-13T00:00:00Z", "projects": [], "packages": {}, "scorecards": {}},
                tmp,
                7,
                5,
            )
            self.assertEqual(empty_res["coverage"]["projects"], 0)
            self.assertEqual(empty_res["coverage"]["unavailable_dependency_graphs"], 0)
            self.assertEqual(empty_res["projects"], [])

            for invalid in (
                [],
                None,
                {},
                {"packages": {}, "scorecards": {}},
                {"projects": None, "packages": {}, "scorecards": {}},
                {"projects": [], "packages": None, "scorecards": {}},
                {"projects": [], "packages": [], "scorecards": {}},
                {"projects": [], "packages": {}, "scorecards": None},
            ):
                with self.assertRaises(ValueError):
                    pilot.analyze_dataset(invalid, tmp, 7, 5)

    def test_malformed_graphs_and_null_or_missing_packages_are_isolated(self):
        self.assertIsNone(pilot.scorecard_value(None))
        self.assertIsNone(pilot.scorecard_value("bad"))
        self.assertIsNone(pilot.syft_observation(None))
        self.assertIsNone(pilot.syft_observation({"artifact": None, "syft_observed": False}))

        valid_root = "pkg:pypi/good@1.0"
        missing_dep = "pkg:pypi/missing-pkg@1.0"
        null_fields_dep = "pkg:pypi/null-fields@1.0"
        valid_graph = {
            "root": valid_root,
            "status": "ok",
            "nodes": [
                {"purl": valid_root, "depth": 0},
                {"purl": missing_dep, "depth": 1},
                {"purl": null_fields_dep, "depth": 1},
            ],
            "edges": [{"from": valid_root, "to": missing_dep}, {"from": valid_root, "to": null_fields_dep}],
        }
        malformed_graphs = [
            None,
            {"status": "not_found", "nodes": [], "edges": []},
            {"root": "pkg:pypi/bad-nodes@1.0", "status": "ok", "nodes": "bad", "edges": []},
            {"root": "pkg:pypi/bool-depth@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/bool-depth@1.0", "depth": True}], "edges": []},
            {"root": "pkg:pypi/str-depth@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/str-depth@1.0", "depth": "1"}], "edges": []},
            {"root": "pkg:pypi/neg-depth@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/neg-depth@1.0", "depth": -1}], "edges": []},
            {"root": "pkg:pypi/dup-nodes@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/dup-nodes@1.0", "depth": 0}, {"purl": missing_dep, "depth": 1}, {"purl": missing_dep, "depth": 1}], "edges": []},
            {"root": "pkg:pypi/bad-edges@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/bad-edges@1.0", "depth": 0}], "edges": [{}]},
        ]
        packages = {
            valid_root: self._base_pkg("good", repo="github.com/t/good"),
            null_fields_dep: {"key": None, "mapping": None, "osv": None, "artifact": None, "syft_observed": True},
            "pkg:pypi/neg-depth@1.0": self._base_pkg("neg-depth", repo="github.com/t/neg"),
        }
        scorecards = {
            "github.com/t/good": None,
            "github.com/t/neg": {"status": "ok", "data": {"score": 1.0, "checks": [{"name": "Maintained", "score": 0}]}},
        }
        data = {"collected_at": "2026-12-13T00:00:00Z", "projects": [valid_graph] + malformed_graphs, "packages": packages, "scorecards": scorecards}
        with tempfile.TemporaryDirectory() as tmp:
            res = pilot.analyze_dataset(data, tmp, 7, 5)
            report = (Path(tmp) / "report.txt").read_text(encoding="utf-8")

        good_row = next(r for r in res["projects"] if r["root"] == valid_root)
        self.assertEqual(good_row["graph_status"], "ok")
        self.assertEqual(good_row["dependencies"], 2)
        self.assertEqual(good_row["unknown_scores"], 2)
        self.assertEqual(good_row["unknown_osv"], 2)
        self.assertEqual(good_row["syft_not_evaluated_dependencies"], 2)

        # None of the malformed graphs enter check summaries or eligible sensitivity counts.
        self.assertEqual(res["checks_by_root_ecosystem"], {})
        self.assertEqual(res["coverage"]["unavailable_dependency_graphs"], len(malformed_graphs))
        self.assertEqual(res["coverage"]["graph_status"].get("invalid"), len(malformed_graphs))
        invalid_rows = [r for r in res["projects"] if r["graph_status"] == "invalid"]
        self.assertEqual(len(invalid_rows), len(malformed_graphs))
        self.assertTrue(all(r["dependency_data_status"] == "unavailable" and r.get("errors") for r in invalid_rows))
        self.assertIn("Malformed project graph records are excluded from eligible metrics and marked invalid/unknown.", report)

    def test_npm_root_permutations_produce_byte_identical_analysis(self):
        mixed_root = "pkg:npm/JSONStream@1.0.0"
        lower_root = "pkg:npm/jsonstream@1.0.0"
        mixed_dep = "pkg:npm/Left-Pad@1.3.0"
        lower_dep = "pkg:npm/left-pad@1.3.0"
        g_mixed = {
            "root": mixed_root,
            "status": "ok",
            "nodes": [{"purl": mixed_root, "depth": 0}, {"purl": mixed_dep, "depth": 1}],
            "edges": [{"from": mixed_root, "to": mixed_dep}],
        }
        g_lower = {
            "root": lower_root,
            "status": "ok",
            "nodes": [{"purl": lower_dep, "depth": 1}, {"purl": lower_root, "depth": 0}],
            "edges": [{"from": lower_root, "to": lower_dep}],
        }
        packages = {
            lower_root: self._base_pkg("JSONStream", "1.0.0", "NPM", "github.com/t/jsonstream"),
            lower_dep: {
                **self._base_pkg("Left-Pad", "1.3.0", "NPM", "github.com/t/leftpad"),
                "osv": {"status": "ok", "ids": ["GHSA-pad"]},
            },
        }
        scorecards = {
            "github.com/t/jsonstream": {"status": "ok", "data": {"score": 9.0, "checks": []}},
            "github.com/t/leftpad": {"status": "ok", "data": {"score": 2.0, "checks": [{"name": "Maintained", "score": 0}]}},
        }
        d12 = {"collected_at": "2026-12-13T00:00:00Z", "projects": [g_mixed, g_lower], "packages": packages, "scorecards": scorecards}
        d21 = {"collected_at": "2026-12-13T00:00:00Z", "projects": [g_lower, g_mixed], "packages": packages, "scorecards": scorecards}
        with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
            r12 = pilot.analyze_dataset(d12, t1, 7, 5)
            r21 = pilot.analyze_dataset(d21, t2, 7, 5)
            b12 = (Path(t1) / "analysis.json").read_bytes()
            b21 = (Path(t2) / "analysis.json").read_bytes()
        self.assertEqual(b12, b21)
        self.assertEqual(r12["projects"][0]["root"], lower_root)
        self.assertEqual(r12["projects"][0]["repository_score"], 9.0)
        self.assertEqual(r12["projects"][0]["low_scoring_dependencies"], 1)
        self.assertEqual(r12["projects"][0]["osv_matched_dependencies"], 1)
        self.assertIn("NPM", r12["checks_by_root_ecosystem"])

    def test_sample_syft_and_export_validation_and_optional_nulls(self):
        for bad_sample in ([], None, {}, {"projects": None}, {"projects": [None]}, {"projects": [{"system": "GO", "name": "a", "version": "1"}]}, {"projects": [{"system": "PYPI", "name": "", "version": "1"}]}):
            with self.assertRaises(ValueError):
                pilot.validate_sample(bad_sample)

        for bad_syft in ([], None, {"artifacts": None}, {"artifacts": [None]}):
            with self.assertRaises(ValueError):
                pilot.validate_syft_inventory(bad_syft)

        # Export tolerates missing/null optional metadata, osv, and scorecards fields while rejecting bad top-level schemas.
        minimal_dataset = {
            "collected_at": "2026-12-13T00:00:00Z",
            "projects": [{"root": "pkg:pypi/a@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/a@1.0", "depth": 0}], "edges": []}],
            "packages": {
                "pkg:pypi/a@1.0": {
                    "key": {"system": "PYPI", "name": "a", "version": "1.0"},
                    "metadata": None,
                    "osv": {"status": "ok", "ids": [], "evidence": None, "page_evidence": "bad", "advisory_evidence": "bad"},
                },
                "pkg:pypi/b@1.0": {"key": {"system": "PYPI", "name": "b", "version": "1.0"}},
            },
            "scorecards": {"github.com/t/a": None},
        }
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            dst = Path(tmp) / "dst"
            pilot.write_json(src / "dataset.json", minimal_dataset)
            with patch.object(sys, "argv", ["pilot.py", "export", "--run", str(src), "--output", str(dst)]):
                pilot.main()
            exported = pilot.read_json(dst / "dataset.json")
            self.assertIn("pkg:pypi/b@1.0", exported["packages"])

            bad_src = Path(tmp) / "bad_src"
            pilot.write_json(bad_src / "dataset.json", {"projects": [], "packages": {"pkg:pypi/a@1.0": None}, "scorecards": {}})
            with patch.object(sys, "argv", ["pilot.py", "export", "--run", str(bad_src), "--output", str(dst)]):
                with self.assertRaises(ValueError):
                    pilot.main()


if __name__ == "__main__":
    unittest.main()
