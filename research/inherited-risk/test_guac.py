# SPDX-License-Identifier: Apache-2.0
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import guac
import pilot


class JoinedSBOM(unittest.TestCase):
    def test_registry_alias_keeps_graph_identity_and_observed_identity(self):
        identifier = "pkg:pypi/idna@3.20.0"
        data = {"collected_at": "2026-12-05T00:00:00Z", "projects": [{"edges": []}],
                "packages": {identifier: {"key": {"name": "idna", "version": "3.20.0"},
                    "artifact": {"registry_purl": "pkg:pypi/idna@3.20"}, "syft_observed": True}}}
        native = {"components": [{"purl": "pkg:pypi/idna@3.20", "version": "3.20"}]}
        original = copy.deepcopy(native)
        result = guac.joined_sbom(data, native)
        self.assertEqual(result["components"][0]["purl"], identifier)
        properties = {p["name"]: p["value"] for p in result["components"][0]["properties"]}
        self.assertEqual(properties["bear:syft-purl"], "pkg:pypi/idna@3.20")
        self.assertEqual(native, original)

    def test_unavailable_artifact_does_not_claim_syft_observation(self):
        identifier = "pkg:npm/example@1"
        data = {
            "collected_at": "2026-12-05T00:00:00Z",
            "projects": [{"edges": []}],
            "packages": {
                identifier: {
                    "key": {"name": "example", "version": "1"},
                    "artifact": {"status": "unavailable"},
                    "syft_observed": None,
                }
            },
        }
        component = guac.joined_sbom(data, {"components": []})["components"][0]
        property_names = {p["name"] for p in component["properties"]}
        self.assertNotIn("bear:syft-observed", property_names)

    def test_available_unobserved_artifact_is_labelled_syft_observed_false(self):
        identifier = "pkg:npm/example@1"
        data = {
            "collected_at": "2026-12-05T00:00:00Z",
            "projects": [{"edges": []}],
            "packages": {
                identifier: {
                    "key": {"name": "example", "version": "1"},
                    "artifact": {"status": "ok"},
                    "syft_observed": False,
                }
            },
        }
        component = guac.joined_sbom(data, {"components": []})["components"][0]
        self.assertIn({"name": "bear:syft-observed", "value": "false"}, component["properties"])

    def test_duplicate_edges_from_shared_roots_are_deduplicated(self):
        edge = {"from": "pkg:pypi/a@1", "to": "pkg:pypi/b@1"}
        data = {"collected_at": "2026-12-05T00:00:00Z", "packages": {},
                "projects": [{"edges": [edge]}, {"edges": [edge]}]}
        self.assertEqual(guac.joined_sbom(data, {})["dependencies"],
                         [{"ref": "pkg:pypi/a@1", "dependsOn": ["pkg:pypi/b@1"]}])

    def test_joined_sbom_enriches_mixed_case_and_scoped_npm_and_handles_edge_cases(self):
        jsonstream_id = "pkg:npm/jsonstream@1.3.5"
        scoped_id = "pkg:npm/%40scope/pkg-name@1.0%2BBuild"
        lower_npm_id = "pkg:npm/express@5.3.0"
        pypi_id = "pkg:pypi/requests@2.32.3"
        cargo_id = "pkg:cargo/Serde@1.0.0"
        conflict_id = "pkg:npm/haraka@2.8.8"
        exact_conflict_id = "pkg:npm/conflicted@1.0.0"
        hashes = [{"alg": "SHA-256", "content": "deadbeef"}]
        data = {
            "collected_at": "2026-12-11T00:00:00Z",
            "projects": [{"edges": []}],
            "packages": {
                jsonstream_id: {
                    "key": {"system": "NPM", "name": "JSONStream", "version": "1.3.5"},
                    "artifact": {"status": "ok", "registry_purl": jsonstream_id},
                    "syft_observed": True,
                },
                scoped_id: {
                    "key": {"system": "NPM", "name": "@Scope/Pkg-Name", "version": "1.0+Build"},
                    "artifact": {"status": "ok", "registry_purl": scoped_id},
                    "syft_observed": True,
                },
                lower_npm_id: {
                    "key": {"system": "NPM", "name": "express", "version": "5.3.0"},
                    "artifact": {"status": "ok", "registry_purl": lower_npm_id},
                    "syft_observed": True,
                },
                pypi_id: {
                    "key": {"system": "PYPI", "name": "requests", "version": "2.32.3"},
                    "artifact": {"status": "ok", "registry_purl": pypi_id},
                    "syft_observed": True,
                },
                cargo_id: {
                    "key": {"system": "CARGO", "name": "Serde", "version": "1.0.0"},
                    "artifact": {"status": "ok", "registry_purl": "pkg:cargo/Serde@1.0.0"},
                    "syft_observed": True,
                },
                conflict_id: {
                    "key": {"system": "NPM", "name": "Haraka", "version": "2.8.8"},
                    "artifact": {"status": "ok", "registry_purl": "pkg:npm/HARAKA@2.8.8"},
                    "syft_observed": True,
                },
                exact_conflict_id: {
                    "key": {"system": "NPM", "name": "conflicted", "version": "1.0.0"},
                    "artifact": {"status": "ok", "registry_purl": exact_conflict_id},
                    "syft_observed": True,
                },
            },
        }
        syft_cdx = {
            "components": [
                {"version": "0"},
                {"purl": None},
                {"purl": ""},
                {"purl": "pkg:npm/JSONStream@1.3.5?vcs_url=git+https://example.com", "hashes": hashes},
                {"purl": "pkg:npm/JSONStream@1.3.5", "hashes": hashes},
                {"purl": "pkg:npm/@Scope/Pkg-Name@1.0%2BBuild", "hashes": hashes},
                {"purl": lower_npm_id, "hashes": hashes},
                {"purl": pypi_id, "hashes": hashes},
                {"purl": "pkg:cargo/serde@1.0.0", "hashes": hashes},
                {"purl": "pkg:npm/Haraka@2.8.8", "hashes": [{"alg": "SHA-256", "content": "one"}]},
                {"purl": "pkg:npm/haraka@2.8.8", "hashes": [{"alg": "SHA-256", "content": "two"}]},
                {"purl": exact_conflict_id, "hashes": [{"alg": "SHA-256", "content": "hash-a"}]},
                {"purl": exact_conflict_id, "hashes": [{"alg": "SHA-256", "content": "hash-b"}]},
            ]
        }
        result = guac.joined_sbom(data, syft_cdx)
        by_purl = {c["purl"]: c for c in result["components"]}

        # Mixed-case unscoped npm keeps hashes and original Syft pURL (stripped of qualifiers).
        js = by_purl[jsonstream_id]
        self.assertEqual(js["hashes"], hashes)
        js_props = {p["name"]: p["value"] for p in js["properties"]}
        self.assertEqual(js_props["bear:syft-purl"], "pkg:npm/JSONStream@1.3.5")
        self.assertEqual(js_props["bear:syft-observed"], "true")

        # Scoped mixed-case npm matches without altering version casing (%2BBuild).
        sc = by_purl[scoped_id]
        self.assertEqual(sc["hashes"], hashes)
        sc_props = {p["name"]: p["value"] for p in sc["properties"]}
        self.assertEqual(sc_props["bear:syft-purl"], "pkg:npm/@Scope/Pkg-Name@1.0%2BBuild")

        # Lowercase npm and PyPI enrich normally.
        self.assertEqual(by_purl[lower_npm_id]["hashes"], hashes)
        self.assertEqual(by_purl[pypi_id]["hashes"], hashes)

        # Non-npm casing is NOT collapsed (pkg:cargo/Serde != pkg:cargo/serde).
        self.assertNotIn("hashes", by_purl[cargo_id])

        # Conflicting non-exact casing candidates are not guessed arbitrarily.
        self.assertNotIn("hashes", by_purl[conflict_id])

        # Exact-pURL duplicates with differing hashes stay ambiguous rather than guessing first seen.
        self.assertNotIn("hashes", by_purl[exact_conflict_id])
        exact_conflict_props = {p["name"] for p in by_purl[exact_conflict_id]["properties"]}
        self.assertNotIn("bear:syft-purl", exact_conflict_props)

    def test_joined_sbom_isolates_conflicting_duplicate_root_edges(self):
        data = {
            "collected_at": "2026-12-11T00:00:00Z",
            "packages": {},
            "projects": [
                {
                    "root": "pkg:npm/JSONStream@1.0.0",
                    "status": "ok",
                    "edges": [{"from": "pkg:npm/jsonstream@1.0.0", "to": "pkg:npm/dep-a@1.0.0"}],
                },
                {
                    "root": "pkg:npm/jsonstream@1.0.0",
                    "status": "ok",
                    "edges": [{"from": "pkg:npm/jsonstream@1.0.0", "to": "pkg:npm/dep-b@1.0.0"}],
                },
            ],
        }
        cdx = guac.joined_sbom(data, {})
        self.assertEqual(cdx["dependencies"], [])
        meta_props = {p["name"]: p["value"] for p in cdx["metadata"]["properties"]}
        self.assertEqual(json.loads(meta_props["bear:conflicting-project-roots"]), ["pkg:npm/jsonstream@1.0.0"])


class PackageAndScorecardInputs(unittest.TestCase):
    def test_guac_package_input_normalizes_scoped_npm_namespace_and_preserves_version(self):
        scoped = guac.guac_package_input({"system": "NPM", "name": "@Scope/Package-Name", "version": "1.0+Build"})
        self.assertEqual(
            scoped,
            {"packageInput": {"type": "npm", "namespace": "@scope", "name": "package-name", "version": "1.0+Build"}},
        )
        unscoped = guac.guac_package_input({"system": "NPM", "name": "JSONStream", "version": "1.3.5"})
        self.assertEqual(
            unscoped,
            {"packageInput": {"type": "npm", "namespace": "", "name": "jsonstream", "version": "1.3.5"}},
        )
        pypi = guac.guac_package_input({"system": "PYPI", "name": "Some_Pkg.Name", "version": "3.20.0+Alpha"})
        self.assertEqual(
            pypi,
            {"packageInput": {"type": "pypi", "namespace": "", "name": "some-pkg-name", "version": "3.20.0+Alpha"}},
        )

    def test_scorecard_input_requires_valid_scan_date_and_enforces_check_bounds(self):
        evidence = {
            "url": "https://api.securityscorecards.dev/projects/github.com/a/b",
            "sha256": "abc",
            "collected_at": "2026-12-11T09:00:00Z",
        }
        # Missing, null, blank, and non-RFC3339 scan dates (including naive/space/compact) must return None.
        for bad_data in (
            {"score": 7.0},
            {"score": 7.0, "date": None},
            {"score": 7.0, "date": ""},
            {"score": 7.0, "date": "   "},
            {"score": 7.0, "date": "not-a-date"},
            {"score": 7.0, "date": "2026-99-99"},
            {"score": 7.0, "date": "2025-11-20T14:20:30"},
            {"score": 7.0, "date": "2025-11-20 14:20:30Z"},
            {"score": 7.0, "date": "20251120"},
            {"score": 7.0, "date": "2025-W47-4"},
        ):
            self.assertIsNone(guac.scorecard_input({"status": "ok", "data": bad_data, "evidence": evidence}))

        # Valid YYYY-MM-DD and RFC3339 timestamps (offsets & fractional seconds) are preserved, never replaced with collected_at.
        dated = guac.scorecard_input({
            "status": "ok",
            "data": {"score": 6.5, "date": "2026-01-15", "checks": None, "scorecard": None},
            "evidence": evidence,
        })
        self.assertEqual(dated["timeScanned"], "2026-01-15T00:00:00Z")
        self.assertEqual(dated["checks"], [])
        self.assertEqual(dated["scorecardVersion"], "")
        self.assertEqual(dated["scorecardCommit"], "")

        for raw_ts, expected_ts in (
            ("2025-11-20T14:20:30Z", "2025-11-20T14:20:30Z"),
            ("2025-11-20T14:20:30.123456Z", "2025-11-20T14:20:30.123456Z"),
            ("2025-11-20T14:20:30.5+05:30", "2025-11-20T14:20:30.5+05:30"),
            ("2025-11-20T14:20:30-07:00", "2025-11-20T14:20:30-07:00"),
            ("2025-11-20t14:20:30z", "2025-11-20T14:20:30Z"),
        ):
            ts_spec = guac.scorecard_input({
                "status": "ok",
                "data": {"score": 8.0, "date": raw_ts, "checks": []},
                "evidence": evidence,
            })
            self.assertEqual(ts_spec["timeScanned"], expected_ts)

        # Check score bounds: accept -1, 0, 10; reject -2, 11, True, "7", 7.5, None.
        bounded = guac.scorecard_input({
            "status": "ok",
            "data": {
                "score": 5.0,
                "date": "2026-12-01",
                "checks": [
                    {"name": "Undetermined", "score": -1},
                    {"name": "Zero", "score": 0},
                    {"name": "Max", "score": 10},
                    {"name": "TooLow", "score": -2},
                    {"name": "TooHigh", "score": 11},
                    {"name": "BoolTrue", "score": True},
                    {"name": "StrSeven", "score": "7"},
                    {"name": "FloatSeven", "score": 7.5},
                    {"name": "NoneScore", "score": None},
                    {"score": 5},
                    None,
                ],
            },
            "evidence": evidence,
        })
        self.assertEqual(
            bounded["checks"],
            [
                {"check": "Undetermined", "score": -1},
                {"check": "Zero", "score": 0},
                {"check": "Max", "score": 10},
            ],
        )

    def test_ingest_skips_undated_scorecards_and_records_verification_counts(self):
        scoped_key = {"system": "NPM", "name": "@Scope/Package-Name", "version": "1.0+Build"}
        scoped_purl = pilot.purl(scoped_key)
        valid_repo = "github.com/scope/package-name"
        missing_date_repo = "github.com/test/missing-date"
        invalid_date_repo = "github.com/test/invalid-date"
        missing_date_key = {"system": "PYPI", "name": "undated-dep", "version": "1.0"}
        invalid_date_key = {"system": "PYPI", "name": "baddate-dep", "version": "1.0"}
        missing_date_purl = pilot.purl(missing_date_key)
        invalid_date_purl = pilot.purl(invalid_date_key)
        ev_time = "2026-12-11T09:00:00Z"
        dataset = {
            "collected_at": "2026-12-11T10:00:00Z",
            "projects": [{"edges": []}],
            "packages": {
                scoped_purl: {
                    "key": scoped_key,
                    "mapping": {"repository": valid_repo, "status": "mapped", "candidates": []},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps", "sha256": "m1"}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": scoped_purl},
                    "syft_observed": True,
                },
                missing_date_purl: {
                    "key": missing_date_key,
                    "mapping": {"repository": missing_date_repo, "status": "mapped", "candidates": []},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps2", "sha256": "m2"}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": missing_date_purl},
                    "syft_observed": True,
                },
                invalid_date_purl: {
                    "key": invalid_date_key,
                    "mapping": {"repository": invalid_date_repo, "status": "mapped", "candidates": []},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps3", "sha256": "m3"}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": invalid_date_purl},
                    "syft_observed": True,
                },
            },
            "scorecards": {
                valid_repo: {
                    "status": "ok",
                    "data": {"score": 7.0, "date": "2026-11-30", "checks": None},
                    "evidence": {"url": "https://sc1", "sha256": "s1", "collected_at": ev_time},
                },
                missing_date_repo: {
                    "status": "ok",
                    "data": {"score": 8.0},
                    "evidence": {"url": "https://sc2", "sha256": "s2", "collected_at": ev_time},
                },
                invalid_date_repo: {
                    "status": "ok",
                    "data": {"score": 6.0, "date": "not-a-date"},
                    "evidence": {"url": "https://sc3", "sha256": "s3", "collected_at": ev_time},
                },
            },
        }
        calls = []

        class FakeGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append((query, variables))
                if "ingestPackages" in query:
                    return {"ingestPackages": []}
                if "ingestSources" in query:
                    return {"ingestSources": []}
                if "ingestHasSourceAts" in query:
                    return {"ingestHasSourceAts": []}
                if "ingestScorecards" in query:
                    return {"ingestScorecards": []}
                return {
                    "packages": [{"namespaces": [{"names": [{"versions": [
                        {"purl": scoped_purl},
                        {"purl": missing_date_purl},
                        {"purl": invalid_date_purl},
                    ]}]}]}],
                    "IsDependency": [],
                    "HasSourceAt": [{"id": "h1"}, {"id": "h2"}, {"id": "h3"}],
                    "scorecards": [{"id": "s1"}],
                    "CertifyVuln": [],
                }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(dataset), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", FakeGQL), patch.object(guac.subprocess, "run", return_value=proc):
                guac.ingest(args)
            verification = pilot.read_json(run_dir / "guac" / "verification.json")

        pkg_call = next(v for q, v in calls if "ingestPackages" in q)
        self.assertEqual(pkg_call["p"][0]["packageInput"]["namespace"], "@scope")
        self.assertEqual(pkg_call["p"][0]["packageInput"]["version"], "1.0+Build")
        sc_call = next(v for q, v in calls if "ingestScorecards" in q)
        self.assertEqual(len(sc_call["c"]), 1)
        self.assertEqual(sc_call["c"][0]["checks"], [])
        self.assertEqual(sc_call["c"][0]["aggregateScore"], 7.0)
        self.assertEqual(sc_call["c"][0]["timeScanned"], "2026-11-30T00:00:00Z")
        self.assertEqual(verification["counts"]["scorecards"], 1)
        self.assertEqual(verification["counts"]["expected_scorecards"], 1)
        self.assertEqual(verification["counts"]["candidate_scorecards"], 3)
        self.assertEqual(verification["counts"]["skipped_scorecards"], 2)
        self.assertEqual(
            verification["skipped_scorecards"],
            [
                {"repository": missing_date_repo, "reason": "missing_or_invalid_scorecard_scan_date"},
                {"repository": invalid_date_repo, "reason": "missing_or_invalid_scorecard_scan_date"},
            ],
        )


class GraphQLErrors(unittest.TestCase):
    def test_http_200_graphql_error_is_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = guac.GraphQL("http://localhost.invalid/query", tmp)
            with patch("guac.urlopen", return_value=io.BytesIO(b'{"data":null,"errors":[{"message":"failed"}]}')):
                with self.assertRaisesRegex(ValueError, "GUAC GraphQL error"):
                    client.call("{packages(pkgSpec:{}){id}}")


if __name__ == "__main__":
    unittest.main()
