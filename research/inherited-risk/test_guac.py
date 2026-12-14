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
        data = {
            "collected_at": "2026-12-05T00:00:00Z",
            "packages": {},
            "projects": [
                {
                    "root": "pkg:pypi/root-1@1",
                    "status": "ok",
                    "nodes": [{"purl": "pkg:pypi/root-1@1", "depth": 0}, {"purl": "pkg:pypi/a@1", "depth": 1}, {"purl": "pkg:pypi/b@1", "depth": 2}],
                    "edges": [edge],
                },
                {
                    "root": "pkg:pypi/root-2@1",
                    "status": "ok",
                    "nodes": [{"purl": "pkg:pypi/root-2@1", "depth": 0}, {"purl": "pkg:pypi/a@1", "depth": 1}, {"purl": "pkg:pypi/b@1", "depth": 2}],
                    "edges": [edge],
                },
            ],
        }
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
                    "mapping": {"repository": valid_repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": valid_repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps", "sha256": "a" * 64}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": scoped_purl},
                    "syft_observed": True,
                },
                missing_date_purl: {
                    "key": missing_date_key,
                    "mapping": {"repository": missing_date_repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": missing_date_repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps2", "sha256": "b" * 64}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": missing_date_purl},
                    "syft_observed": True,
                },
                invalid_date_purl: {
                    "key": invalid_date_key,
                    "mapping": {"repository": invalid_date_repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": invalid_date_repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps3", "sha256": "c" * 64}},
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

        def guac_source(repo):
            ns, name = repo.rsplit("/", 1)
            return {"type": "git", "namespaces": [{"namespace": ns, "names": [{"name": name}]}]}

        def guac_pkg(purl):
            return {"namespaces": [{"names": [{"versions": [{"purl": purl}]}]}]}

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
                    "HasSourceAt": [
                        {"id": "h1", "package": guac_pkg(scoped_purl), "source": guac_source(valid_repo)},
                        {"id": "h2", "package": guac_pkg(missing_date_purl), "source": guac_source(missing_date_repo)},
                        {"id": "h3", "package": guac_pkg(invalid_date_purl), "source": guac_source(invalid_date_repo)},
                    ],
                    "scorecards": [
                        {"id": "s1", "source": guac_source(valid_repo), "scorecard": {"timeScanned": "2026-11-30T00:00:00Z"}},
                    ],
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
        self.assertEqual(verification["counts"]["verified_scorecards"], 1)
        self.assertEqual(verification["counts"]["missing_scorecards"], 0)
        self.assertEqual(verification["counts"]["verified_source_associations"], 3)
        self.assertEqual(verification["counts"]["expected_source_associations"], 3)
        self.assertEqual(verification["counts"]["missing_source_associations"], 0)
        self.assertEqual(verification["counts"]["candidate_scorecards"], 3)
        self.assertEqual(verification["counts"]["skipped_scorecards"], 2)
        self.assertEqual(verification["counts"]["unmapped_scorecards"], 0)
        self.assertEqual(
            verification["skipped_scorecards"],
            [
                {"repository": missing_date_repo, "reason": "missing_or_invalid_scorecard_scan_date"},
                {"repository": invalid_date_repo, "reason": "missing_or_invalid_scorecard_scan_date"},
            ],
        )

    def _run_ingest_with_gql(self, dataset, verify_response):
        calls = []

        class CustomFakeGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append((query, variables))
                if "ingest" in query:
                    return {}
                return verify_response

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(dataset), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", CustomFakeGQL), patch.object(guac.subprocess, "run", return_value=proc):
                guac.ingest(args)
            verification_path = run_dir / "guac" / "verification.json"
            return calls, pilot.read_json(verification_path) if verification_path.exists() else None

    def _minimal_mapped_dataset(self, extra_scorecards=None):
        pkg_key = {"system": "PYPI", "name": "requests", "version": "2.32.3"}
        pkg_purl = pilot.purl(pkg_key)
        repo = "github.com/psf/requests"
        ev_time = "2026-12-11T09:00:00Z"
        scorecards = {
            repo: {
                "status": "ok",
                "data": {"score": 7.7, "date": "2026-12-01T00:00:00+05:30", "checks": []},
                "evidence": {"url": f"https://api.securityscorecards.dev/projects/{repo}", "sha256": "s1", "collected_at": ev_time},
            }
        }
        if extra_scorecards:
            scorecards.update(extra_scorecards)
        return pkg_purl, repo, {
            "collected_at": "2026-12-11T10:00:00Z",
            "projects": [{"edges": []}],
            "packages": {
                pkg_purl: {
                    "key": pkg_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps", "sha256": "a" * 64}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": pkg_purl},
                    "syft_observed": True,
                }
            },
            "scorecards": scorecards,
        }

    def test_unrelated_has_source_at_records_with_same_count_fail_verification(self):
        pkg_purl, _, dataset = self._minimal_mapped_dataset()
        with self.assertRaisesRegex(ValueError, "GUAC is missing specific collected source associations"):
            self._run_ingest_with_gql(dataset, {
                "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
                "IsDependency": [],
                "HasSourceAt": [{
                    "id": "stale-1",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": "pkg:pypi/other@1.0"}]}]}]},
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/other", "names": [{"name": "repo"}]}]},
                }],
                "scorecards": [{
                    "id": "sc-1",
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                    "scorecard": {"timeScanned": "2026-11-30T18:30:00Z"},
                }],
                "CertifyVuln": [],
            })

    def test_unrelated_or_wrong_timestamp_scorecard_records_fail_verification(self):
        pkg_purl, _, dataset = self._minimal_mapped_dataset()
        # Same count (1) but wrong repository identity must fail.
        with self.assertRaisesRegex(ValueError, "GUAC is missing specific collected scorecards"):
            self._run_ingest_with_gql(dataset, {
                "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
                "IsDependency": [],
                "HasSourceAt": [{
                    "id": "h1",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]},
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                }],
                "scorecards": [{
                    "id": "stale-sc",
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/other", "names": [{"name": "repo"}]}]},
                    "scorecard": {"timeScanned": "2026-11-30T18:30:00Z"},
                }],
                "CertifyVuln": [],
            })

        # Same repository identity and count (1) but wrong timeScanned must also fail.
        with self.assertRaisesRegex(ValueError, "GUAC is missing specific collected scorecards"):
            self._run_ingest_with_gql(dataset, {
                "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
                "IsDependency": [],
                "HasSourceAt": [{
                    "id": "h1",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]},
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                }],
                "scorecards": [{
                    "id": "stale-ts",
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                    "scorecard": {"timeScanned": "2025-01-01T00:00:00Z"},
                }],
                "CertifyVuln": [],
            })

    def test_unmapped_scorecard_repository_does_not_crash_and_is_reported(self):
        unmapped_repo = "github.com/extra/unmapped-repo"
        undated_repo = "github.com/psf/undated-extra"
        pkg_purl, repo, dataset = self._minimal_mapped_dataset(extra_scorecards={
            unmapped_repo: {
                "status": "ok",
                "data": {"score": 9.1, "date": "2026-12-01", "checks": []},
                "evidence": {"url": f"https://api.securityscorecards.dev/projects/{unmapped_repo}", "sha256": "s2", "collected_at": "2026-12-11T09:00:00Z"},
            },
            undated_repo: {
                "status": "ok",
                "data": {"score": 8.0, "checks": []},
                "evidence": {"url": f"https://api.securityscorecards.dev/projects/{undated_repo}", "sha256": "s3", "collected_at": "2026-12-11T09:00:00Z"},
            },
        })
        # Also verify UTC-normalized timeScanned (2026-12-01T00:00:00+05:30 -> 2026-11-30T18:30:00Z) matches.
        calls, verification = self._run_ingest_with_gql(dataset, {
            "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
            "IsDependency": [],
            "HasSourceAt": [{
                "id": "h1",
                "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]},
                "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
            }],
            "scorecards": [{
                "id": "sc-1",
                "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                "scorecard": {"timeScanned": "2026-11-30T18:30:00Z"},
            }],
            "CertifyVuln": [],
        })
        sc_call = next(v for q, v in calls if "ingestScorecards" in q)
        self.assertEqual(len(sc_call["c"]), 1)
        self.assertEqual(sc_call["s"][0]["sourceInput"]["namespace"], "github.com/psf")
        self.assertIs(verification["verified"], True)
        self.assertEqual(verification["failures"], [])
        self.assertEqual(verification["counts"]["verified_source_associations"], 1)
        self.assertEqual(verification["counts"]["expected_source_associations"], 1)
        self.assertEqual(verification["counts"]["missing_source_associations"], 0)
        self.assertEqual(verification["counts"]["verified_scorecards"], 1)
        self.assertEqual(verification["counts"]["expected_scorecards"], 1)
        self.assertEqual(verification["counts"]["missing_scorecards"], 0)
        self.assertEqual(verification["counts"]["candidate_scorecards"], 3)
        self.assertEqual(verification["counts"]["skipped_scorecards"], 2)
        self.assertEqual(verification["counts"]["unmapped_scorecards"], 2)
        self.assertEqual(verification["unmapped_scorecards"], sorted([unmapped_repo, undated_repo]))
        self.assertEqual(verification["missing_source_associations"], [])
        self.assertEqual(verification["missing_scorecards"], [])
        self.assertEqual(
            verification["skipped_scorecards"],
            [
                {"repository": unmapped_repo, "reason": "unmapped_scorecard_repository"},
                {"repository": undated_repo, "reason": "unmapped_scorecard_repository"},
            ],
        )

    def test_failed_verification_writes_partial_diagnostics_and_handles_malformed_graphql(self):
        pkg_purl, repo, dataset = self._minimal_mapped_dataset()
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(dataset), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")

            class MalformedAndPartialGQL:
                def __init__(self, endpoint, output):
                    pass

                def call(self, query, variables=None):
                    if "ingest" in query:
                        return {}
                    # Return package, malformed/non-git HasSourceAt, valid Scorecard, plus malformed Scorecard.
                    return {
                        "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
                        "IsDependency": [],
                        "HasSourceAt": [
                            None,
                            {"id": "bad", "package": {"namespaces": None}, "source": "bad"},
                            {
                                "id": "wrong-type",
                                "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]},
                                "source": {"type": "svn", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                            },
                        ],
                        "scorecards": [
                            {"id": "bad-sc", "source": None, "scorecard": "not-a-dict"},
                            {
                                "id": "valid-sc",
                                "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                                "scorecard": {"timeScanned": "2026-11-30T18:30:00Z"},
                            },
                        ],
                        "CertifyVuln": None,
                    }

            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", MalformedAndPartialGQL), patch.object(guac.subprocess, "run", return_value=proc):
                with self.assertRaisesRegex(ValueError, "GUAC is missing specific collected source associations"):
                    guac.ingest(args)

            verification = pilot.read_json(run_dir / "guac" / "verification.json")
            self.assertIs(verification["verified"], False)
            self.assertEqual(len(verification["failures"]), 1)
            self.assertEqual(verification["counts"]["verified_source_associations"], 0)
            self.assertEqual(verification["counts"]["missing_source_associations"], 1)
            self.assertEqual(verification["counts"]["verified_scorecards"], 1)
            self.assertEqual(verification["counts"]["missing_scorecards"], 0)
            self.assertEqual(
                verification["missing_source_associations"],
                [{"purl": pkg_purl, "repository": repo}],
            )
            self.assertEqual(verification["missing_scorecards"], [])

    def test_nanosecond_timestamp_precision_and_strict_git_source_type(self):
        # Distinct nanoseconds in the same microsecond must not compare equal.
        self.assertNotEqual(
            guac.scorecard_timestamp("2026-11-30T00:00:00.123456001Z"),
            guac.scorecard_timestamp("2026-11-30T00:00:00.123456999Z"),
        )
        # Equivalent nanoseconds with offset and trailing zeros must match.
        self.assertEqual(
            guac.scorecard_timestamp("2026-11-30T05:30:00.123456001+05:30"),
            guac.scorecard_timestamp("2026-11-30T00:00:00.123456001Z"),
        )
        self.assertEqual(
            guac.scorecard_timestamp("2026-11-30T00:00:00.500000000Z"),
            guac.scorecard_timestamp("2026-11-30T00:00:00.5Z"),
        )
        # Missing source type is rejected; explicit "git" is required.
        self.assertEqual(
            guac.source_repositories({"namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]}),
            [],
        )

        pkg_purl, repo, dataset = self._minimal_mapped_dataset()
        dataset["scorecards"][repo]["data"]["date"] = "2026-11-30T00:00:00.123456001Z"
        with self.assertRaisesRegex(ValueError, "2026-11-30T00:00:00.123456001Z"):
            self._run_ingest_with_gql(dataset, {
                "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
                "IsDependency": [],
                "HasSourceAt": [{
                    "id": "h1",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]},
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                }],
                "scorecards": [{
                    "id": "sc-close-ns",
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                    "scorecard": {"timeScanned": "2026-11-30T00:00:00.123456999Z"},
                }],
                "CertifyVuln": [],
            })

    def test_grouped_backend_records_and_multiple_simultaneous_failures_remain_consistent(self):
        k1 = {"system": "PYPI", "name": "requests", "version": "2.32.2"}
        k2 = {"system": "PYPI", "name": "requests", "version": "2.32.3"}
        p1, p2 = pilot.purl(k1), pilot.purl(k2)
        repo = "github.com/psf/requests"
        ev_time = "2026-12-11T09:00:00Z"
        dataset = {
            "collected_at": "2026-12-11T10:00:00Z",
            "projects": [{"edges": []}],
            "packages": {
                p1: {
                    "key": k1,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps1", "sha256": "a" * 64}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": p1},
                    "syft_observed": True,
                },
                p2: {
                    "key": k2,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": {"collected_at": ev_time, "url": "https://deps2", "sha256": "b" * 64}},
                    "osv": {"status": "ok", "ids": [], "evidence": {}},
                    "artifact": {"status": "ok", "registry_purl": p2},
                    "syft_observed": True,
                },
            },
            "scorecards": {
                repo: {
                    "status": "ok",
                    "data": {"score": 7.7, "date": "2026-12-01", "checks": []},
                    "evidence": {"url": f"https://api.securityscorecards.dev/projects/{repo}", "sha256": "s1", "collected_at": ev_time},
                }
            },
        }
        # One grouped HasSourceAt object matching 2 mappings (source_associations == 1 < 2) plus duplicate Scorecard must pass.
        _, verification = self._run_ingest_with_gql(dataset, {
            "packages": [{"namespaces": [{"names": [{"versions": [{"purl": p1}, {"purl": p2}]}]}]}],
            "IsDependency": [],
            "HasSourceAt": [{
                "id": "grouped-hsa",
                "package": {"namespaces": [{"names": [{"versions": [{"purl": p1}, {"purl": p2}]}]}]},
                "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
            }],
            "scorecards": [
                {
                    "id": "sc-1",
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                    "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
                },
                {
                    "id": "sc-dup",
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                    "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
                },
            ],
            "CertifyVuln": [],
        })
        self.assertIs(verification["verified"], True)
        self.assertEqual(verification["counts"]["source_associations"], 1)
        self.assertEqual(verification["counts"]["expected_source_associations"], 2)
        self.assertEqual(verification["counts"]["verified_source_associations"], 2)
        self.assertEqual(verification["counts"]["missing_source_associations"], 0)
        self.assertEqual(verification["counts"]["scorecards"], 2)
        self.assertEqual(verification["counts"]["expected_scorecards"], 1)
        self.assertEqual(verification["counts"]["verified_scorecards"], 1)
        self.assertEqual(verification["counts"]["missing_scorecards"], 0)

        # Simultaneous HasSourceAt (1 missing of 2) and Scorecard failure must report both consistently.
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(dataset), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")

            class DualFailGQL:
                def __init__(self, endpoint, output):
                    pass

                def call(self, query, variables=None):
                    if "ingest" in query:
                        return {}
                    return {
                        "packages": [{"namespaces": [{"names": [{"versions": [{"purl": p1}, {"purl": p2}]}]}]}],
                        "IsDependency": [],
                        "HasSourceAt": [{
                            "id": "only-p1",
                            "package": {"namespaces": [{"names": [{"versions": [{"purl": p1}]}]}]},
                            "source": {"type": "git", "namespaces": [{"namespace": "github.com/psf", "names": [{"name": "requests"}]}]},
                        }],
                        "scorecards": [],
                        "CertifyVuln": [],
                    }

            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", DualFailGQL), patch.object(guac.subprocess, "run", return_value=proc):
                with self.assertRaises(ValueError) as ctx:
                    guac.ingest(args)
            self.assertIn("source associations", str(ctx.exception))
            self.assertIn("scorecards", str(ctx.exception))
            failed = pilot.read_json(run_dir / "guac" / "verification.json")
            self.assertIs(failed["verified"], False)
            self.assertEqual(len(failed["failures"]), 2)
            self.assertEqual(failed["counts"]["expected_source_associations"], 2)
            self.assertEqual(failed["counts"]["verified_source_associations"], 1)
            self.assertEqual(failed["counts"]["missing_source_associations"], 1)
            self.assertEqual(failed["counts"]["expected_scorecards"], 1)
            self.assertEqual(failed["counts"]["verified_scorecards"], 0)
            self.assertEqual(failed["counts"]["missing_scorecards"], 1)
            self.assertEqual(failed["missing_source_associations"], [{"purl": p2, "repository": repo}])
            self.assertEqual(failed["missing_scorecards"], [{"repository": repo, "timeScanned": "2026-12-01T00:00:00Z"}])


class GraphQLErrors(unittest.TestCase):
    def test_http_200_graphql_error_is_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = guac.GraphQL("http://localhost.invalid/query", tmp)
            with patch("guac.urlopen", return_value=io.BytesIO(b'{"data":null,"errors":[{"message":"failed"}]}')):
                with self.assertRaisesRegex(ValueError, "GUAC GraphQL error"):
                    client.call("{packages(pkgSpec:{}){id}}")


class OsvAdvisoryProvenance(unittest.TestCase):
    def test_ingest_attaches_per_advisory_provenance_and_includes_incomplete_findings(self):
        self.assertIs(guac.has_osv_matches, pilot.has_osv_matches)
        plain_key = {"system": "NPM", "name": "plain-pkg", "version": "1.0.0"}
        paged_key = {"system": "NPM", "name": "Haraka", "version": "2.8.8"}
        inc_key = {"system": "NPM", "name": "@Scope/Partial", "version": "1.0.0"}
        inc_empty_key = {"system": "NPM", "name": "empty-inc", "version": "1.0.0"}
        plain_purl = pilot.purl(plain_key)
        paged_purl = pilot.purl(paged_key)
        inc_purl = pilot.purl(inc_key)
        inc_empty_purl = pilot.purl(inc_empty_key)

        repo = "github.com/org/shared"
        t0, s0 = "2026-12-13T00:00:00Z", "0" * 64
        t1, s1 = "2026-12-13T00:00:01Z", "1" * 64
        t2, s2 = "2026-12-13T00:00:02Z", "2" * 64
        t_err, s_err = "2026-12-13T00:00:03Z", "3" * 64
        ev0 = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t0, "sha256": s0}
        ev1 = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t1, "sha256": s1}
        ev2 = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t2, "sha256": s2}
        ev_err = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t_err, "sha256": s_err, "error": "HTTP 503"}

        meta_ev = {"url": "https://deps.dev", "collected_at": t0, "sha256": "d" * 64}
        dataset = {
            "collected_at": t0,
            "projects": [{"root": plain_purl, "status": "ok", "edges": []}],
            "packages": {
                plain_purl: {
                    "key": plain_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": ["GHSA-plain"], "evidence": ev0},
                    "artifact": {"status": "ok", "registry_purl": plain_purl},
                    "syft_observed": True,
                },
                paged_purl: {
                    "key": paged_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {
                        "status": "ok",
                        "ids": ["GHSA-page1", "GHSA-page2"],
                        "evidence": ev2,
                        "page_evidence": [ev1, ev2],
                        "advisory_evidence": {"GHSA-page1": ev1, "GHSA-page2": ev2},
                    },
                    "artifact": {"status": "ok", "registry_purl": paged_purl},
                    "syft_observed": True,
                },
                inc_purl: {
                    "key": inc_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {
                        "status": "incomplete",
                        "ids": ["GHSA-part1"],
                        "evidence": ev1,
                        "page_evidence": [ev1, ev_err],
                        "advisory_evidence": {"GHSA-part1": ev1},
                    },
                    "artifact": {"status": "ok", "registry_purl": inc_purl},
                    "syft_observed": True,
                },
                inc_empty_purl: {
                    "key": inc_empty_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {
                        "status": "incomplete",
                        "ids": [],
                        "evidence": ev1,
                        "page_evidence": [ev1, ev_err],
                        "advisory_evidence": {},
                    },
                    "artifact": {"status": "ok", "registry_purl": inc_empty_purl},
                    "syft_observed": True,
                },
            },
            "scorecards": {
                repo: {
                    "status": "ok",
                    "data": {"score": 8.0, "date": "2026-12-01", "checks": []},
                    "evidence": {"url": f"https://api.securityscorecards.dev/projects/{repo}", "sha256": "sc-sha", "collected_at": t0},
                }
            },
        }
        calls = []
        all_purls = sorted(dataset["packages"])

        class CompliantFakeGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append((query, variables))
                if "ingest" in query:
                    return {}
                return {
                    "packages": [{"namespaces": [{"names": [{"versions": [{"purl": p} for p in all_purls]}]}]}],
                    "IsDependency": [],
                    "HasSourceAt": [
                        {
                            "id": f"h-{idx}",
                            "package": {"namespaces": [{"names": [{"versions": [{"purl": p}]}]}]},
                            "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "shared"}]}]},
                        }
                        for idx, p in enumerate(all_purls)
                    ],
                    "scorecards": [
                        {
                            "id": "sc-1",
                            "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "shared"}]}]},
                            "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
                        }
                    ],
                    "CertifyVuln": [
                        {
                            "id": "v-plain",
                            "package": {"namespaces": [{"names": [{"versions": [{"purl": plain_purl}]}]}]},
                            "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-plain"}]},
                        },
                        {
                            "id": "v-paged-1",
                            "package": {"namespaces": [{"names": [{"versions": [{"purl": paged_purl}]}]}]},
                            "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-page1"}]},
                        },
                        {
                            "id": "v-paged-2",
                            "package": {"namespaces": [{"names": [{"versions": [{"purl": paged_purl}]}]}]},
                            "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-page2"}]},
                        },
                        {
                            "id": "v-inc",
                            "package": {"namespaces": [{"names": [{"versions": [{"purl": inc_purl}]}]}]},
                            "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-part1"}]},
                        },
                    ],
                }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(dataset), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", CompliantFakeGQL), patch.object(guac.subprocess, "run", return_value=proc):
                guac.ingest(args)
            verification = pilot.read_json(run_dir / "guac" / "verification.json")

        self.assertIs(verification["verified"], True)
        self.assertEqual(verification["counts"]["expected_positive_osv_matches"], 4)
        self.assertEqual(verification["counts"]["verified_source_associations"], 4)
        self.assertEqual(verification["counts"]["verified_scorecards"], 1)

        vuln_call = next(v for q, v in calls if "ingestVulnerabilities" in q)
        self.assertEqual(
            [item["vulnerabilityInput"]["vulnerabilityID"] for item in vuln_call["v"]],
            ["GHSA-page1", "GHSA-page2", "GHSA-part1", "GHSA-plain"],
        )

        cert_call = next(v for q, v in calls if "ingestCertifyVulns" in q)
        by_pair = {}
        for pkg_in, vuln_in, meta_in in zip(cert_call["p"], cert_call["v"], cert_call["c"]):
            p = pkg_in["packageInput"]
            by_pair[(p["namespace"], p["name"], vuln_in["vulnerabilityInput"]["vulnerabilityID"])] = meta_in

        self.assertEqual(by_pair[("", "haraka", "GHSA-page1")]["documentRef"], "sha256:" + s1)
        self.assertEqual(by_pair[("", "haraka", "GHSA-page1")]["timeScanned"], t1)
        self.assertEqual(by_pair[("", "haraka", "GHSA-page2")]["documentRef"], "sha256:" + s2)
        self.assertEqual(by_pair[("", "haraka", "GHSA-page2")]["timeScanned"], t2)
        self.assertEqual(by_pair[("@scope", "partial", "GHSA-part1")]["documentRef"], "sha256:" + s1)
        self.assertEqual(by_pair[("@scope", "partial", "GHSA-part1")]["timeScanned"], t1)
        self.assertNotEqual(by_pair[("@scope", "partial", "GHSA-part1")]["documentRef"], "sha256:" + s_err)
        self.assertEqual(by_pair[("", "plain-pkg", "GHSA-plain")]["documentRef"], "sha256:" + s0)
        self.assertEqual(by_pair[("", "plain-pkg", "GHSA-plain")]["timeScanned"], t0)
        self.assertEqual(verification["counts"]["candidate_positive_osv_matches"], 4)
        self.assertEqual(verification["counts"]["attested_positive_osv_matches"], 4)
        self.assertEqual(verification["counts"]["verified_positive_osv_matches"], 4)
        self.assertEqual(verification["counts"]["missing_positive_osv_matches"], 0)
        self.assertEqual(verification["counts"]["skipped_vulnerability_attestations"], 0)
        self.assertEqual(verification["skipped_vulnerability_attestations"], [])
        self.assertEqual(verification["missing_positive_osv_matches"], [])

    def test_osv_advisory_evidence_and_scan_metadata_validation(self):
        valid_sha = "0123456789abcdef" * 4
        valid_ev = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": "2026-12-13T00:00:01Z", "sha256": valid_sha}
        # Non-paginated valid record falls back to top-level evidence.
        plain_osv = {"status": "ok", "ids": ["GHSA-1"], "evidence": valid_ev}
        meta, reason = guac.osv_scan_metadata(plain_osv, "GHSA-1")
        self.assertIsNone(reason)
        self.assertEqual(meta["timeScanned"], "2026-12-13T00:00:01Z")
        self.assertEqual(meta["documentRef"], "sha256:" + valid_sha)

        # Valid uppercase hex and offset/fractional RFC3339 timestamps are accepted cleanly.
        for raw_ts, raw_sha, expected_ts, expected_sha in (
            ("2026-12-13T05:30:01.25+05:30", "A" * 64, "2026-12-13T05:30:01.25+05:30", "a" * 64),
            ("2026-12-13t00:00:01z", "f" * 64, "2026-12-13T00:00:01Z", "f" * 64),
        ):
            ev_ok = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": raw_ts, "sha256": raw_sha}
            meta_ok, err_ok = guac.osv_scan_metadata({"status": "ok", "ids": ["GHSA-1"], "evidence": ev_ok}, "GHSA-1")
            self.assertIsNone(err_ok)
            self.assertEqual(meta_ok["timeScanned"], expected_ts)
            self.assertEqual(meta_ok["documentRef"], "sha256:" + expected_sha)

        # Paginated records never fall back to top-level evidence when advisory_evidence is empty or omits the advisory.
        for bad_paginated in (
            {"status": "ok", "ids": ["GHSA-1"], "evidence": valid_ev, "page_evidence": [valid_ev], "advisory_evidence": {}},
            {"status": "ok", "ids": ["GHSA-1"], "evidence": valid_ev, "page_evidence": [valid_ev], "advisory_evidence": {"GHSA-1": {}}},
            {"status": "ok", "ids": ["GHSA-1"], "evidence": valid_ev, "page_evidence": [valid_ev]},
            {"status": "ok", "ids": ["GHSA-1"], "evidence": valid_ev, "advisory_evidence": {"GHSA-other": valid_ev}},
        ):
            resolved, err = guac.osv_advisory_evidence(bad_paginated, "GHSA-1")
            self.assertIsNone(resolved)
            self.assertEqual(err, "missing_advisory_evidence")
            meta_bad, reason_bad = guac.osv_scan_metadata(bad_paginated, "GHSA-1")
            self.assertIsNone(meta_bad)
            self.assertEqual(reason_bad, "missing_advisory_evidence")

        # Missing/empty top-level evidence on non-paginated record fails safely.
        for empty_plain in (None, {}, {"status": "ok", "ids": ["GHSA-1"], "evidence": {}}):
            meta_bad, reason_bad = guac.osv_scan_metadata(empty_plain, "GHSA-1")
            self.assertIsNone(meta_bad)
            self.assertEqual(reason_bad, "missing_osv_evidence")

        # Invalid error/collected_at/sha256 combinations never produce ScanMetadataInput.
        for bad_ev, expected_reason in (
            ({**valid_ev, "error": "HTTP 503"}, "errored_osv_evidence"),
            ({**valid_ev, "error": ""}, "errored_osv_evidence"),
            ({"url": "https://api.osv.dev/v1/querybatch", "sha256": valid_sha}, "missing_or_invalid_osv_scan_time"),
            ({**valid_ev, "collected_at": None}, "missing_or_invalid_osv_scan_time"),
            ({**valid_ev, "collected_at": ""}, "missing_or_invalid_osv_scan_time"),
            ({**valid_ev, "collected_at": "2026-99-99"}, "missing_or_invalid_osv_scan_time"),
            ({**valid_ev, "collected_at": "2026-12-13 00:00:01Z"}, "missing_or_invalid_osv_scan_time"),
            ({**valid_ev, "collected_at": "2026-12-13T00:00:01"}, "missing_or_invalid_osv_scan_time"),
            ({**valid_ev, "collected_at": 123}, "missing_or_invalid_osv_scan_time"),
            ({**valid_ev, "collected_at": True}, "missing_or_invalid_osv_scan_time"),
            ({"url": "https://api.osv.dev/v1/querybatch", "collected_at": "2026-12-13T00:00:01Z"}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": None}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": ""}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "   "}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "abc123"}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "a" * 63}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "a" * 65}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "g" * 64}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "z" + "a" * 63}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "-" * 64}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": " " + "a" * 64}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": "٢" * 64}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": 999}, "missing_or_invalid_osv_sha256"),
            ({**valid_ev, "sha256": True}, "missing_or_invalid_osv_sha256"),
        ):
            osv = {"status": "ok", "ids": ["GHSA-1"], "evidence": valid_ev, "page_evidence": [valid_ev], "advisory_evidence": {"GHSA-1": bad_ev}}
            meta_bad, reason_bad = guac.osv_scan_metadata(osv, "GHSA-1")
            self.assertIsNone(meta_bad)
            self.assertEqual(reason_bad, expected_reason)

    def test_ingest_skips_invalid_advisory_evidence_deduplicates_and_tracks_diagnostics(self):
        pkg_a_key = {"system": "NPM", "name": "pkg-a", "version": "1.0.0"}
        pkg_b_key = {"system": "NPM", "name": "pkg-b", "version": "1.0.0"}
        pkg_c_key = {"system": "PYPI", "name": "pkg-c", "version": "1.0"}
        pkg_a = pilot.purl(pkg_a_key)
        pkg_b = pilot.purl(pkg_b_key)
        pkg_c = pilot.purl(pkg_c_key)

        repo = "github.com/org/shared"
        t1, s1 = "2026-12-13T00:00:01Z", "1" * 64
        t2, s2 = "2026-12-13T00:00:02Z", "2" * 64
        s_ok_64 = "a" * 64
        s_err_64 = "e" * 64
        ev_a = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t1, "sha256": s1}
        ev_b2 = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t2, "sha256": s2}
        meta_ev = {"url": "https://deps.dev", "collected_at": t1, "sha256": "d" * 64}

        dataset = {
            "collected_at": t1,
            "projects": [{"root": pkg_a, "status": "ok", "edges": []}],
            "packages": {
                pkg_a: {
                    "key": pkg_a_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {
                        "status": "ok",
                        "ids": ["GHSA-dup", "GHSA-dup", "", None, "   ", "GHSA-shared"],
                        "evidence": ev_a,
                    },
                    "artifact": {"status": "ok", "registry_purl": pkg_a},
                    "syft_observed": True,
                },
                pkg_b: {
                    "key": pkg_b_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {
                        "status": "incomplete",
                        "ids": ["GHSA-shared", "GHSA-empty", "GHSA-missing", "GHSA-bad-time", "GHSA-bad-sha", "GHSA-nonhex-sha", "GHSA-err"],
                        "evidence": ev_a,
                        "page_evidence": [ev_a, ev_b2],
                        "advisory_evidence": {
                            "GHSA-shared": ev_b2,
                            "GHSA-empty": {},
                            "GHSA-bad-time": {"collected_at": "bad-ts", "sha256": s_ok_64},
                            "GHSA-bad-sha": {"collected_at": t2, "sha256": "a" * 63},
                            "GHSA-nonhex-sha": {"collected_at": t2, "sha256": "z" * 64},
                            "GHSA-err": {"collected_at": t2, "sha256": s_err_64, "error": "HTTP 500"},
                        },
                    },
                    "artifact": {"status": "ok", "registry_purl": pkg_b},
                    "syft_observed": True,
                },
                pkg_c: {
                    "key": pkg_c_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {
                        "status": "ok",
                        "ids": ["GHSA-plain-bad"],
                        "evidence": {"collected_at": None, "sha256": None},
                    },
                    "artifact": {"status": "ok", "registry_purl": pkg_c},
                    "syft_observed": True,
                },
            },
            "scorecards": {
                repo: {
                    "status": "ok",
                    "data": {"score": 8.0, "date": "2026-12-01", "checks": []},
                    "evidence": {"url": f"https://api.securityscorecards.dev/projects/{repo}", "sha256": "sc-sha", "collected_at": t1},
                }
            },
        }
        all_purls = sorted(dataset["packages"])
        verify_payload = {
            "packages": [{"namespaces": [{"names": [{"versions": [{"purl": p} for p in all_purls]}]}]}],
            "IsDependency": [],
            "HasSourceAt": [
                {
                    "id": f"h-{idx}",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": p}]}]}]},
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "shared"}]}]},
                }
                for idx, p in enumerate(all_purls)
            ],
            "scorecards": [
                {
                    "id": "sc-1",
                    "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "shared"}]}]},
                    "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
                }
            ],
            "CertifyVuln": [
                {
                    "id": "v1",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_a}]}]}]},
                    "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-dup"}]},
                },
                {
                    "id": "v2",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_a}]}]}]},
                    "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-shared"}]},
                },
                {
                    "id": "v3",
                    "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_b}]}]}]},
                    "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-shared"}]},
                },
            ],
        }
        calls = []

        class AlignedGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append((query, variables))
                if "ingest" in query:
                    return {}
                return verify_payload

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(dataset), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", AlignedGQL), patch.object(guac.subprocess, "run", return_value=proc):
                with self.assertRaisesRegex(
                    ValueError,
                    "OSV vulnerability attestations were skipped because provenance was invalid or unavailable",
                ):
                    guac.ingest(args)
            verification = pilot.read_json(run_dir / "guac" / "verification.json")

        vuln_call = next(v for q, v in calls if "ingestVulnerabilities" in q)
        self.assertEqual(
            [item["vulnerabilityInput"]["vulnerabilityID"] for item in vuln_call["v"]],
            ["GHSA-dup", "GHSA-shared"],
        )
        cert_call = next(v for q, v in calls if "ingestCertifyVulns" in q)
        pairs = [
            (p["packageInput"]["name"], v["vulnerabilityInput"]["vulnerabilityID"], c["documentRef"], c["timeScanned"])
            for p, v, c in zip(cert_call["p"], cert_call["v"], cert_call["c"])
        ]
        self.assertEqual(
            pairs,
            [
                ("pkg-a", "GHSA-dup", "sha256:" + s1, t1),
                ("pkg-a", "GHSA-shared", "sha256:" + s1, t1),
                ("pkg-b", "GHSA-shared", "sha256:" + s2, t2),
            ],
        )
        self.assertIs(verification["verified"], False)
        self.assertEqual(
            verification["failures"],
            ["OSV vulnerability attestations were skipped because provenance was invalid or unavailable"],
        )
        self.assertEqual(verification["missing_positive_osv_matches"], [])
        self.assertEqual(verification["counts"]["candidate_positive_osv_matches"], 10)
        self.assertEqual(verification["counts"]["attested_positive_osv_matches"], 3)
        self.assertEqual(verification["counts"]["expected_positive_osv_matches"], 3)
        self.assertEqual(verification["counts"]["verified_positive_osv_matches"], 3)
        self.assertEqual(verification["counts"]["missing_positive_osv_matches"], 0)
        self.assertEqual(verification["counts"]["skipped_vulnerability_attestations"], 7)
        self.assertEqual(
            verification["skipped_vulnerability_attestations"],
            [
                {"purl": pkg_b, "vulnerability_id": "GHSA-empty", "reason": "missing_advisory_evidence"},
                {"purl": pkg_b, "vulnerability_id": "GHSA-missing", "reason": "missing_advisory_evidence"},
                {"purl": pkg_b, "vulnerability_id": "GHSA-bad-time", "reason": "missing_or_invalid_osv_scan_time"},
                {"purl": pkg_b, "vulnerability_id": "GHSA-bad-sha", "reason": "missing_or_invalid_osv_sha256"},
                {"purl": pkg_b, "vulnerability_id": "GHSA-nonhex-sha", "reason": "missing_or_invalid_osv_sha256"},
                {"purl": pkg_b, "vulnerability_id": "GHSA-err", "reason": "errored_osv_evidence"},
                {"purl": pkg_c, "vulnerability_id": "GHSA-plain-bad", "reason": "missing_or_invalid_osv_scan_time"},
            ],
        )

    def test_ingest_when_all_advisories_skipped_or_attested_missing_from_guac(self):
        pkg_key = {"system": "NPM", "name": "pkg-x", "version": "1.0.0"}
        pkg_purl = pilot.purl(pkg_key)
        repo = "github.com/org/x"
        t1 = "2026-12-13T00:00:01Z"
        s1 = "4" * 64
        ev = {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t1, "sha256": s1}

        def make_dataset(osv):
            return {
                "collected_at": t1,
                "projects": [{"root": pkg_purl, "status": "ok", "edges": []}],
                "packages": {
                    pkg_purl: {
                        "key": pkg_key,
                        "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                        "metadata": {"evidence": {"url": "https://deps.dev", "collected_at": t1, "sha256": "d" * 64}},
                        "osv": osv,
                        "artifact": {"status": "ok", "registry_purl": pkg_purl},
                        "syft_observed": True,
                    }
                },
                "scorecards": {
                    repo: {
                        "status": "ok",
                        "data": {"score": 8.0, "date": "2026-12-01", "checks": []},
                        "evidence": {"url": f"https://api.securityscorecards.dev/projects/{repo}", "sha256": "sc", "collected_at": t1},
                    }
                },
            }

        base_verify = {
            "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
            "IsDependency": [],
            "HasSourceAt": [{
                "id": "h1",
                "package": {"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]},
                "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "x"}]}]},
            }],
            "scorecards": [{
                "id": "sc1",
                "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "x"}]}]},
                "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
            }],
            "CertifyVuln": [],
        }

        calls = []

        class NoVulnGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append(query)
                if "ingest" in query:
                    return {}
                return base_verify

        # All 3 candidates skipped -> no vuln mutations called, verification fails due to skipped provenance.
        all_skipped_ds = make_dataset({
            "status": "ok",
            "ids": ["GHSA-no-ev", "GHSA-bad-sha", "GHSA-bad-time"],
            "evidence": ev,
            "page_evidence": [ev],
            "advisory_evidence": {
                "GHSA-bad-sha": {**ev, "sha256": "deadbeef"},
                "GHSA-bad-time": {**ev, "collected_at": "not-a-timestamp"},
            },
        })
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(all_skipped_ds), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", NoVulnGQL), patch.object(guac.subprocess, "run", return_value=proc):
                with self.assertRaisesRegex(
                    ValueError,
                    "OSV vulnerability attestations were skipped because provenance was invalid or unavailable",
                ):
                    guac.ingest(args)
            v_skip = pilot.read_json(run_dir / "guac" / "verification.json")
        self.assertFalse(any("ingestVulnerabilities" in q or "ingestCertifyVulns" in q for q in calls))
        self.assertIs(v_skip["verified"], False)
        self.assertEqual(
            v_skip["failures"],
            ["OSV vulnerability attestations were skipped because provenance was invalid or unavailable"],
        )
        self.assertEqual(v_skip["counts"]["candidate_positive_osv_matches"], 3)
        self.assertEqual(v_skip["counts"]["attested_positive_osv_matches"], 0)
        self.assertEqual(v_skip["counts"]["expected_positive_osv_matches"], 0)
        self.assertEqual(v_skip["counts"]["verified_positive_osv_matches"], 0)
        self.assertEqual(v_skip["counts"]["missing_positive_osv_matches"], 0)
        self.assertEqual(v_skip["counts"]["skipped_vulnerability_attestations"], 3)
        self.assertEqual(v_skip["missing_positive_osv_matches"], [])
        self.assertEqual(
            v_skip["skipped_vulnerability_attestations"],
            [
                {"purl": pkg_purl, "vulnerability_id": "GHSA-no-ev", "reason": "missing_advisory_evidence"},
                {"purl": pkg_purl, "vulnerability_id": "GHSA-bad-sha", "reason": "missing_or_invalid_osv_sha256"},
                {"purl": pkg_purl, "vulnerability_id": "GHSA-bad-time", "reason": "missing_or_invalid_osv_scan_time"},
            ],
        )

        # Mixed valid attested + skipped invalid -> missing attested AND skipped provenance are both reported independently.
        mixed_ds = make_dataset({
            "status": "ok",
            "ids": ["GHSA-expected", "GHSA-short-sha"],
            "evidence": ev,
            "page_evidence": [ev],
            "advisory_evidence": {
                "GHSA-expected": ev,
                "GHSA-short-sha": {**ev, "sha256": "deadbeef"},
            },
        })
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(mixed_ds), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", NoVulnGQL), patch.object(guac.subprocess, "run", return_value=proc):
                with self.assertRaises(ValueError) as ctx:
                    guac.ingest(args)
            v_fail = pilot.read_json(run_dir / "guac" / "verification.json")
        self.assertIn("GUAC is missing specific collected OSV matches", str(ctx.exception))
        self.assertIn(
            "OSV vulnerability attestations were skipped because provenance was invalid or unavailable",
            str(ctx.exception),
        )
        self.assertIs(v_fail["verified"], False)
        self.assertEqual(
            v_fail["failures"],
            [
                "GUAC is missing specific collected OSV matches",
                "OSV vulnerability attestations were skipped because provenance was invalid or unavailable",
            ],
        )
        self.assertEqual(v_fail["counts"]["candidate_positive_osv_matches"], 2)
        self.assertEqual(v_fail["counts"]["attested_positive_osv_matches"], 1)
        self.assertEqual(v_fail["counts"]["expected_positive_osv_matches"], 1)
        self.assertEqual(v_fail["counts"]["verified_positive_osv_matches"], 0)
        self.assertEqual(v_fail["counts"]["missing_positive_osv_matches"], 1)
        self.assertEqual(v_fail["counts"]["skipped_vulnerability_attestations"], 1)
        self.assertEqual(
            v_fail["skipped_vulnerability_attestations"],
            [{"purl": pkg_purl, "vulnerability_id": "GHSA-short-sha", "reason": "missing_or_invalid_osv_sha256"}],
        )
        self.assertEqual(
            v_fail["missing_positive_osv_matches"],
            [{"purl": pkg_purl, "vulnerabilityID": "ghsa-expected"}],
        )


class GuacDatasetAndSbomRobustness(unittest.TestCase):
    def test_joined_sbom_schema_validation_and_malformed_record_isolation(self):
        base_ds = {"collected_at": "2026-12-13T00:00:00Z", "projects": [], "packages": {}}
        for bad_ds in ([], None, {}, {"projects": None, "packages": {}}, {"projects": [], "packages": None}):
            with self.assertRaises(ValueError):
                guac.joined_sbom(bad_ds, {})
        for bad_syft in ([], None, {"components": "not-a-list"}, {"components": 123}):
            with self.assertRaises(ValueError):
                guac.joined_sbom(base_ds, bad_syft)

        # Missing/null components, non-dict components, null artifacts, malformed packages/edges,
        # and leftover edges in non-usable graphs do not crash or leak edges.
        good_key = {"system": "PYPI", "name": "requests", "version": "2.32.3"}
        good_purl = pilot.purl(good_key)
        dep_key = {"system": "PYPI", "name": "idna", "version": "3.10"}
        dep_purl = pilot.purl(dep_key)
        ds = {
            "projects": [
                {
                    "root": good_purl,
                    "status": "ok",
                    "nodes": [{"purl": good_purl, "depth": 0}, {"purl": dep_purl, "depth": 1}],
                    "edges": [
                        {"from": good_purl, "to": dep_purl},
                        None,
                        {},
                        {"from": "", "to": dep_purl},
                        {"from": good_purl, "to": None},
                    ],
                },
                {
                    "root": "pkg:pypi/part-root@1.0",
                    "status": "partial",
                    "nodes": [{"purl": "pkg:pypi/part-root@1.0", "depth": 0}],
                    "edges": [{"from": "pkg:pypi/part-root@1.0", "to": dep_purl}],
                },
                {
                    "root": "pkg:pypi/err-root@1.0",
                    "status": "error",
                    "nodes": [],
                    "edges": [{"from": "pkg:pypi/err-root@1.0", "to": "pkg:pypi/leaked@1.0"}],
                },
                {
                    "root": "pkg:pypi/invalid-empty@1.0",
                    "status": "ok",
                    "nodes": [],
                    "edges": [{"from": "pkg:pypi/invalid-empty@1.0", "to": "pkg:pypi/leaked@1.0"}],
                },
                {"edges": [{"from": "pkg:pypi/unnamed@1.0", "to": "pkg:pypi/leaked@1.0"}]},
                None,
            ],
            "packages": {
                good_purl: {"key": good_key, "artifact": None, "syft_observed": True},
                dep_purl: {"key": dep_key, "artifact": {"status": "ok", "registry_purl": None}, "syft_observed": None},
                "pkg:pypi/bad-none@1.0": None,
                "pkg:pypi/bad-key@1.0": {"key": {"name": "", "version": "1.0"}},
            },
        }
        cdx_null = guac.joined_sbom(ds, {"components": None})
        self.assertEqual([c["purl"] for c in cdx_null["components"]], [dep_purl, good_purl])
        self.assertEqual(
            cdx_null["dependencies"],
            [
                {"ref": "pkg:pypi/part-root@1.0", "dependsOn": [dep_purl]},
                {"ref": good_purl, "dependsOn": [dep_purl]},
            ],
        )

        # Positive control with non-dict sibling component and valid hash enrichment.
        hashes = [{"alg": "SHA-256", "content": "deadbeef"}]
        cdx_enriched = guac.joined_sbom(ds, {"components": [None, "bad", {"purl": dep_purl, "hashes": hashes}]})
        by_purl = {c["purl"]: c for c in cdx_enriched["components"]}
        self.assertEqual(by_purl[dep_purl]["hashes"], hashes)

    def test_ingest_rejects_invalid_top_level_and_handles_empty_valid_dataset(self):
        for bad_ds in ([], {"projects": [], "packages": {}}, {"projects": None, "packages": {}, "scorecards": {}}):
            with tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp)
                (run_dir / "dataset.json").write_text(json.dumps(bad_ds), encoding="utf-8")
                (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
                args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
                with self.assertRaises(ValueError):
                    guac.ingest(args)

        calls = []

        class EmptyGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append(query)
                return {"packages": [], "IsDependency": [], "HasSourceAt": [], "scorecards": [], "CertifyVuln": []}

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(
                json.dumps({"collected_at": "2026-12-13T00:00:00Z", "projects": [], "packages": {}, "scorecards": {}}),
                encoding="utf-8",
            )
            (run_dir / "syft.cdx.json").write_text("{}", encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", EmptyGQL), patch.object(guac.subprocess, "run", return_value=proc):
                guac.ingest(args)
            v = pilot.read_json(run_dir / "guac" / "verification.json")
        self.assertEqual(len(calls), 1)
        self.assertIs(v["verified"], True)
        self.assertEqual(v["counts"]["expected_package_versions"], 0)
        self.assertEqual(v["counts"]["expected_distinct_edges"], 0)

    def test_ingest_isolates_malformed_records_and_leftover_edges_and_passes_valid_control(self):
        root_key = {"system": "NPM", "name": "JSONStream", "version": "1.0.0"}
        dep_key = {"system": "PYPI", "name": "idna", "version": "3.10"}
        root_purl = pilot.purl(root_key)
        dep_purl = pilot.purl(dep_key)
        t1 = "2026-12-13T00:00:01Z"
        sha64 = "a" * 64
        repo = "github.com/org/js"
        meta_ev = {"url": "https://deps.dev", "collected_at": t1, "sha256": sha64}

        # Valid positive control with ok graph, usable partial graph, and invalid/error graphs carrying leftover edges.
        valid_ds = {
            "collected_at": t1,
            "projects": [
                {
                    "root": root_purl,
                    "status": "ok",
                    "nodes": [{"purl": root_purl, "depth": 0}, {"purl": dep_purl, "depth": 1}],
                    "edges": [{"from": root_purl, "to": dep_purl}],
                },
                {
                    "root": "pkg:pypi/unavailable@1.0",
                    "status": "error",
                    "nodes": [],
                    "edges": [{"from": "pkg:pypi/unavailable@1.0", "to": "pkg:pypi/ghost@1.0"}],
                },
            ],
            "packages": {
                root_purl: {
                    "key": root_key,
                    "mapping": {"repository": repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": repo, "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": ["GHSA-root"], "evidence": {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t1, "sha256": sha64}},
                    "artifact": {"status": "ok", "registry_purl": root_purl},
                    "syft_observed": True,
                },
                dep_purl: {
                    "key": dep_key,
                    "mapping": {"repository": None, "status": "unknown", "candidates": []},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": [], "evidence": {"url": "https://api.osv.dev/v1/querybatch", "collected_at": t1, "sha256": sha64}},
                    "artifact": None,
                    "syft_observed": None,
                },
            },
            "scorecards": {
                repo: {"status": "ok", "data": {"score": 8.0, "date": "2026-12-01", "checks": []}, "evidence": meta_ev},
                "github.com/org/null-card": None,
            },
        }

        class ControlGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                if "ingest" in query:
                    return {}
                return {
                    "packages": [{"namespaces": [{"names": [{"versions": [{"purl": root_purl}, {"purl": dep_purl}]}]}]}],
                    "IsDependency": [{
                        "id": "e1",
                        "package": {"namespaces": [{"names": [{"versions": [{"purl": root_purl}]}]}]},
                        "dependencyPackage": {"namespaces": [{"names": [{"versions": [{"purl": dep_purl}]}]}]},
                    }],
                    "HasSourceAt": [{
                        "id": "h1",
                        "package": {"namespaces": [{"names": [{"versions": [{"purl": root_purl}]}]}]},
                        "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "js"}]}]},
                    }],
                    "scorecards": [{
                        "id": "sc1",
                        "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "js"}]}]},
                        "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
                    }],
                    "CertifyVuln": [{
                        "id": "v1",
                        "package": {"namespaces": [{"names": [{"versions": [{"purl": root_purl}]}]}]},
                        "vulnerability": {"type": "osv", "vulnerabilityIDs": [{"vulnerabilityID": "ghsa-root"}]},
                    }],
                }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(valid_ds), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": null}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", ControlGQL), patch.object(guac.subprocess, "run", return_value=proc):
                guac.ingest(args)
            v_ctrl = pilot.read_json(run_dir / "guac" / "verification.json")
            joined = pilot.read_json(run_dir / "joined.cdx.json")

        self.assertIs(v_ctrl["verified"], True)
        self.assertEqual(v_ctrl["counts"]["expected_distinct_edges"], 1)
        self.assertEqual(joined["dependencies"], [{"ref": root_purl, "dependsOn": [dep_purl]}])

        # Malformed package + invalid mapping/metadata -> safely skipped without crashes and recorded in verification failures.
        bad_ds = copy.deepcopy(valid_ds)
        bad_ds["packages"]["pkg:pypi/bad-entry@1.0"] = None
        bad_ds["packages"][dep_purl]["mapping"] = {
            "repository": "github.com/org/no-meta",
            "status": "verified",
            "confidence": "verified",
            "candidates": [{"repository": "github.com/org/no-meta", "provenance": "PYPI_PUBLISH_ATTESTATION"}],
        }
        bad_ds["packages"][dep_purl]["metadata"] = None

        class PartialBadGQL(ControlGQL):
            def call(self, query, variables=None):
                res = super().call(query, variables)
                if "ingest" in query:
                    return res
                return res

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "dataset.json").write_text(json.dumps(bad_ds), encoding="utf-8")
            (run_dir / "syft.cdx.json").write_text('{"components": [null]}', encoding="utf-8")
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", PartialBadGQL), patch.object(guac.subprocess, "run", return_value=proc):
                with self.assertRaises(ValueError) as ctx:
                    guac.ingest(args)
            v_bad = pilot.read_json(run_dir / "guac" / "verification.json")
        self.assertIs(v_bad["verified"], False)
        self.assertIn("Malformed package records were skipped during ingestion", str(ctx.exception))
        self.assertIn("Source associations were skipped because mapping or metadata evidence was invalid", str(ctx.exception))
        self.assertEqual(v_bad["skipped_packages"], [{"purl": "pkg:pypi/bad-entry@1.0", "reason": "malformed_package_record"}])
        self.assertEqual(
            v_bad["skipped_source_associations"],
            [{"purl": dep_purl, "repository": "github.com/org/no-meta", "reason": "missing_metadata_evidence"}],
        )
        self.assertEqual(v_bad["counts"]["expected_source_associations"], 1)
        self.assertEqual(v_bad["counts"]["verified_source_associations"], 1)
        self.assertEqual(v_bad["counts"]["skipped_packages"], 1)
        self.assertEqual(v_bad["counts"]["skipped_source_associations"], 1)

    def test_has_source_at_input_enforces_exact_64_hex_sha256_and_normalizes_case(self):
        base_time = "2026-12-13T00:00:00Z"
        for raw_sha, expected_lower in (
            ("0123456789abcdef" * 4, "0123456789abcdef" * 4),
            ("F" * 64, "f" * 64),
        ):
            pkg = {
                "mapping": {"repository": "github.com/org/repo", "candidates": []},
                "metadata": {"evidence": {"url": "https://deps.dev", "collected_at": base_time, "sha256": raw_sha}},
            }
            spec, err = guac.has_source_at_input(pkg)
            self.assertIsNone(err)
            self.assertEqual(spec["documentRef"], "sha256:" + expected_lower)

        for bad_sha in (
            None,
            True,
            123,
            "",
            "   ",
            "m1",
            "a" * 63,
            "a" * 65,
            "g" * 64,
            "-" * 64,
            " " + "a" * 64,
            "a" * 64 + "\n",
            "٢" * 64,
        ):
            pkg = {
                "mapping": {"repository": "github.com/org/repo", "candidates": []},
                "metadata": {"evidence": {"url": "https://deps.dev", "collected_at": base_time, "sha256": bad_sha}},
            }
            spec, err = guac.has_source_at_input(pkg)
            self.assertIsNone(spec)
            self.assertEqual(err, "missing_or_invalid_metadata_sha256")

    def test_repository_identity_validation_rejects_malformed_and_preserves_valid(self):
        for good_repo in ("github.com/org/repo", "github.com/scope/pkg-name", "github.com/sub/org/repo"):
            self.assertEqual(guac.valid_source_repository(good_repo), good_repo)

        bad_repos = (
            "github.com//repo",
            "github.com/org/my repo",
            "github.com/org/\trepo",
            " github.com/org/repo",
            "github.com/org/repo ",
            "/repo",
            "org/",
            "/",
            "noslash",
            "",
            123,
        )
        for bad_repo in bad_repos:
            self.assertIsNone(guac.valid_source_repository(bad_repo))

        # Integration through ingest() fails verification without emitting invalid HasSourceAt/Source.
        pkg_key = {"system": "PYPI", "name": "bad-repo-pkg", "version": "1.0"}
        pkg_purl = pilot.purl(pkg_key)
        t1 = "2026-12-13T00:00:00Z"
        for bad_repo in ("github.com//repo", "github.com/org/my repo"):
            ds = {
                "collected_at": t1,
                "projects": [],
                "packages": {
                    pkg_purl: {
                        "key": pkg_key,
                        "mapping": {"repository": bad_repo, "status": "mapped", "candidates": []},
                        "metadata": {"evidence": {"url": "https://deps.dev", "collected_at": t1, "sha256": "a" * 64}},
                        "osv": {"status": "ok", "ids": []},
                        "artifact": {"status": "ok", "registry_purl": pkg_purl},
                        "syft_observed": True,
                    }
                },
                "scorecards": {},
            }
            calls = []

            class SpyGQL:
                def __init__(self, endpoint, output):
                    pass

                def call(self, query, variables=None):
                    calls.append(query)
                    if "ingest" in query:
                        return {}
                    return {
                        "packages": [{"namespaces": [{"names": [{"versions": [{"purl": pkg_purl}]}]}]}],
                        "IsDependency": [],
                        "HasSourceAt": [],
                        "scorecards": [],
                        "CertifyVuln": [],
                    }

            with tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp)
                (run_dir / "dataset.json").write_text(json.dumps(ds), encoding="utf-8")
                (run_dir / "syft.cdx.json").write_text('{"components": []}', encoding="utf-8")
                args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
                proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
                with patch.object(guac, "GraphQL", SpyGQL), patch.object(guac.subprocess, "run", return_value=proc):
                    with self.assertRaisesRegex(ValueError, "Source associations were skipped"):
                        guac.ingest(args)
                v = pilot.read_json(run_dir / "guac" / "verification.json")
            self.assertFalse(any("ingestSources" in q or "ingestHasSourceAts" in q for q in calls))
            self.assertIs(v["verified"], False)
            self.assertEqual(
                v["skipped_source_associations"],
                [{"purl": pkg_purl, "repository": bad_repo, "reason": "invalid_repository_identifier"}],
            )

    def test_usable_project_edges_validates_graph_nodes_consistently_with_pilot(self):
        valid_edge = {"from": "pkg:pypi/good@1.0", "to": "pkg:pypi/dep@1.0"}
        partial_edge = {"from": "pkg:pypi/part@1.0", "to": "pkg:pypi/dep2@1.0"}
        leaked_edge = {"from": "pkg:pypi/bad@1.0", "to": "pkg:pypi/should-not-emit@1.0"}
        projects = [
            {
                "root": "pkg:pypi/good@1.0",
                "status": "ok",
                "nodes": [
                    {"purl": "pkg:pypi/good@1.0", "depth": 0},
                    {"purl": "pkg:pypi/dep@1.0", "depth": 1},
                    {"purl": "pkg:pypi/orphan@1.0", "depth": None},
                ],
                "edges": [valid_edge],
            },
            {
                "root": "pkg:pypi/part@1.0",
                "status": "partial",
                "nodes": [{"purl": "pkg:pypi/part@1.0", "depth": 0}, {"purl": "pkg:pypi/dep2@1.0", "depth": 1}],
                "edges": [partial_edge],
            },
            {"root": "pkg:pypi/missing-nodes@1.0", "status": "ok", "edges": [leaked_edge]},
            {"root": "pkg:pypi/null-nodes@1.0", "status": "ok", "nodes": None, "edges": [leaked_edge]},
            {"root": "pkg:pypi/empty-nodes@1.0", "status": "ok", "nodes": [], "edges": [leaked_edge]},
            {"root": "pkg:pypi/bad-nodes-type@1.0", "status": "ok", "nodes": "bad", "edges": [leaked_edge]},
            {"root": "pkg:pypi/non-dict-node@1.0", "status": "ok", "nodes": [None], "edges": [leaked_edge]},
            {"root": "pkg:pypi/no-purl-node@1.0", "status": "ok", "nodes": [{"depth": 0}], "edges": [leaked_edge]},
            {"root": "pkg:pypi/blank-purl@1.0", "status": "ok", "nodes": [{"purl": "  ", "depth": 0}], "edges": [leaked_edge]},
            {"root": "pkg:pypi/no-depth@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/no-depth@1.0"}], "edges": [leaked_edge]},
            {"root": "pkg:pypi/bool-depth@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/bool-depth@1.0", "depth": True}], "edges": [leaked_edge]},
            {"root": "pkg:pypi/str-depth@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/str-depth@1.0", "depth": "1"}], "edges": [leaked_edge]},
            {"root": "pkg:pypi/neg-depth@1.0", "status": "ok", "nodes": [{"purl": "pkg:pypi/neg-depth@1.0", "depth": -1}], "edges": [leaked_edge]},
            {
                "root": "pkg:npm/jsonstream@1.0.0",
                "status": "ok",
                "nodes": [
                    {"purl": "pkg:npm/JSONStream@1.0.0", "depth": 0},
                    {"purl": "pkg:npm/jsonstream@1.0.0", "depth": 1},
                ],
                "edges": [leaked_edge],
            },
            {
                "root": "pkg:pypi/typing-extensions@4.12.2",
                "status": "ok",
                "nodes": [
                    {"purl": "pkg:pypi/Typing_Extensions@4.12.2", "depth": 0},
                    {"purl": "pkg:pypi/typing-extensions@4.12.2", "depth": 1},
                ],
                "edges": [leaked_edge],
            },
        ]
        self.assertEqual(
            guac.usable_project_edges(projects),
            {(valid_edge["from"], valid_edge["to"]), (partial_edge["from"], partial_edge["to"])},
        )
        cdx = guac.joined_sbom({"projects": projects, "packages": {}}, {})
        self.assertEqual(
            cdx["dependencies"],
            [
                {"ref": "pkg:pypi/good@1.0", "dependsOn": ["pkg:pypi/dep@1.0"]},
                {"ref": "pkg:pypi/part@1.0", "dependsOn": ["pkg:pypi/dep2@1.0"]},
            ],
        )

    def test_ingest_writes_utf8_lf_log_and_resolves_windows_guacone_path(self):
        seen_subproc = []

        class EmptyGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                return {"packages": [], "IsDependency": [], "HasSourceAt": [], "scorecards": [], "CertifyVuln": []}

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "café — run"
            pilot.write_json(run_dir / "dataset.json", {"collected_at": "2026-12-13T00:00:00Z", "projects": [], "packages": {}, "scorecards": {}})
            pilot.write_json(run_dir / "syft.cdx.json", {"components": []})
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "tools\\guacone.exe"})()

            def fake_run(cmd, **kwargs):
                seen_subproc.append((cmd[0], kwargs.get("encoding"), kwargs.get("errors")))
                return type("Proc", (), {"stdout": "ok — 日本語\r\n", "stderr": "warn café\r\n", "check_returncode": lambda self: None})()

            with patch.object(guac, "GraphQL", EmptyGQL), patch.object(guac.subprocess, "run", side_effect=fake_run):
                guac.ingest(args)
            log_bytes = (run_dir / "guac" / "ingest.log").read_bytes()
        self.assertEqual(seen_subproc, [(str(Path("tools\\guacone.exe").resolve()), "utf-8", "replace")])
        self.assertNotIn(b"\r", log_bytes)
        self.assertEqual(log_bytes.decode("utf-8"), "ok — 日本語\nwarn café\n")

    def test_ambiguous_or_inferred_mappings_cannot_produce_has_source_at_or_scorecard_verification(self):
        t1 = "2026-12-13T00:00:00Z"
        sha64 = "a" * 64
        meta_ev = {"url": "https://deps.dev", "collected_at": t1, "sha256": sha64}
        ver_key = {"system": "PYPI", "name": "verified-pkg", "version": "1.0"}
        amb_key = {"system": "NPM", "name": "ambiguous-pkg", "version": "1.0.0"}
        inf_key = {"system": "NPM", "name": "inferred-pkg", "version": "1.0.0"}
        ver_purl = pilot.purl(ver_key)
        amb_purl = pilot.purl(amb_key)
        inf_purl = pilot.purl(inf_key)
        ds = {
            "collected_at": t1,
            "projects": [],
            "packages": {
                ver_purl: {
                    "key": ver_key,
                    "mapping": {"repository": "github.com/org/verified", "status": "verified", "confidence": "verified", "candidates": [{"repository": "github.com/org/verified", "provenance": "PYPI_PUBLISH_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": []},
                },
                amb_purl: {
                    "key": amb_key,
                    "mapping": {"repository": "github.com/org/fork", "status": "ambiguous", "confidence": "ambiguous", "candidates": [{"repository": "github.com/org/fork"}, {"repository": "github.com/org/upstream"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": []},
                },
                inf_purl: {
                    "key": inf_key,
                    "mapping": {"repository": "github.com/org/inferred", "status": "inferred", "confidence": "inferred", "candidates": [{"repository": "github.com/org/inferred"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": []},
                },
            },
            "scorecards": {
                "github.com/org/verified": {"status": "ok", "data": {"score": 9.0, "date": "2026-12-01", "checks": []}, "evidence": meta_ev},
                "github.com/org/fork": {"status": "ok", "data": {"score": 2.0, "date": "2026-12-01", "checks": []}, "evidence": meta_ev},
                "github.com/org/inferred": {"status": "ok", "data": {"score": 8.0, "date": "2026-12-01", "checks": []}, "evidence": meta_ev},
            },
        }
        calls = []

        class MappingGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append((query, variables))
                if "ingest" in query:
                    return {}
                return {
                    "packages": [{"namespaces": [{"names": [{"versions": [{"purl": ver_purl}, {"purl": amb_purl}, {"purl": inf_purl}]}]}]}],
                    "IsDependency": [],
                    "HasSourceAt": [{
                        "id": "h1",
                        "package": {"namespaces": [{"names": [{"versions": [{"purl": ver_purl}]}]}]},
                        "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "verified"}]}]},
                    }],
                    "scorecards": [{
                        "id": "sc1",
                        "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "verified"}]}]},
                        "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
                    }],
                    "CertifyVuln": [],
                }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            pilot.write_json(run_dir / "dataset.json", ds)
            pilot.write_json(run_dir / "syft.cdx.json", {"components": []})
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", MappingGQL), patch.object(guac.subprocess, "run", return_value=proc):
                with self.assertRaisesRegex(ValueError, "Source associations were skipped"):
                    guac.ingest(args)
            v = pilot.read_json(run_dir / "guac" / "verification.json")
        hsa_call = next(vars_dict for q, vars_dict in calls if "ingestHasSourceAts" in q)
        self.assertEqual([item["packageInput"]["name"] for item in hsa_call["p"]], ["verified-pkg"])
        self.assertEqual(v["counts"]["expected_source_associations"], 1)
        self.assertEqual(v["counts"]["skipped_source_associations"], 1)
        self.assertEqual(v["counts"]["excluded_inferred_mappings"], 1)
        self.assertEqual(sorted(v["unmapped_scorecards"]), ["github.com/org/fork", "github.com/org/inferred"])

    def test_joined_sbom_normalizes_pypi_preserves_original_and_separates_qualifiers(self):
        pypi_id = "pkg:pypi/typing-extensions@4.12.2"
        arch_id = "pkg:pypi/numpy@2.0.0?arch=x86_64"
        bad_id = "pkg:unknown-eco/foo@1.0"
        ds = {
            "collected_at": "2026-12-13T00:00:00Z",
            "projects": [],
            "packages": {
                pypi_id: {"key": {"system": "PYPI", "name": "typing-extensions", "version": "4.12.2"}, "artifact": {"status": "ok"}, "syft_observed": True},
                arch_id: {"key": {"system": "PYPI", "name": "numpy", "version": "2.0.0"}, "artifact": {"status": "ok"}, "syft_observed": False},
                bad_id: {"key": {"system": "PYPI", "name": "foo", "version": "1.0"}, "artifact": {"status": "ok"}, "syft_observed": None},
            },
        }
        syft = {
            "components": [
                {"purl": "pkg:pypi/Typing_Extensions@4.12.2?vcs_url=https://example.com", "hashes": [{"alg": "SHA-256", "content": "py"}]},
                {"purl": "pkg:pypi/numpy@2.0.0?arch=aarch64", "hashes": [{"alg": "SHA-256", "content": "arm"}]},
                {"purl": bad_id, "hashes": [{"alg": "SHA-256", "content": "nope"}]},
            ]
        }
        cdx = guac.joined_sbom(ds, syft)
        by_purl = {c["purl"]: c for c in cdx["components"]}
        py_props = {p["name"]: p["value"] for p in by_purl[pypi_id]["properties"]}
        self.assertEqual(py_props["bear:syft-purl"], "pkg:pypi/Typing_Extensions@4.12.2")
        self.assertEqual(py_props["bear:syft-normalized-purl"], pypi_id)
        self.assertEqual(by_purl[pypi_id]["hashes"], [{"alg": "SHA-256", "content": "py"}])
        self.assertNotIn("hashes", by_purl[arch_id])
        self.assertNotIn("hashes", by_purl[bad_id])

    def test_inferred_or_legacy_mapped_without_verified_provenance_does_not_fail_unrelated_verified_ingest(self):
        t1 = "2026-12-14T00:00:00Z"
        sha64 = "a" * 64
        meta_ev = {"url": "https://deps.dev", "collected_at": t1, "sha256": sha64}
        ver_key = {"system": "PYPI", "name": "verified-pkg", "version": "1.0"}
        leg_key = {"system": "NPM", "name": "legacy-unverified", "version": "1.0.0"}
        ver_purl = pilot.purl(ver_key)
        leg_purl = pilot.purl(leg_key)
        ver_repo = "github.com/org/verified"
        leg_repo = "github.com/org/legacy-unverified"
        ds = {
            "collected_at": t1,
            "projects": [],
            "packages": {
                ver_purl: {
                    "key": ver_key,
                    "mapping": {"repository": ver_repo, "status": "verified", "confidence": "verified", "candidates": [{"repository": ver_repo, "provenance": "SLSA_ATTESTATION"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": []},
                },
                leg_purl: {
                    "key": leg_key,
                    "mapping": {"repository": leg_repo, "status": "mapped", "candidates": [{"repository": leg_repo, "provenance": "UNVERIFIED_METADATA"}]},
                    "metadata": {"evidence": meta_ev},
                    "osv": {"status": "ok", "ids": []},
                },
            },
            "scorecards": {
                ver_repo: {"status": "ok", "data": {"score": 9.0, "date": "2026-12-01", "checks": []}, "evidence": meta_ev},
            },
        }
        calls = []

        class ValidControlGQL:
            def __init__(self, endpoint, output):
                pass

            def call(self, query, variables=None):
                calls.append((query, variables))
                if "ingest" in query:
                    return {}
                return {
                    "packages": [{"namespaces": [{"names": [{"versions": [{"purl": ver_purl}, {"purl": leg_purl}]}]}]}],
                    "IsDependency": [],
                    "HasSourceAt": [{
                        "id": "h1",
                        "package": {"namespaces": [{"names": [{"versions": [{"purl": ver_purl}]}]}]},
                        "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "verified"}]}]},
                    }],
                    "scorecards": [{
                        "id": "sc1",
                        "source": {"type": "git", "namespaces": [{"namespace": "github.com/org", "names": [{"name": "verified"}]}]},
                        "scorecard": {"timeScanned": "2026-12-01T00:00:00Z"},
                    }],
                    "CertifyVuln": [],
                }

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            pilot.write_json(run_dir / "dataset.json", ds)
            pilot.write_json(run_dir / "syft.cdx.json", {"components": []})
            args = type("Args", (), {"run": str(run_dir), "endpoint": "http://localhost/query", "guacone": "guacone"})()
            proc = type("Proc", (), {"stdout": "", "stderr": "", "check_returncode": lambda self: None})()
            with patch.object(guac, "GraphQL", ValidControlGQL), patch.object(guac.subprocess, "run", return_value=proc):
                guac.ingest(args)
            v = pilot.read_json(run_dir / "guac" / "verification.json")
        self.assertIs(v["verified"], True)
        self.assertEqual(v["counts"]["expected_source_associations"], 1)
        self.assertEqual(v["counts"]["excluded_inferred_mappings"], 1)
        self.assertEqual(v["excluded_inferred_mappings"], [{"purl": leg_purl, "repository": leg_repo, "reason": "unverified_mapping_provenance"}])
        hsa_call = next(vars_dict for q, vars_dict in calls if "ingestHasSourceAts" in q)
        self.assertEqual([item["packageInput"]["name"] for item in hsa_call["p"]], ["verified-pkg"])



if __name__ == "__main__":
    unittest.main()
