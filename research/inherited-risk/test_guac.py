# SPDX-License-Identifier: Apache-2.0
import copy
import io
import tempfile
import unittest
from unittest.mock import patch

import guac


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


class GraphQLErrors(unittest.TestCase):
    def test_http_200_graphql_error_is_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = guac.GraphQL("http://localhost.invalid/query", tmp)
            with patch("guac.urlopen", return_value=io.BytesIO(b'{"data":null,"errors":[{"message":"failed"}]}')):
                with self.assertRaisesRegex(ValueError, "GUAC GraphQL error"):
                    client.call("{packages(pkgSpec:{}){id}}")


if __name__ == "__main__":
    unittest.main()
