"""Minimal graph fixtures. No npm, external packages or network access required."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from check import compare, main


def package(path, name, version, *children):
    return {"location": path, "name": name, "version": version, "to": list(children)}


def document(components, links):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"bom-ref": ref, "purl": "pkg:npm/" + key}
            for ref, key in components.items()
        ],
        "dependencies": [
            {"ref": parent, "dependsOn": children} for parent, children in links.items()
        ],
    }


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.query = [
            package("", "root", "1", "node_modules/a"),
            package("node_modules/a", "a", "2"),
        ]
        self.ids = {"R": "root@1", "A": "a@2"}

    def test_listed_without_link(self):
        report = compare(self.query, document(self.ids, {}))
        self.assertEqual(report["missing_components"], [])
        self.assertEqual(report["missing_links"], [("root@1", "a@2")])
        self.assertEqual(report["unreachable_components"], ["a@2"])
        self.assertFalse(report["target_matches"])

    def test_absent_component_is_not_an_unlinked_component(self):
        report = compare(self.query, document({"R": "root@1"}, {}))
        self.assertEqual(report["missing_components"], ["a@2"])
        self.assertEqual(report["missing_links"], [])
        self.assertEqual(report["unreachable_components"], [])
        self.assertFalse(report["target_matches"])

    def test_scoped_metadata_root_and_cycle(self):
        self.query[0]["name"] = "@org/app"
        self.query[1]["to"] = [""]
        bom = document({"A": "a@2"}, {"R": ["A"], "A": ["R"]})
        bom["metadata"] = {
            "component": {"bom-ref": "R", "purl": "pkg:npm/%40org/app@1?source=lock"}
        }
        report = compare(self.query, bom)
        self.assertTrue(report["target_matches"])
        self.assertEqual(report["matched_edges"], 2)

    def test_choose_one_subtree(self):
        self.query.append(package("node_modules/other", "other", "2"))
        bom = document(self.ids, {"R": ["A"]})
        report = compare(self.query, bom, "node_modules/a")
        self.assertEqual(report["installed_dependencies"], 0)
        self.assertTrue(report["target_matches"])

    def test_equal_counts_can_hide_wrong_versions(self):
        # A consumes a hoisted copy. B resolves the nested version instead.
        rows = [
            package("", "root", "1", "node_modules/a", "node_modules/b"),
            package("node_modules/a", "a", "2", "node_modules/c"),
            package("node_modules/b", "b", "2", "node_modules/b/node_modules/c"),
            package("node_modules/c", "c", "5"),
            package("node_modules/b/node_modules/c", "c", "6"),
        ]
        ids = {**self.ids, "B": "b@2", "C5": "c@5", "C6": "c@6"}
        links = {"R": ["A", "B"], "A": ["C6"], "B": ["C5"]}
        report = compare(rows, document(ids, links))
        self.assertEqual(report["unreachable_components"], [])
        self.assertEqual(report["missing_links"], [("a@2", "c@5"), ("b@2", "c@6")])
        self.assertEqual(report["extra_links"], [("a@2", "c@6"), ("b@2", "c@5")])
        links.update(A=["C5", "C6"], B=["C5", "C6"])
        recovered = compare(rows, document(ids, links))
        self.assertEqual(recovered["matched_edges"], 4)
        self.assertFalse(recovered["target_matches"])
        self.assertEqual(recovered["extra_links"], report["extra_links"])

    def test_gulp_missing_optionals_cancel_extra_versions_in_the_total(self):
        # Synthetic root over three parents from the Gulp 5.0.1 lock.
        rows = [
            package("", "fixture", "1", "watch", "stream", "range"),
            package("watch", "chokidar", "3.6.0", "old", "events"),
            package("stream", "glob-stream", "8.0.4", "new"),
            package("range", "sver", "1.8.4", "semver"),
            package("old", "glob-parent", "5.1.2"),
            package("new", "glob-parent", "6.0.2"),
            package("events", "fsevents", "2.3.3"),
            package("semver", "semver", "6.3.2"),
        ]
        ids = {r["location"]: r["name"] + "@" + r["version"] for r in rows}
        ids["root"] = ids.pop("")
        links = {
            "root": ["watch", "stream", "range"],
            "watch": ["old", "new"],
            "stream": ["old", "new"],
        }
        report = compare(rows, document(ids, links))
        self.assertEqual(report["installed_edges"], sum(map(len, links.values())))
        self.assertEqual(report["missing_components"], [])
        self.assertEqual(
            report["unreachable_components"], ["fsevents@2.3.3", "semver@6.3.2"]
        )
        self.assertEqual(
            report["extra_links"],
            [(ids["watch"], ids["new"]), (ids["stream"], ids["old"])],
        )
        self.assertEqual(
            report["missing_links"],
            [(ids["watch"], ids["events"]), (ids["range"], ids["semver"])],
        )
        self.assertFalse(report["target_matches"])

        links.update(watch=["old", "events"], stream=["new"], range=["semver"])
        self.assertTrue(compare(rows, document(ids, links))["target_matches"])

        # The same lock on a host without fsevents still has the sver link.
        rows[1]["to"].remove("events")
        rows = [r for r in rows if r["location"] != "events"]
        other = compare(rows, document(ids, links))
        self.assertTrue(other["target_matches"])
        self.assertEqual(
            other["outside_target_links"], [("chokidar@3.6.0", "fsevents@2.3.3")]
        )

    def test_installed_copies_contribute_distinct_links_once(self):
        # Both copies of a@2 use d@1, but they resolve different versions of c.
        rows = [
            package("", "root", "1", "a", "b"),
            package("a", "a", "2", "c", "d"),
            package("b", "b", "1", "b/a"),
            package("b/a", "a", "2", "b/c", "d"),
            package("c", "c", "5"),
            package("b/c", "c", "6"),
            package("d", "d", "1"),
        ]
        ids = {**self.ids, "B": "b@1", "C5": "c@5", "C6": "c@6", "D": "d@1"}
        links = {"R": ["A", "B"], "B": ["A"], "A": ["C5", "D"]}
        incomplete = compare(rows, document(ids, links))
        self.assertFalse(incomplete["target_matches"])
        self.assertEqual(incomplete["missing_links"], [("a@2", "c@6")])

        links["A"].append("C6")
        report = compare(rows, document(ids, links))
        self.assertTrue(report["target_matches"])
        self.assertEqual(report["installed_dependencies"], 5)
        self.assertEqual(report["installed_edges"], 6)

    def test_selected_subtree_excludes_children_of_other_copies(self):
        rows = [
            package("", "root", "1", "a", "b"),
            package("a", "a", "2", "c"),
            package("c", "c", "5"),
            package("b", "b", "1", "b/a"),
            package("b/a", "a", "2", "b/c"),
            package("b/c", "c", "6"),
        ]
        bom = document({"A": "a@2", "C": "c@6"}, {"A": ["C"]})
        report = compare(rows, bom, root="b/a")
        self.assertTrue(report["target_matches"])
        self.assertEqual(report["installed_dependencies"], 1)

    def test_ambiguous_component_references(self):
        with self.assertRaisesRegex(ValueError, "multiple component"):
            compare(self.query, document({**self.ids, "ALSO_A": "a@2"}, {}))

    def test_incomplete_query(self):
        with self.assertRaisesRegex(ValueError, "omitted dependency"):
            compare(self.query[:1], document(self.ids, {}))

    def test_duplicate_location(self):
        with self.assertRaisesRegex(ValueError, "duplicate location"):
            compare(self.query + self.query, document(self.ids, {}))

    def test_cli_statuses_and_outside_target(self):
        bom = document({**self.ids, "W": "windows-only@1"}, {"R": ["W", "A"]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            query, sbom = path / "query.json", path / "bom.json"
            query.write_text(json.dumps(self.query))
            args = [str(query), str(sbom)]
            sbom.write_text(json.dumps(bom))
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(args), 0)
                self.assertEqual(
                    json.loads(out.getvalue())["outside_target_links"],
                    [["root@1", "windows-only@1"]],
                )
                self.assertEqual(main(args + ["--strict"]), 1)
            sbom.write_text(json.dumps(document(self.ids, {})))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 1)
            sbom.write_text(json.dumps(document(self.ids, {"R": ["unknown"]})))
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(args), 2)
                self.assertIn("unknown", err.getvalue())
