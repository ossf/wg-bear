# SPDX-License-Identifier: Apache-2.0
"""Offline unit and snapshot-replay tests for analyze_version_lag."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analyze_version_lag as avl


class VersionLagTest(unittest.TestCase):
    def test_parse_semver_major(self) -> None:
        self.assertEqual(avl.parse_semver_major("15.0.3"), 15)
        self.assertEqual(avl.parse_semver_major("v1.12.0"), 1)
        self.assertEqual(avl.parse_semver_major("9.0.9-beta.1"), 9)
        self.assertIsNone(avl.parse_semver_major(""))

    def test_normalize_repo_id(self) -> None:
        self.assertEqual(
            avl.normalize_repo_id("git+https://github.com/isaacs/minimatch.git"),
            "github.com/isaacs/minimatch",
        )
        self.assertIsNone(avl.normalize_repo_id(""))

    def test_analyze_snapshot_detects_lag_diamonds_and_divergence(self) -> None:
        synthetic = {
            "schema_version": 1,
            "collected_at": "2026-12-11T00:00:00Z",
            "total_edges": 3,
            "roots": [
                {
                    "id": "NPM:demo-app@1.0.0",
                    "ecosystem": "NPM",
                    "name": "demo-app",
                    "version": "1.0.0",
                    "deps": [
                        "NPM:pkg-a@1.2.0",
                        "NPM:pkg-a@3.0.0",
                        "NPM:pkg-b@2.0.0",
                    ],
                }
            ],
            "dependencies": {
                "NPM:pkg-a@1.2.0": {
                    "id": "NPM:pkg-a@1.2.0",
                    "ecosystem": "NPM",
                    "name": "pkg-a",
                    "version": "1.2.0",
                    "latest_version": "3.0.0",
                    "published_at": "2022-01-01T00:00:00Z",
                    "scorecard_score": 6.4,
                    "maintained_score": 10,
                    "vulns": ["GHSA-test-1234"],
                },
                "NPM:pkg-a@3.0.0": {
                    "id": "NPM:pkg-a@3.0.0",
                    "ecosystem": "NPM",
                    "name": "pkg-a",
                    "version": "3.0.0",
                    "latest_version": "3.0.0",
                    "published_at": "2026-11-01T00:00:00Z",
                    "scorecard_score": 6.4,
                    "maintained_score": 10,
                    "vulns": [],
                },
                "NPM:pkg-b@2.0.0": {
                    "id": "NPM:pkg-b@2.0.0",
                    "ecosystem": "NPM",
                    "name": "pkg-b",
                    "version": "2.0.0",
                    "latest_version": "2.0.0",
                    "published_at": "2020-01-01T00:00:00Z",
                    "scorecard_score": 4.0,
                    "maintained_score": 0,
                    "vulns": [],
                },
            },
        }
        summary = avl.analyze_snapshot(synthetic)
        self.assertEqual(summary["roots_resolved"], 1)
        self.assertEqual(summary["unique_dependencies"], 3)
        self.assertEqual(summary["stale_ge_3y"], 2)
        self.assertEqual(summary["stale_ge_3y_with_maintained_ge_8"], 1)
        self.assertEqual(summary["osv_vulnerable_count"], 1)
        self.assertEqual(summary["osv_major_behind_count"], 1)
        self.assertEqual(summary["osv_head_scorecard_ge_5"], 1)
        self.assertEqual(len(summary["multi_version_roots"]), 1)

    def test_frozen_snapshot_replay_matches_issue_86_numbers(self) -> None:
        snap_path = Path(__file__).resolve().with_name("snapshot.json")
        summary = avl.analyze_snapshot(avl.json.loads(snap_path.read_text(encoding="utf-8")))
        self.assertEqual(summary["roots_resolved"], 25)
        self.assertEqual(summary["unique_dependencies"], 630)
        self.assertEqual(summary["total_edges"], 1244)
        self.assertEqual(summary["stale_ge_3y"], 216)
        self.assertEqual(summary["stale_ge_5y"], 164)
        self.assertEqual(summary["stale_ge_3y_with_maintained_ge_8"], 25)
        self.assertEqual(summary["osv_vulnerable_count"], 4)
        self.assertEqual(summary["osv_outdated_count"], 4)
        self.assertEqual(summary["osv_major_behind_count"], 4)
        self.assertEqual(summary["osv_head_scorecard_ge_5"], 4)
        self.assertEqual(len(summary["multi_version_roots"]), 3)


if __name__ == "__main__":
    unittest.main()
