# SPDX-License-Identifier: Apache-2.0
"""Lightweight cached HTTP clients for deps.dev, OpenSSF Scorecard, and OSV."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional

DEPS_TO_OSV_ECOSYSTEM: dict[str, str] = {
    "PYPI": "PyPI",
    "NPM": "npm",
    "MAVEN": "Maven",
}


@dataclass(frozen=True)
class ScorecardResult:
    score: float
    checks: dict[str, int]


class SecurityDataClient:
    """Cached stdlib HTTP client for deps.dev v3, Scorecard API, and OSV batch API."""

    def __init__(self, timeout_seconds: float = 15.0) -> None:
        self.timeout_seconds = timeout_seconds
        self._json_cache: dict[str, Optional[dict[str, Any]]] = {}
        self._scorecard_cache: dict[str, Optional[ScorecardResult]] = {}

    def _get_json(self, url: str) -> Optional[dict[str, Any]]:
        if url in self._json_cache:
            return self._json_cache[url]

        req = urllib.request.Request(
            url, headers={"User-Agent": "bear-inherited-risk-pilot/0.1"}
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 404):
                self._json_cache[url] = None
                return None
            raise
        self._json_cache[url] = data
        return data

    def _post_json(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "bear-inherited-risk-pilot/0.1",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def fetch_default_version(self, system: str, name: str) -> Optional[str]:
        encoded_name = urllib.parse.quote(name, safe="")
        url = f"https://api.deps.dev/v3/systems/{system.lower()}/packages/{encoded_name}"
        data = self._get_json(url)
        if not data:
            return None

        versions = data.get("versions") or []
        for entry in versions:
            if entry.get("isDefault"):
                return entry.get("versionKey", {}).get("version")
        if versions:
            return versions[-1].get("versionKey", {}).get("version")
        return None

    def fetch_version_metadata(
        self, system: str, name: str, version: str
    ) -> Optional[dict[str, Any]]:
        q = urllib.parse.quote
        url = (
            f"https://api.deps.dev/v3/systems/{system.lower()}"
            f"/packages/{q(name, safe='')}/versions/{q(version, safe='')}"
        )
        return self._get_json(url)

    def fetch_source_repo(self, system: str, name: str, version: str) -> Optional[str]:
        meta = self.fetch_version_metadata(system, name, version)
        if not meta:
            return None

        for rel in meta.get("relatedProjects") or []:
            if rel.get("relationType") == "SOURCE_REPO":
                project_id = rel.get("projectKey", {}).get("id")
                if isinstance(project_id, str) and project_id:
                    return project_id
        return None

    def fetch_dependency_graph(
        self, system: str, name: str, version: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        q = urllib.parse.quote
        url = (
            f"https://api.deps.dev/v3/systems/{system.lower()}"
            f"/packages/{q(name, safe='')}/versions/{q(version, safe='')}:dependencies"
        )
        data = self._get_json(url)
        if not data:
            return [], []
        return data.get("nodes") or [], data.get("edges") or []

    def fetch_scorecard(self, project_id: str) -> Optional[ScorecardResult]:
        if project_id in self._scorecard_cache:
            return self._scorecard_cache[project_id]

        url = f"https://api.securityscorecards.dev/projects/{project_id}"
        data = self._get_json(url)
        if not data or not isinstance(data.get("score"), (int, float)):
            self._scorecard_cache[project_id] = None
            return None

        checks: dict[str, int] = {}
        for item in data.get("checks") or []:
            cname = item.get("name")
            cscore = item.get("score")
            if isinstance(cname, str) and isinstance(cscore, int):
                checks[cname] = cscore

        result = ScorecardResult(score=float(data["score"]), checks=checks)
        self._scorecard_cache[project_id] = result
        return result

    def fetch_osv_batch(
        self, packages: list[tuple[str, str, str]], chunk_size: int = 100
    ) -> dict[tuple[str, str, str], list[str]]:
        """Query OSV batch endpoint for exact (system, name, version) tuples."""
        vulns_by_pkg: dict[tuple[str, str, str], list[str]] = {
            pkg: [] for pkg in packages
        }
        valid_items = [
            (sys_name, pkg_name, ver)
            for sys_name, pkg_name, ver in packages
            if sys_name.upper() in DEPS_TO_OSV_ECOSYSTEM and ver
        ]

        for start in range(0, len(valid_items), chunk_size):
            batch = valid_items[start : start + chunk_size]
            queries = [
                {
                    "package": {
                        "name": pkg_name,
                        "ecosystem": DEPS_TO_OSV_ECOSYSTEM[sys_name.upper()],
                    },
                    "version": ver,
                }
                for sys_name, pkg_name, ver in batch
            ]
            resp = self._post_json("https://api.osv.dev/v1/querybatch", {"queries": queries})
            results = resp.get("results") or []
            for key, res in zip(batch, results):
                ids = [
                    v["id"]
                    for v in (res.get("vulns") or [])
                    if isinstance(v, dict) and isinstance(v.get("id"), str)
                ]
                vulns_by_pkg[key] = ids

        return vulns_by_pkg
