# SPDX-License-Identifier: Apache-2.0
"""Lightweight cached HTTP clients for deps.dev, OpenSSF Scorecard, Maven POM, and OSV."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
import subprocess
from typing import Any, Optional
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

DEPS_TO_OSV_ECOSYSTEM: dict[str, str] = {
    "PYPI": "PyPI",
    "NPM": "npm",
    "MAVEN": "Maven",
}

_PRERELEASE_RE = re.compile(
    r"(?:^|[.\-_])(?:alpha|beta|rc|dev|milestone|snapshot|preview|cr)\d*(?:$|[.\-_])"
    r"|(?:\d+(?:a|b|rc)\d+)$",
    re.IGNORECASE,
)

_GITHUB_URL_RE = re.compile(
    r"(?:https?://|git://|scm:git:(?:https?://|git://|ssh://git@)?|ssh://git@)?"
    r"github\.com[:/](?P<owner>[^/\s?#]+)/(?P<repo>[^/\s?#]+)",
    re.IGNORECASE,
)

_APACHE_GITBOX_RE = re.compile(
    r"https?://(?:gitbox|git-wip-us)\.apache\.org/repos/asf(?:/|\?p=)(?P<repo>[^&\s?#;]+)",
    re.IGNORECASE,
)


def is_prerelease_version(version: str) -> bool:
    """Return True if a version string looks like an alpha/beta/RC/dev release."""
    return bool(_PRERELEASE_RE.search(version.strip()))


def _numeric_version_key(version: str) -> tuple[int, ...]:
    nums = tuple(int(part) for part in re.findall(r"\d+", version))
    return nums or (0,)


def normalize_scm_url(raw_url: str) -> Optional[str]:
    """Convert a POM <scm>/<url> value into a canonical host/owner/repo identifier."""
    cleaned = raw_url.strip()
    if not cleaned:
        return None

    gh_match = _GITHUB_URL_RE.search(cleaned)
    if gh_match:
        owner = gh_match.group("owner")
        repo = gh_match.group("repo")
        if repo.endswith(".git"):
            repo = repo[:-4]
        if owner and repo:
            return f"github.com/{owner}/{repo}"

    apache_match = _APACHE_GITBOX_RE.search(cleaned)
    if apache_match:
        repo = apache_match.group("repo")
        if repo.endswith(".git"):
            repo = repo[:-4]
        if repo:
            return f"github.com/apache/{repo}"

    return None


def parse_pom_scm_and_parent(
    xml_text: str,
) -> tuple[Optional[str], Optional[tuple[str, str, str]]]:
    """Extract normalized SCM repo and optional (group, artifact, version) parent from a POM."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None, None

    def _tag_local(elem: ET.Element) -> str:
        return elem.tag.rsplit("}", 1)[-1]

    def _child(parent: ET.Element, name: str) -> Optional[ET.Element]:
        for node in parent:
            if _tag_local(node) == name:
                return node
        return None

    def _child_text(parent: ET.Element, name: str) -> str:
        node = _child(parent, name)
        return (node.text or "").strip() if node is not None else ""

    scm_repo: Optional[str] = None
    scm_elem = _child(root, "scm")
    if scm_elem is not None:
        for field_name in ("url", "connection", "developerConnection"):
            candidate = _child_text(scm_elem, field_name)
            normalized = normalize_scm_url(candidate)
            if normalized:
                scm_repo = normalized
                break

    if not scm_repo:
        project_url = _child_text(root, "url")
        scm_repo = normalize_scm_url(project_url)

    parent_coords: Optional[tuple[str, str, str]] = None
    parent_elem = _child(root, "parent")
    if parent_elem is not None:
        pg = _child_text(parent_elem, "groupId")
        pa = _child_text(parent_elem, "artifactId")
        pv = _child_text(parent_elem, "version")
        if pg and pa and pv:
            parent_coords = (pg, pa, pv)

    return scm_repo, parent_coords


@dataclass(frozen=True)
class ScorecardResult:
    score: float
    checks: dict[str, int]
    date: Optional[str] = None


class SecurityDataClient:
    """Cached stdlib HTTP client for deps.dev v3, GitHub/POM fallbacks, Scorecard, and OSV."""

    def __init__(self, timeout_seconds: float = 15.0) -> None:
        self.timeout_seconds = timeout_seconds
        self._json_cache: dict[str, Optional[dict[str, Any]]] = {}
        self._text_cache: dict[str, Optional[str]] = {}
        self._scorecard_cache: dict[str, Optional[ScorecardResult]] = {}
        self._canonical_repo_cache: dict[str, Optional[str]] = {}
        self._github_token = self._resolve_github_token()

    @staticmethod
    def _resolve_github_token() -> Optional[str]:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            return token.strip()
        try:
            proc = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    def _get_text(
        self, url: str, extra_headers: Optional[dict[str, str]] = None
    ) -> Optional[str]:
        if url in self._text_cache:
            return self._text_cache[url]

        headers = {"User-Agent": "bear-inherited-risk-pilot/0.2"}
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                text = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 403, 404, 429):
                self._text_cache[url] = None
                return None
            raise
        self._text_cache[url] = text
        return text

    def _get_json(
        self, url: str, extra_headers: Optional[dict[str, str]] = None
    ) -> Optional[dict[str, Any]]:
        if url in self._json_cache:
            return self._json_cache[url]

        headers = {"User-Agent": "bear-inherited-risk-pilot/0.2"}
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 403, 404, 429):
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
                "User-Agent": "bear-inherited-risk-pilot/0.2",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def fetch_default_version(
        self, system: str, name: str, allow_prerelease: bool = False
    ) -> Optional[str]:
        encoded_name = urllib.parse.quote(name, safe="")
        url = f"https://api.deps.dev/v3/systems/{system.lower()}/packages/{encoded_name}"
        data = self._get_json(url)
        if not data:
            return None

        versions = data.get("versions") or []
        default_ver: Optional[str] = None
        for entry in versions:
            ver = entry.get("versionKey", {}).get("version")
            if entry.get("isDefault") and isinstance(ver, str):
                default_ver = ver
                if allow_prerelease or not is_prerelease_version(ver):
                    return ver

        # If deps.dev marked an alpha/beta/dev version as default, prefer the
        # highest numeric stable release (deps.dev sorts versions lexicographically).
        if not allow_prerelease:
            stable_versions = [
                entry.get("versionKey", {}).get("version")
                for entry in versions
                if isinstance(entry.get("versionKey", {}).get("version"), str)
                and not is_prerelease_version(entry["versionKey"]["version"])
            ]
            if stable_versions:
                return max(stable_versions, key=_numeric_version_key)

        if default_ver:
            return default_ver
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

    def _fetch_maven_pom_repo(
        self, group_id: str, artifact_id: str, version: str, max_depth: int = 2
    ) -> Optional[str]:
        """Fallback to Maven Central POM <scm> (including parent POMs) when deps.dev has no repo."""
        curr: Optional[tuple[str, str, str]] = (group_id, artifact_id, version)
        for _ in range(max_depth + 1):
            if curr is None:
                return None
            g, a, v = curr
            if "${" in g or "${" in a or "${" in v:
                return None
            group_path = g.replace(".", "/")
            pom_url = (
                f"https://repo1.maven.org/maven2/{group_path}/{a}/{v}/{a}-{v}.pom"
            )
            xml_text = self._get_text(pom_url)
            if not xml_text:
                return None
            repo, parent = parse_pom_scm_and_parent(xml_text)
            if repo:
                return repo
            curr = parent
        return None

    def fetch_source_repo(self, system: str, name: str, version: str) -> Optional[str]:
        meta = self.fetch_version_metadata(system, name, version)
        if meta:
            for rel in meta.get("relatedProjects") or []:
                if rel.get("relationType") == "SOURCE_REPO":
                    project_id = rel.get("projectKey", {}).get("id")
                    if isinstance(project_id, str) and project_id:
                        return project_id

        if system.upper() == "MAVEN" and ":" in name and version:
            group_id, artifact_id = name.split(":", 1)
            return self._fetch_maven_pom_repo(group_id, artifact_id, version)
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

    def _canonicalize_github_project(self, project_id: str) -> Optional[str]:
        if project_id in self._canonical_repo_cache:
            return self._canonical_repo_cache[project_id]
        if not project_id.lower().startswith("github.com/"):
            self._canonical_repo_cache[project_id] = None
            return None

        slug = project_id.split("/", 1)[1].strip("/")
        headers = (
            {"Authorization": f"Bearer {self._github_token}"}
            if self._github_token
            else None
        )
        data = self._get_json(f"https://api.github.com/repos/{slug}", extra_headers=headers)
        full_name = data.get("full_name") if data else None
        canonical = (
            f"github.com/{full_name}"
            if isinstance(full_name, str) and full_name
            else None
        )
        self._canonical_repo_cache[project_id] = canonical
        return canonical

    def _query_scorecard_raw(self, project_id: str) -> Optional[ScorecardResult]:
        url = f"https://api.securityscorecards.dev/projects/{project_id}"
        data = self._get_json(url)
        if not data or not isinstance(data.get("score"), (int, float)):
            return None

        checks: dict[str, int] = {}
        for item in data.get("checks") or []:
            cname = item.get("name")
            cscore = item.get("score")
            if isinstance(cname, str) and isinstance(cscore, int):
                checks[cname] = cscore

        raw_date = data.get("date")
        date_str = raw_date if isinstance(raw_date, str) else None
        return ScorecardResult(score=float(data["score"]), checks=checks, date=date_str)

    def fetch_scorecard(self, project_id: str) -> Optional[ScorecardResult]:
        """Fetch Scorecard using GitHub canonical casing first, falling back to raw ID.

        Checking GitHub's canonical casing first catches case-sensitive Scorecard
        entries (and stale old-case duplicates), while falling back to the raw ID
        preserves results for moved repos still indexed under their previous owner.
        """
        if project_id in self._scorecard_cache:
            return self._scorecard_cache[project_id]

        canonical = self._canonicalize_github_project(project_id)
        result: Optional[ScorecardResult] = None
        if canonical:
            result = self._query_scorecard_raw(canonical)
        if result is None and canonical != project_id:
            result = self._query_scorecard_raw(project_id)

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
