# SPDX-License-Identifier: Apache-2.0
"""Lightweight cached HTTP clients for deps.dev, OpenSSF Scorecard, Maven POM, and OSV."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
import subprocess
from typing import Any, Optional
import time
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

_SUPER_POMS = {
    ("org.apache", "apache"),
    ("org.sonatype.oss", "oss-parent"),
}


KNOWN_REPO_ALIASES: dict[str, str] = {
    "github.com/lysine-dev/okhttp": "github.com/square/okhttp",
    "github.com/lysine-dev/okio": "github.com/square/okio",
}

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
    if not cleaned or "${" in cleaned:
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


def _expand_pom_properties(text: str, props: dict[str, str]) -> str:
    """Substitute known Maven ${key} properties cleanly (supporting nested refs)."""
    curr = text
    for _ in range(5):
        if "${" not in curr:
            break
        nxt = re.sub(
            r"\$\{([^}]+)\}",
            lambda m: props.get(m.group(1), m.group(0)),
            curr,
        )
        if nxt == curr:
            break
        curr = nxt
    return curr


def parse_pom_scm_and_parent(
    xml_text: str,
    inherited_props: Optional[dict[str, str]] = None,
) -> tuple[Optional[str], Optional[tuple[str, str, str]], dict[str, str]]:
    """Extract normalized SCM repo, optional parent coords, and POM properties."""
    merged_props: dict[str, str] = dict(inherited_props or {})
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None, None, merged_props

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

    props_elem = _child(root, "properties")
    if props_elem is not None:
        for prop_node in props_elem:
            key = _tag_local(prop_node)
            val = (prop_node.text or "").strip()
            # Child POM properties override parent defaults.
            if key and val and key not in merged_props:
                merged_props[key] = val

    for coord in ("groupId", "artifactId", "version"):
        cval = _child_text(root, coord)
        if cval and f"project.{coord}" not in merged_props:
            merged_props[f"project.{coord}"] = cval

    scm_repo: Optional[str] = None
    scm_elem = _child(root, "scm")
    if scm_elem is not None:
        for field_name in ("url", "connection", "developerConnection"):
            candidate = _expand_pom_properties(
                _child_text(scm_elem, field_name), merged_props
            )
            normalized = normalize_scm_url(candidate)
            if normalized:
                scm_repo = normalized
                break

    if not scm_repo:
        project_url = _expand_pom_properties(_child_text(root, "url"), merged_props)
        scm_repo = normalize_scm_url(project_url)

    parent_coords: Optional[tuple[str, str, str]] = None
    parent_elem = _child(root, "parent")
    if parent_elem is not None:
        pg = _child_text(parent_elem, "groupId")
        pa = _child_text(parent_elem, "artifactId")
        pv = _child_text(parent_elem, "version")
        if pg and pa and pv:
            parent_coords = (pg, pa, pv)

    return scm_repo, parent_coords, merged_props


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

    def _urlopen_with_retry(
        self,
        url: str,
        extra_headers: Optional[dict[str, str]] = None,
        max_retries: int = 3,
        cache_bust_on_404: bool = False,
    ) -> Optional[bytes]:
        """Fetch URL bytes; optionally bypass stale CDN 404s once, retry on 429/5xx."""
        headers = {"User-Agent": "bear-inherited-risk-pilot/0.2"}
        if extra_headers:
            headers.update(extra_headers)
        for attempt in range(max_retries):
            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    return resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code == 404 and cache_bust_on_404:
                    sep = "&" if "?" in url else "?"
                    busted_url = f"{url}{sep}t={int(time.time() * 1000)}"
                    return self._urlopen_with_retry(
                        busted_url,
                        extra_headers=extra_headers,
                        max_retries=max_retries,
                        cache_bust_on_404=False,
                    )
                if exc.code in (400, 404):
                    return None
                if exc.code in (429, 500, 502, 503, 504) and attempt < max_retries - 1:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = float(retry_after) if retry_after and retry_after.isdigit() else float(2**attempt)
                    time.sleep(min(delay, 10.0))
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt < max_retries - 1:
                    time.sleep(min(float(2**attempt), 10.0))
                    continue
                raise
        return None

    def _get_text(
        self, url: str, extra_headers: Optional[dict[str, str]] = None
    ) -> Optional[str]:
        if url in self._text_cache:
            return self._text_cache[url]
        raw = self._urlopen_with_retry(url, extra_headers=extra_headers)
        if raw is None:
            self._text_cache[url] = None
            return None
        text = raw.decode("utf-8", errors="replace")
        self._text_cache[url] = text
        return text

    def _get_json(
        self,
        url: str,
        extra_headers: Optional[dict[str, str]] = None,
        cache_bust_on_404: bool = False,
    ) -> Optional[dict[str, Any]]:
        if url in self._json_cache:
            return self._json_cache[url]
        raw = self._urlopen_with_retry(
            url,
            extra_headers=extra_headers,
            cache_bust_on_404=cache_bust_on_404,
        )
        if raw is None:
            self._json_cache[url] = None
            return None
        data = json.loads(raw.decode("utf-8"))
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

    def fetch_candidate_versions(
        self, system: str, name: str, allow_prerelease: bool = False
    ) -> list[str]:
        """Return candidate package versions ordered preferred/newest first."""
        encoded_name = urllib.parse.quote(name, safe="")
        url = f"https://api.deps.dev/v3/systems/{system.lower()}/packages/{encoded_name}"
        data = self._get_json(url)
        if not data:
            return []

        versions = data.get("versions") or []
        all_versions = [
            entry.get("versionKey", {}).get("version")
            for entry in versions
            if isinstance(entry.get("versionKey", {}).get("version"), str)
        ]
        if not all_versions:
            return []

        default_ver: Optional[str] = None
        for entry in versions:
            ver = entry.get("versionKey", {}).get("version")
            if entry.get("isDefault") and isinstance(ver, str):
                default_ver = ver
                break

        candidates: list[str] = []
        if allow_prerelease:
            if default_ver:
                candidates.append(default_ver)
            for ver in sorted(all_versions, key=_numeric_version_key, reverse=True):
                if ver not in candidates:
                    candidates.append(ver)
            return candidates

        # If deps.dev marked an alpha/beta/dev version as default, prefer the
        # highest numeric stable release (deps.dev sorts versions lexicographically).
        stable_versions = [v for v in all_versions if not is_prerelease_version(v)]
        if default_ver and not is_prerelease_version(default_ver):
            candidates.append(default_ver)
        for ver in sorted(stable_versions, key=_numeric_version_key, reverse=True):
            if ver not in candidates:
                candidates.append(ver)

        if candidates:
            return candidates
        if default_ver:
            return [default_ver]
        return [all_versions[-1]]

    def fetch_default_version(
        self, system: str, name: str, allow_prerelease: bool = False
    ) -> Optional[str]:
        candidates = self.fetch_candidate_versions(
            system, name, allow_prerelease=allow_prerelease
        )
        return candidates[0] if candidates else None

    def fetch_version_with_graph(
        self,
        system: str,
        name: str,
        allow_prerelease: bool = False,
        max_candidates: int = 8,
    ) -> tuple[Optional[str], Optional[str]]:
        """Select newest stable version with a deps.dev dependency graph.

        Returns ``(selected_version, fallback_from_version)`` where
        ``fallback_from_version`` is populated when an earlier stable version had
        to be used because the preferred release lacked a graph.
        """
        candidates = self.fetch_candidate_versions(
            system, name, allow_prerelease=allow_prerelease
        )
        if not candidates:
            return None, None
        preferred = candidates[0]
        for candidate in candidates[:max_candidates]:
            nodes, _ = self.fetch_dependency_graph(system, name, candidate)
            if nodes:
                fallback_from = preferred if candidate != preferred else None
                return candidate, fallback_from
        return preferred, None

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
        """Fallback to Maven Central POM <scm> (including parent POMs and properties)."""
        curr: Optional[tuple[str, str, str]] = (group_id, artifact_id, version)
        inherited_props: dict[str, str] = {}
        for _ in range(max_depth + 1):
            if curr is None:
                return None
            g, a, v = curr
            if (g, a) in _SUPER_POMS or "${" in g or "${" in a or "${" in v:
                return None
            group_path = g.replace(".", "/")
            pom_url = (
                f"https://repo1.maven.org/maven2/{group_path}/{a}/{v}/{a}-{v}.pom"
            )
            xml_text = self._get_text(pom_url)
            if not xml_text:
                return None
            repo, parent, inherited_props = parse_pom_scm_and_parent(
                xml_text, inherited_props=inherited_props
            )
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
        try:
            data = self._get_json(f"https://api.github.com/repos/{slug}", extra_headers=headers)
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                # Do not poison cache or mask missing Scorecard data on transient GitHub rate limit.
                return None
            raise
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
        # Retry once with ?t=<timestamp> to bypass stale CDN edge 404s (scorecard-webapp#1087).
        data = self._get_json(url, cache_bust_on_404=True)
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
        candidates: list[str] = []
        if canonical:
            candidates.append(canonical)
        if project_id not in candidates:
            candidates.append(project_id)
        for key in (canonical, project_id):
            if key:
                alias = KNOWN_REPO_ALIASES.get(key.lower()) or KNOWN_REPO_ALIASES.get(key)
                if alias and alias not in candidates:
                    candidates.append(alias)

        result: Optional[ScorecardResult] = None
        for candidate in candidates:
            result = self._query_scorecard_raw(candidate)
            if result is not None:
                break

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
