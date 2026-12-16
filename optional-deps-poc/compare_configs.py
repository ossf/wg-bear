#!/usr/bin/env python3
"""Compare default vs. optional-dependency (extra) installations on PyPI.

Resolves dependencies for a sample of PyPI packages with and without an extra
enabled, queries OSV for known vulnerabilities, retrieves OpenSSF Scorecard
scores for identifiable GitHub upstream repositories, and outputs a structured
JSON dataset.

Usage:
    python compare_configs.py --output dataset.json
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tempfile
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

SAMPLES: list[tuple[str, str]] = [
    ("fastapi", "standard"),
    ("httpx", "http2"),
    ("requests", "socks"),
    ("pydantic", "email"),
    ("sqlalchemy", "asyncio"),
    ("celery", "redis"),
]

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
SCORECARD_URL = "https://api.scorecard.dev/projects/{repo}"
PYPI_JSON_URL = "https://pypi.org/pypi/{name}/{version}/json"

USER_AGENT = "wg-bear-optional-deps-poc/0.1"

REPO_URL_PRIORITY_KEYS = (
    "source",
    "source code",
    "repository",
    "code",
    "github",
    "homepage",
    "home",
)

GITHUB_NON_REPO_OWNERS = {"orgs", "users", "sponsors", "topics", "collections", "marketplace"}


@dataclass(frozen=True, order=True)
class PackageVersion:
    name: str
    version: str


def canonicalize_name(name: str) -> str:
    """Normalize a Python package name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower().strip("-")


def http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 20,
) -> tuple[int, Any]:
    """Perform an HTTP GET or POST request and parse JSON response."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(body)
        except json.JSONDecodeError:
            return exc.code, {"error": body}
    except URLError as exc:
        return 0, {"error": str(exc.reason)}


def resolve_spec(spec: str) -> dict[str, Any]:
    """Run `pip install --dry-run --report` for a requirement spec."""
    with tempfile.TemporaryDirectory() as tmpdir:
        report_path = Path(tmpdir) / "report.json"
        cmd = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--dry-run",
            "--ignore-installed",
            "--no-input",
            "--disable-pip-version-check",
            "--quiet",
            "--report",
            str(report_path),
            spec,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"pip resolution failed for '{spec}' (exit {proc.returncode}): {proc.stderr.strip()}"
            )
        return json.loads(report_path.read_text(encoding="utf-8"))


def parse_github_repo(url: str) -> str | None:
    """Extract normalized `github.com/<owner>/<repo>` from a URL if applicable."""
    if not url:
        return None
    cleaned = url.strip()
    if cleaned.startswith("git+"):
        cleaned = cleaned[4:]
    parsed = urlparse(cleaned)
    host = parsed.netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    if host != "github.com":
        return None

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if owner.lower() in GITHUB_NON_REPO_OWNERS:
        return None
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo:
        return None
    return f"github.com/{owner.lower()}/{repo.lower()}"


def extract_github_repo_from_metadata(metadata: dict[str, Any]) -> str | None:
    """Find the most likely GitHub repository from package metadata."""
    project_urls = metadata.get("project_url") or metadata.get("project_urls") or []
    candidates: list[tuple[int, str]] = []

    if isinstance(project_urls, list):
        for entry in project_urls:
            if "," not in entry:
                continue
            label, url = entry.split(",", 1)
            label_norm = label.strip().lower()
            priority = (
                REPO_URL_PRIORITY_KEYS.index(label_norm)
                if label_norm in REPO_URL_PRIORITY_KEYS
                else len(REPO_URL_PRIORITY_KEYS)
            )
            candidates.append((priority, url.strip()))
    elif isinstance(project_urls, dict):
        for label, url in project_urls.items():
            label_norm = str(label).strip().lower()
            priority = (
                REPO_URL_PRIORITY_KEYS.index(label_norm)
                if label_norm in REPO_URL_PRIORITY_KEYS
                else len(REPO_URL_PRIORITY_KEYS)
            )
            candidates.append((priority, str(url).strip()))

    if metadata.get("home_page"):
        candidates.append((len(REPO_URL_PRIORITY_KEYS) + 1, str(metadata["home_page"])))

    candidates.sort(key=lambda item: item[0])
    for _, url in candidates:
        repo = parse_github_repo(url)
        if repo:
            return repo
    return None


def extract_dependencies(report: dict[str, Any], root_pkg: str) -> dict[str, Any]:
    """Extract normalized dependency records from a pip installation report."""
    root_canon = canonicalize_name(root_pkg)
    root_version = None
    deps: list[dict[str, Any]] = []

    for item in report.get("install", []):
        meta = item.get("metadata") or {}
        raw_name = meta.get("name", "")
        canon = canonicalize_name(raw_name)
        version = str(meta.get("version", ""))
        repo = extract_github_repo_from_metadata(meta)

        if canon == root_canon:
            root_version = version
            continue

        deps.append(
            {
                "name": canon,
                "raw_name": raw_name,
                "version": version,
                "github_repo": repo,
            }
        )

    deps.sort(key=lambda d: d["name"])
    return {
        "root_version": root_version,
        "dependencies": deps,
    }


def fetch_pypi_github_repo(pkg: PackageVersion) -> tuple[PackageVersion, str | None]:
    """Fallback lookup against PyPI JSON API when pip metadata lacks a GitHub URL."""
    status, data = http_json(PYPI_JSON_URL.format(name=pkg.name, version=pkg.version))
    if status != 200 or not isinstance(data, dict):
        return pkg, None
    info = data.get("info") or {}
    return pkg, extract_github_repo_from_metadata(info)


def query_osv(packages: list[PackageVersion]) -> dict[PackageVersion, list[dict[str, Any]]]:
    """Query OSV batch endpoint and fetch details for all discovered vulnerability IDs."""
    if not packages:
        return {}

    raw_matches: dict[PackageVersion, list[str]] = {p: [] for p in packages}
    all_vuln_ids: set[str] = set()

    batch_size = 500
    for i in range(0, len(packages), batch_size):
        chunk = packages[i : i + batch_size]
        payload = {
            "queries": [
                {"package": {"name": p.name, "ecosystem": "PyPI"}, "version": p.version}
                for p in chunk
            ]
        }
        status, data = http_json(OSV_BATCH_URL, payload=payload)
        if status != 200 or not isinstance(data, dict):
            raise RuntimeError(f"OSV batch query failed (status {status}): {data}")

        for pkg, res in zip(chunk, data.get("results", [])):
            ids = [v["id"] for v in res.get("vulns", []) if "id" in v]
            raw_matches[pkg] = ids
            all_vuln_ids.update(ids)

    vuln_details: dict[str, dict[str, Any]] = {}
    if all_vuln_ids:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {
                pool.submit(http_json, OSV_VULN_URL.format(vuln_id=vid)): vid
                for vid in sorted(all_vuln_ids)
            }
            for fut in as_completed(futures):
                vid = futures[fut]
                status, data = fut.result()
                if status == 200 and isinstance(data, dict):
                    db_spec = data.get("database_specific") or {}
                    vuln_details[vid] = {
                        "id": vid,
                        "aliases": data.get("aliases", []),
                        "summary": data.get("summary") or "",
                        "severity": db_spec.get("severity")
                        or [s.get("score") for s in data.get("severity", [])],
                    }
                else:
                    vuln_details[vid] = {"id": vid, "aliases": [], "summary": "", "severity": None}

    return {
        pkg: [vuln_details[vid] for vid in ids]
        for pkg, ids in raw_matches.items()
    }


def query_scorecards(repos: list[str]) -> dict[str, dict[str, Any]]:
    """Retrieve OpenSSF Scorecard summaries for a list of `github.com/owner/repo` IDs."""
    results: dict[str, dict[str, Any]] = {}
    if not repos:
        return results

    def fetch_one(repo: str) -> tuple[str, dict[str, Any]]:
        status, data = http_json(SCORECARD_URL.format(repo=repo))
        if status == 200 and isinstance(data, dict):
            checks = {
                c["name"]: c["score"]
                for c in data.get("checks", [])
                if "name" in c and "score" in c
            }
            return repo, {
                "status": "ok",
                "score": data.get("score"),
                "date": data.get("date"),
                "checks": checks,
            }
        if status == 404:
            return repo, {"status": "not_indexed", "score": None, "date": None, "checks": {}}
        return repo, {"status": f"error_{status}", "score": None, "date": None, "checks": {}}

    with ThreadPoolExecutor(max_workers=8) as pool:
        for repo, info in pool.map(fetch_one, sorted(set(repos))):
            results[repo] = info
    return results


def summarize_config(
    deps: list[dict[str, Any]],
    osv_map: dict[PackageVersion, list[dict[str, Any]]],
    scorecard_map: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compute dependency, OSV, and Scorecard summary metrics for one configuration."""
    enriched: list[dict[str, Any]] = []
    scores: list[float] = []
    repo_count = 0
    indexed_count = 0
    vuln_ids: list[str] = []
    vuln_pkg_count = 0

    for d in deps:
        pv = PackageVersion(d["name"], d["version"])
        vulns = osv_map.get(pv, [])
        if vulns:
            vuln_pkg_count += 1
            vuln_ids.extend(v["id"] for v in vulns)

        repo = d["github_repo"]
        sc_info = scorecard_map.get(repo) if repo else None
        if repo:
            repo_count += 1
            if sc_info and sc_info["status"] == "ok" and sc_info["score"] is not None:
                indexed_count += 1
                scores.append(float(sc_info["score"]))

        enriched.append(
            {
                "name": d["name"],
                "version": d["version"],
                "github_repo": repo,
                "scorecard_status": sc_info["status"] if sc_info else "no_github_repo",
                "scorecard_score": sc_info["score"] if sc_info else None,
                "vulnerabilities": vulns,
            }
        )

    dep_count = len(deps)
    return {
        "metrics": {
            "dependency_count": dep_count,
            "vulnerable_dependency_count": vuln_pkg_count,
            "total_vulnerabilities": len(vuln_ids),
            "unique_vulnerability_ids": sorted(set(vuln_ids)),
            "identifiable_github_repos": repo_count,
            "scorecard_indexed_count": indexed_count,
            "scorecard_coverage_pct": round((indexed_count / dep_count) * 100, 1) if dep_count else 0.0,
            "mean_scorecard": round(statistics.mean(scores), 2) if scores else None,
            "median_scorecard": round(statistics.median(scores), 2) if scores else None,
            "min_scorecard": min(scores) if scores else None,
        },
        "dependencies": enriched,
    }


def compare_pair(default_cfg: dict[str, Any], extra_cfg: dict[str, Any]) -> dict[str, Any]:
    """Compute deltas between default and extra-enabled configurations."""
    def_by_name = {d["name"]: d for d in default_cfg["dependencies"]}
    ext_by_name = {d["name"]: d for d in extra_cfg["dependencies"]}

    added = [ext_by_name[n] for n in sorted(set(ext_by_name) - set(def_by_name))]
    removed = [def_by_name[n] for n in sorted(set(def_by_name) - set(ext_by_name))]
    version_changed = [
        {
            "name": n,
            "default_version": def_by_name[n]["version"],
            "extra_version": ext_by_name[n]["version"],
        }
        for n in sorted(set(def_by_name) & set(ext_by_name))
        if def_by_name[n]["version"] != ext_by_name[n]["version"]
    ]

    dm = default_cfg["metrics"]
    em = extra_cfg["metrics"]

    added_vulns = sorted(set(em["unique_vulnerability_ids"]) - set(dm["unique_vulnerability_ids"]))
    added_low_score = [
        {
            "name": d["name"],
            "version": d["version"],
            "github_repo": d["github_repo"],
            "scorecard_score": d["scorecard_score"],
        }
        for d in added
        if d["scorecard_score"] is not None and d["scorecard_score"] < 5.0
    ]

    mean_delta = (
        round(em["mean_scorecard"] - dm["mean_scorecard"], 2)
        if em["mean_scorecard"] is not None and dm["mean_scorecard"] is not None
        else None
    )
    min_delta = (
        round(em["min_scorecard"] - dm["min_scorecard"], 2)
        if em["min_scorecard"] is not None and dm["min_scorecard"] is not None
        else None
    )

    dep_delta = em["dependency_count"] - dm["dependency_count"]
    dep_pct = (
        round((dep_delta / dm["dependency_count"]) * 100, 1)
        if dm["dependency_count"] > 0
        else None
    )

    return {
        "dependency_delta": dep_delta,
        "dependency_increase_pct": dep_pct,
        "added_dependencies": [
            {"name": d["name"], "version": d["version"]} for d in added
        ],
        "removed_dependencies": [
            {"name": d["name"], "version": d["version"]} for d in removed
        ],
        "version_changed_dependencies": version_changed,
        "added_vulnerability_ids": added_vulns,
        "vulnerability_delta": em["total_vulnerabilities"] - dm["total_vulnerabilities"],
        "mean_scorecard_delta": mean_delta,
        "min_scorecard_delta": min_delta,
        "added_low_scorecard_dependencies_lt_5": added_low_score,
        "added_without_scorecard": [
            {
                "name": d["name"],
                "version": d["version"],
                "reason": d["scorecard_status"],
            }
            for d in added
            if d["scorecard_score"] is None
        ],
    }


def run_analysis(samples: list[tuple[str, str]]) -> dict[str, Any]:
    """Run end-to-end resolution, OSV lookup, and Scorecard enrichment."""
    raw_entries: list[dict[str, Any]] = []
    unique_pkgs: set[PackageVersion] = set()
    missing_repo_pkgs: set[PackageVersion] = set()

    for pkg, extra in samples:
        print(f"Resolving {pkg} and {pkg}[{extra}]...", file=sys.stderr, flush=True)
        default_parsed = extract_dependencies(resolve_spec(pkg), pkg)
        extra_parsed = extract_dependencies(resolve_spec(f"{pkg}[{extra}]"), pkg)

        for cfg in (default_parsed, extra_parsed):
            for d in cfg["dependencies"]:
                pv = PackageVersion(d["name"], d["version"])
                unique_pkgs.add(pv)
                if not d["github_repo"]:
                    missing_repo_pkgs.add(pv)

        raw_entries.append(
            {
                "package": pkg,
                "extra": extra,
                "default_raw": default_parsed,
                "extra_raw": extra_parsed,
            }
        )

    if missing_repo_pkgs:
        print(
            f"Checking PyPI JSON fallback for {len(missing_repo_pkgs)} packages without GitHub URLs...",
            file=sys.stderr,
            flush=True,
        )
        fallback_repos: dict[PackageVersion, str | None] = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            for pv, repo in pool.map(fetch_pypi_github_repo, sorted(missing_repo_pkgs)):
                fallback_repos[pv] = repo
        for entry in raw_entries:
            for cfg_key in ("default_raw", "extra_raw"):
                for d in entry[cfg_key]["dependencies"]:
                    if not d["github_repo"]:
                        d["github_repo"] = fallback_repos.get(
                            PackageVersion(d["name"], d["version"])
                        )

    all_repos = sorted(
        {
            d["github_repo"]
            for entry in raw_entries
            for cfg_key in ("default_raw", "extra_raw")
            for d in entry[cfg_key]["dependencies"]
            if d["github_repo"]
        }
    )

    print(f"Querying OSV for {len(unique_pkgs)} unique package versions...", file=sys.stderr, flush=True)
    osv_map = query_osv(sorted(unique_pkgs))

    print(f"Querying OpenSSF Scorecard for {len(all_repos)} GitHub repositories...", file=sys.stderr, flush=True)
    scorecard_map = query_scorecards(all_repos)

    results: list[dict[str, Any]] = []
    for entry in raw_entries:
        default_summary = summarize_config(
            entry["default_raw"]["dependencies"], osv_map, scorecard_map
        )
        extra_summary = summarize_config(
            entry["extra_raw"]["dependencies"], osv_map, scorecard_map
        )
        results.append(
            {
                "package": entry["package"],
                "extra_name": entry["extra"],
                "default_root_version": entry["default_raw"]["root_version"],
                "extra_root_version": entry["extra_raw"]["root_version"],
                "default": default_summary,
                "extra": extra_summary,
                "comparison": compare_pair(default_summary, extra_summary),
            }
        )

    return {
        "metadata": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "sample_count": len(samples),
            "unique_dependency_versions_analyzed": len(unique_pkgs),
            "unique_github_repos_queried": len(all_repos),
        },
        "packages": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare PyPI default vs. optional-dependency configurations."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).with_name("dataset.json"),
        help="Path to write the output JSON dataset (default: dataset.json next to script).",
    )
    args = parser.parse_args()

    dataset = run_analysis(SAMPLES)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dataset, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote dataset to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
