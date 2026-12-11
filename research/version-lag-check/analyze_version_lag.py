# SPDX-License-Identifier: Apache-2.0
"""Measure dependency version lag vs. HEAD-only OpenSSF Scorecard evaluation.

Supports live collection from deps.dev, OpenSSF Scorecard, and OSV (`--collect`)
as well as deterministic offline replay from a frozen snapshot (`--replay`).
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

DEFAULT_SEEDS: list[tuple[str, str]] = [
    ("NPM", "express"),
    ("NPM", "fastify"),
    ("NPM", "koa"),
    ("NPM", "axios"),
    ("NPM", "socket.io"),
    ("NPM", "webpack"),
    ("NPM", "jest"),
    ("NPM", "vite"),
    ("NPM", "bullmq"),
    ("NPM", "pino-pretty"),
    ("NPM", "nodemon"),
    ("NPM", "winston"),
    ("NPM", "commander"),
    ("NPM", "mocha"),
    ("NPM", "chokidar"),
    ("PYPI", "requests"),
    ("PYPI", "flask"),
    ("PYPI", "celery"),
    ("PYPI", "aiohttp"),
    ("PYPI", "pytest"),
    ("PYPI", "pandas"),
    ("PYPI", "django"),
    ("PYPI", "sqlalchemy"),
    ("PYPI", "rich"),
    ("PYPI", "typer"),
    ("PYPI", "apscheduler"),
    ("PYPI", "boto3"),
    ("PYPI", "sphinx"),
    ("PYPI", "scikit-learn"),
    ("PYPI", "pydantic"),
]

_REPO_RE = re.compile(r"^(?:https?://)?(?P<host>[^/]+)/(?P<owner>[^/]+)/(?P<repo>[^/#?]+)")
_OSV_ECO = {"NPM": "npm", "PYPI": "PyPI"}
MAX_OSV_PAGES = 10


def parse_semver_major(version: str, ecosystem: str = "") -> int | None:
    """Extract leading major integer when the version follows SemVer/PEP-440 major.minor style.

    Returns None for PEP 440 epochs (e.g. `1!2.0.0`) or 4-digit CalVer years
    (e.g. `2024.8.30`) so non-SemVer schemes are not miscounted as major lag.
    """
    cleaned = version.strip().lstrip("v")
    if not cleaned:
        return None
    if ecosystem.upper() == "PYPI" and "!" in cleaned:
        return None
    head = cleaned.split(".", 1)[0]
    digits = "".join(ch for ch in head if ch.isdigit())
    if not digits:
        return None
    major = int(digits)
    if major >= 1900:
        return None
    return major


def normalize_repo_id(raw: str | None) -> str | None:
    """Normalize a repository URL into host/owner/repo."""
    if not raw:
        return None
    cleaned = raw.strip()
    if cleaned.startswith("git+"):
        cleaned = cleaned[4:]
    match = _REPO_RE.match(cleaned)
    if not match:
        return None
    host = match.group("host").lower()
    owner = match.group("owner")
    repo = match.group("repo")
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"{host}/{owner}/{repo}"


def _http_json(url: str, payload: dict | None = None, timeout: float = 25.0) -> dict | None:
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"User-Agent": "wg-bear-version-lag-check/0.1", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"

    for attempt in range(3):
        try:
            with urlopen(Request(url, data=body, headers=headers), timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(0.8 * (attempt + 1))
                continue
            return None
        except (URLError, TimeoutError, OSError, ValueError):
            if attempt == 2:
                return None
            time.sleep(0.5 * (attempt + 1))
    return None


def _default_version(ecosystem: str, name: str) -> str | None:
    url = f"https://api.deps.dev/v3/systems/{ecosystem}/packages/{quote(name, safe='')}"
    data = _http_json(url)
    if not data:
        return None
    versions = data.get("versions", [])
    for entry in versions:
        if entry.get("isDefault"):
            return entry.get("versionKey", {}).get("version")
    return versions[-1].get("versionKey", {}).get("version") if versions else None


def _version_meta(ecosystem: str, name: str, version: str) -> tuple[str | None, str | None]:
    url = (
        f"https://api.deps.dev/v3/systems/{ecosystem}/packages/{quote(name, safe='')}"
        f"/versions/{quote(version, safe='')}"
    )
    data = _http_json(url)
    if not data:
        return None, None
    repo = None
    for rel in data.get("relatedProjects", []):
        if rel.get("relationType") == "SOURCE_REPO":
            repo = normalize_repo_id(rel.get("projectKey", {}).get("id"))
            if repo:
                break
    return repo, data.get("publishedAt")


def _scorecard(repo: str | None) -> tuple[float | None, int | None]:
    if not repo or not repo.lower().startswith("github.com/"):
        return None, None
    data = _http_json(f"https://api.securityscorecards.dev/projects/{repo}")
    if not data:
        return None, None
    score = data.get("score")
    maintained = None
    for chk in data.get("checks", []):
        if chk.get("name") == "Maintained" and isinstance(chk.get("score"), int):
            maintained = chk["score"]
            break
    return (float(score) if score is not None else None), maintained


def collect_snapshot(seeds: list[tuple[str, str]] | None = None, workers: int = 8) -> dict:
    """Collect a fresh frozen snapshot from deps.dev, Scorecard, and OSV."""
    seed_list = seeds or DEFAULT_SEEDS
    roots: list[dict] = []
    deps_meta: dict[str, dict] = {}
    total_edges = 0

    for eco, name in seed_list:
        ver = _default_version(eco, name)
        if not ver:
            continue
        url = (
            f"https://api.deps.dev/v3/systems/{eco}/packages/{quote(name, safe='')}"
            f"/versions/{quote(ver, safe='')}:dependencies"
        )
        graph = _http_json(url)
        if not graph or not graph.get("nodes"):
            continue

        nodes = graph["nodes"]
        dep_ids: list[str] = []
        seen_dep_ids: set[str] = set()
        for node in nodes:
            if node.get("relation") == "SELF":
                continue
            vk = node.get("versionKey", {})
            sys_name = vk.get("system", eco).upper()
            pkg_name = vk.get("name", "")
            pkg_ver = vk.get("version", "")
            if not pkg_name:
                continue
            nid = f"{sys_name}:{pkg_name}@{pkg_ver}"
            if nid not in seen_dep_ids:
                seen_dep_ids.add(nid)
                dep_ids.append(nid)
            if nid not in deps_meta:
                deps_meta[nid] = {
                    "id": nid,
                    "ecosystem": sys_name,
                    "name": pkg_name,
                    "version": pkg_ver,
                }
        if not dep_ids:
            continue

        roots.append(
            {
                "id": f"{eco}:{name}@{ver}",
                "ecosystem": eco,
                "name": name,
                "version": ver,
                "deps": sorted(dep_ids),
            }
        )
        total_edges += len(graph.get("edges", []))

    dep_list = list(deps_meta.values())
    with ThreadPoolExecutor(max_workers=workers) as pool:
        metas = list(
            pool.map(lambda d: _version_meta(d["ecosystem"], d["name"], d["version"]), dep_list)
        )
    for d, (repo, pub_at) in zip(dep_list, metas):
        d["repo"] = repo
        d["published_at"] = pub_at

    unique_repos = sorted({d["repo"] for d in dep_list if d.get("repo")})
    with ThreadPoolExecutor(max_workers=workers) as pool:
        sc_vals = list(pool.map(_scorecard, unique_repos))
    sc_map = dict(zip(unique_repos, sc_vals))
    for d in dep_list:
        score, maint = sc_map.get(d.get("repo"), (None, None))
        d["scorecard_score"] = score
        d["maintained_score"] = maint

    unique_pkgs = sorted({(d["ecosystem"], d["name"]) for d in dep_list})
    with ThreadPoolExecutor(max_workers=workers) as pool:
        latest_vals = list(pool.map(lambda p: _default_version(p[0], p[1]), unique_pkgs))
    latest_map = dict(zip(unique_pkgs, latest_vals))
    for d in dep_list:
        d["latest_version"] = latest_map.get((d["ecosystem"], d["name"]))

    # Query OSV in batches of 100, following per-query next_page_token and
    # preserving explicit error/incomplete status instead of defaulting to [].
    for i in range(0, len(dep_list), 100):
        chunk = [d for d in dep_list[i : i + 100] if d["ecosystem"] in _OSV_ECO]
        for d in dep_list[i : i + 100]:
            if d["ecosystem"] not in _OSV_ECO:
                d["osv_status"] = "unsupported"
                d["vulns"] = None
        if not chunk:
            continue

        body = {
            "queries": [
                {
                    "version": d["version"],
                    "package": {"name": d["name"], "ecosystem": _OSV_ECO[d["ecosystem"]]},
                }
                for d in chunk
            ]
        }
        res = _http_json("https://api.osv.dev/v1/querybatch", payload=body)
        entries = res.get("results") if isinstance(res, dict) else None
        if not isinstance(entries, list) or len(entries) != len(chunk):
            for d in chunk:
                d["osv_status"] = "error"
                d["vulns"] = None
            continue

        for d, entry in zip(chunk, entries):
            if not isinstance(entry, dict):
                d["osv_status"] = "error"
                d["vulns"] = None
                continue
            vuln_ids = {v["id"] for v in entry.get("vulns", []) if isinstance(v, dict) and "id" in v}
            token = entry.get("next_page_token")
            status = "ok"
            pages = 1
            while token:
                if pages >= MAX_OSV_PAGES:
                    status = "incomplete"
                    break
                page = _http_json(
                    "https://api.osv.dev/v1/query",
                    payload={
                        "version": d["version"],
                        "package": {"name": d["name"], "ecosystem": _OSV_ECO[d["ecosystem"]]},
                        "page_token": token,
                    },
                )
                if not isinstance(page, dict):
                    status = "incomplete"
                    break
                vuln_ids.update(
                    v["id"] for v in page.get("vulns", []) if isinstance(v, dict) and "id" in v
                )
                token = page.get("next_page_token")
                pages += 1

            d["osv_status"] = status
            d["vulns"] = sorted(vuln_ids) if status == "ok" else None

    return {
        "schema_version": 1,
        "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed_count": len(seed_list),
        "total_edges": total_edges,
        "roots": sorted(roots, key=lambda r: r["id"]),
        "dependencies": {k: deps_meta[k] for k in sorted(deps_meta)},
    }


def analyze_snapshot(snapshot: dict) -> dict:
    """Compute ecosystem breakdowns, staleness, Scorecard divergence, and diamond metrics."""
    ref_time = datetime.fromisoformat(snapshot["collected_at"].replace("Z", "+00:00"))
    deps = snapshot["dependencies"]
    roots = snapshot["roots"]

    multi_version_roots: list[dict] = []
    dep_to_roots: dict[str, set[str]] = defaultdict(set)
    for root in roots:
        by_pkg: dict[tuple[str, str], set[str]] = defaultdict(set)
        for dep_id in root["deps"]:
            dep = deps[dep_id]
            by_pkg[(dep["ecosystem"], dep["name"])].add(dep["version"])
            dep_to_roots[dep_id].add(root["id"])
        multi = {f"{k[0]}:{k[1]}": sorted(v) for k, v in sorted(by_pkg.items()) if len(v) > 1}
        if multi:
            multi_version_roots.append({"root": root["id"], "multi_version_packages": multi})

    eco_stats: dict[str, dict] = {}
    records: list[dict] = []

    for dep_id, dep in sorted(deps.items()):
        eco = dep["ecosystem"]
        bucket = eco_stats.setdefault(
            eco,
            {
                "roots": sum(1 for r in roots if r["ecosystem"] == eco),
                "unique_deps": 0,
                "scored_deps": 0,
                "scorecard_below_5": 0,
                "outdated": 0,
                "major_behind": 0,
                "age_ge_3y": 0,
                "age_ge_5y": 0,
                "osv_hits": 0,
                "osv_unknown": 0,
            },
        )
        latest = dep.get("latest_version")
        is_outdated = bool(latest and latest != dep["version"])
        cur_maj = parse_semver_major(dep["version"], eco)
        lat_maj = parse_semver_major(latest, eco) if latest else None
        major_lag = (
            lat_maj - cur_maj
            if (cur_maj is not None and lat_maj is not None and lat_maj > cur_maj)
            else 0
        )

        age_years = None
        if dep.get("published_at"):
            pub_dt = datetime.fromisoformat(dep["published_at"].replace("Z", "+00:00"))
            age_years = round((ref_time - pub_dt).days / 365.25, 2)

        sc_score = dep.get("scorecard_score")
        sc_maint = dep.get("maintained_score")
        vulns = dep.get("vulns")
        osv_status = dep.get("osv_status") or ("ok" if isinstance(vulns, list) else "unknown")
        osv_ok = osv_status == "ok" and isinstance(vulns, list)

        bucket["unique_deps"] += 1
        if sc_score is not None:
            bucket["scored_deps"] += 1
            if sc_score < 5.0:
                bucket["scorecard_below_5"] += 1
        if is_outdated:
            bucket["outdated"] += 1
        if major_lag > 0:
            bucket["major_behind"] += 1
        if age_years is not None and age_years >= 3.0:
            bucket["age_ge_3y"] += 1
        if age_years is not None and age_years >= 5.0:
            bucket["age_ge_5y"] += 1
        if not osv_ok:
            bucket["osv_unknown"] += 1
        elif vulns:
            bucket["osv_hits"] += 1

        records.append(
            {
                "id": dep_id,
                "ecosystem": eco,
                "version": dep["version"],
                "latest_version": latest,
                "is_outdated": is_outdated,
                "major_behind": major_lag,
                "age_years": age_years,
                "scorecard_score": sc_score,
                "maintained_score": sc_maint,
                "osv_status": osv_status,
                "vulns": vulns if osv_ok else None,
                "roots": sorted(dep_to_roots[dep_id]),
            }
        )

    stale_3y = [r for r in records if r["age_years"] is not None and r["age_years"] >= 3.0]
    stale_5y = [r for r in records if r["age_years"] is not None and r["age_years"] >= 5.0]
    stale_high_maint = [
        r for r in stale_3y if r["maintained_score"] is not None and r["maintained_score"] >= 8
    ]
    osv_rows = [r for r in records if r["osv_status"] == "ok" and r["vulns"]]
    osv_unknown_count = sum(1 for r in records if r["osv_status"] != "ok")

    return {
        "collected_at": snapshot["collected_at"],
        "roots_resolved": len(roots),
        "unique_dependencies": len(records),
        "total_edges": snapshot["total_edges"],
        "by_ecosystem": eco_stats,
        "stale_ge_3y": len(stale_3y),
        "stale_ge_5y": len(stale_5y),
        "stale_ge_3y_with_maintained_ge_8": len(stale_high_maint),
        "osv_vulnerable_count": len(osv_rows),
        "osv_unknown_count": osv_unknown_count,
        "osv_outdated_count": sum(1 for r in osv_rows if r["is_outdated"]),
        "osv_major_behind_count": sum(1 for r in osv_rows if r["major_behind"] > 0),
        "osv_head_scorecard_ge_5": sum(
            1 for r in osv_rows if r["scorecard_score"] is not None and r["scorecard_score"] >= 5.0
        ),
        "osv_details": osv_rows,
        "multi_version_roots": multi_version_roots,
    }


def format_report(summary: dict) -> str:
    lines = [
        f"Collected at: {summary['collected_at']}",
        f"Resolved roots: {summary['roots_resolved']} | Unique deps: {summary['unique_dependencies']} | Edges: {summary['total_edges']}",
        "",
        "Ecosystem | Roots | Unique Deps | Scorecard < 5.0 | Outdated | Major Behind | Age >= 3y | OSV Hits | OSV Unknown",
    ]
    for eco, s in sorted(summary["by_ecosystem"].items()):
        lines.append(
            f"{eco} | {s['roots']} | {s['unique_deps']} | "
            f"{s['scorecard_below_5']}/{s['scored_deps']} | {s['outdated']} | "
            f"{s['major_behind']} | {s['age_ge_3y']} | {s['osv_hits']} | {s['osv_unknown']}"
        )
    lines.extend(
        [
            "",
            f"Age >= 3y: {summary['stale_ge_3y']} (Age >= 5y: {summary['stale_ge_5y']}); "
            f"Age >= 3y with HEAD Maintained >= 8: {summary['stale_ge_3y_with_maintained_ge_8']}",
            f"OSV vulnerable versions: {summary['osv_vulnerable_count']} "
            f"(outdated={summary['osv_outdated_count']}, "
            f"major_behind={summary['osv_major_behind_count']}, "
            f"HEAD Scorecard>=5.0={summary['osv_head_scorecard_ge_5']}, "
            f"unknown={summary['osv_unknown_count']})",
            f"Roots with multi-version diamonds: {len(summary['multi_version_roots'])}/{summary['roots_resolved']}",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--replay", type=Path, help="Replay an existing frozen snapshot JSON offline.")
    mode.add_argument("--collect", type=Path, help="Collect fresh snapshot JSON from live APIs.")
    args = parser.parse_args(argv)

    if args.collect:
        snapshot = collect_snapshot()
        args.collect.parent.mkdir(parents=True, exist_ok=True)
        args.collect.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8", newline="\n")
    else:
        snapshot = json.loads(args.replay.read_text(encoding="utf-8"))

    summary = analyze_snapshot(snapshot)
    print(format_report(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
