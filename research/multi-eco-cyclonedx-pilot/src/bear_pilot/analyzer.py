# SPDX-License-Identifier: Apache-2.0
"""Dependency-tree risk analysis combining deps.dev graphs, Scorecard, and OSV."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Protocol

from .clients import ScorecardResult


class DataProvider(Protocol):
    def fetch_source_repo(self, system: str, name: str, version: str) -> Optional[str]: ...
    def fetch_dependency_graph(
        self, system: str, name: str, version: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]: ...
    def fetch_scorecard(self, project_id: str) -> Optional[ScorecardResult]: ...
    def fetch_osv_batch(
        self, packages: list[tuple[str, str, str]], chunk_size: int = 100
    ) -> dict[tuple[str, str, str], list[str]]: ...


@dataclass(frozen=True)
class DependencyRecord:
    system: str
    name: str
    version: str
    depth: int
    source_repo: Optional[str]
    scorecard_status: str  # "scored" | "no_repo" | "no_scorecard"
    scorecard_score: Optional[float]
    failing_checks: tuple[str, ...]
    osv_ids: tuple[str, ...]
    scorecard_date: Optional[str] = None


@dataclass(frozen=True)
class RootAnalysis:
    system: str
    name: str
    version: str
    source_repo: Optional[str]
    scorecard_status: str
    scorecard_score: Optional[float]
    failing_checks: tuple[str, ...]
    osv_ids: tuple[str, ...]
    dependencies: tuple[DependencyRecord, ...] = field(default_factory=tuple)
    scorecard_date: Optional[str] = None
    graph_status: str = "resolved"  # "resolved" | "no_graph"
    fallback_from_version: Optional[str] = None


def is_scorecard_stale(
    date_str: Optional[str],
    max_age_days: int = 90,
    reference_now: Optional[datetime] = None,
) -> bool:
    """Return True if a Scorecard timestamp is older than max_age_days."""
    if not date_str:
        return False
    try:
        parsed = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    now = reference_now or datetime.now(timezone.utc)
    return (now - parsed).days > max_age_days


def compute_node_depths(
    nodes: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> dict[int, int]:
    """Compute shortest dependency depth from node 0 (SELF) using BFS."""
    if not nodes:
        return {}

    adj: dict[int, list[int]] = defaultdict(list)
    for edge in edges:
        src = edge.get("fromNode")
        dst = edge.get("toNode")
        if isinstance(src, int) and isinstance(dst, int):
            adj[src].append(dst)

    depths: dict[int, int] = {0: 0}
    queue: deque[int] = deque([0])
    while queue:
        curr = queue.popleft()
        for nxt in adj.get(curr, []):
            if nxt not in depths and 0 <= nxt < len(nodes):
                depths[nxt] = depths[curr] + 1
                queue.append(nxt)

    # Fallback for any node omitted from edges (use relation tag if available).
    for idx, node in enumerate(nodes):
        if idx in depths:
            continue
        relation = node.get("relation")
        depths[idx] = 1 if relation == "DIRECT" else 2

    return depths


def extract_failing_checks(
    scorecard: Optional[ScorecardResult], check_threshold: int = 5
) -> tuple[str, ...]:
    """Return sorted Scorecard check names with valid score below check_threshold.

    Scorecard uses -1 for unavailable/inconclusive checks; ignore those rather
    than treating missing signals as failures.
    """
    if scorecard is None:
        return ()
    return tuple(
        sorted(
            name
            for name, score in scorecard.checks.items()
            if 0 <= score < check_threshold
        )
    )


def analyze_root_package(
    provider: DataProvider,
    system: str,
    name: str,
    version: str,
    max_deps: int = 60,
    check_threshold: int = 5,
    fallback_from_version: Optional[str] = None,
) -> RootAnalysis:
    """Analyze a root package and its resolved runtime dependency tree."""
    nodes, edges = provider.fetch_dependency_graph(system, name, version)
    graph_status = "resolved" if len(nodes) > 0 else "no_graph"
    depths = compute_node_depths(nodes, edges)

    # Collect unique non-root dependencies capped cleanly at max_deps by BFS depth.
    dep_items: list[tuple[int, str, str, str]] = []
    seen_dep_keys: set[tuple[str, str, str]] = set()
    ordered_indices = sorted(
        (idx for idx in range(len(nodes)) if idx != 0),
        key=lambda i: (depths.get(i, 99), i),
    )

    for idx in ordered_indices:
        vkey = nodes[idx].get("versionKey") or {}
        d_sys = str(vkey.get("system") or system).upper()
        d_name = str(vkey.get("name") or "")
        d_ver = str(vkey.get("version") or "")
        if not d_name or not d_ver:
            continue
        dedup_key = (d_sys, d_name, d_ver)
        if dedup_key in seen_dep_keys:
            continue
        seen_dep_keys.add(dedup_key)
        dep_items.append((depths.get(idx, 2), d_sys, d_name, d_ver))
        if len(dep_items) >= max_deps:
            break

    all_pkg_keys: list[tuple[str, str, str]] = [(system.upper(), name, version)] + [
        (d_sys, d_name, d_ver) for _, d_sys, d_name, d_ver in dep_items
    ]
    osv_map = provider.fetch_osv_batch(all_pkg_keys)

    def _resolve_scorecard(
        pkg_sys: str, pkg_name: str, pkg_ver: str
    ) -> tuple[Optional[str], str, Optional[float], tuple[str, ...], Optional[str]]:
        repo = provider.fetch_source_repo(pkg_sys, pkg_name, pkg_ver)
        if not repo:
            return None, "no_repo", None, (), None
        sc = provider.fetch_scorecard(repo)
        if sc is None:
            return repo, "no_scorecard", None, (), None
        return (
            repo,
            "scored",
            sc.score,
            extract_failing_checks(sc, check_threshold),
            sc.date,
        )

    root_repo, root_status, root_score, root_fails, root_sc_date = _resolve_scorecard(
        system.upper(), name, version
    )
    root_osv = tuple(osv_map.get((system.upper(), name, version), []))

    dep_records: list[DependencyRecord] = []
    for depth, d_sys, d_name, d_ver in dep_items:
        repo, status, score, fails, sc_date = _resolve_scorecard(d_sys, d_name, d_ver)
        dep_records.append(
            DependencyRecord(
                system=d_sys,
                name=d_name,
                version=d_ver,
                depth=depth,
                source_repo=repo,
                scorecard_status=status,
                scorecard_score=score,
                failing_checks=fails,
                osv_ids=tuple(osv_map.get((d_sys, d_name, d_ver), [])),
                scorecard_date=sc_date,
            )
        )

    return RootAnalysis(
        system=system.upper(),
        name=name,
        version=version,
        source_repo=root_repo,
        scorecard_status=root_status,
        scorecard_score=root_score,
        failing_checks=root_fails,
        osv_ids=root_osv,
        dependencies=tuple(dep_records),
        scorecard_date=root_sc_date,
        graph_status=graph_status,
        fallback_from_version=fallback_from_version,
    )


def summarize_study(
    roots: list[RootAnalysis],
    good_score_threshold: float = 6.0,
    weak_score_threshold: float = 6.0,
) -> dict[str, Any]:
    """Compute cross-ecosystem summary metrics for all three BEAR research questions."""
    ecosystem_summaries: dict[str, Any] = {}
    by_eco: dict[str, list[RootAnalysis]] = defaultdict(list)
    for root in roots:
        by_eco[root.system].append(root)

    # Track package-level sharing across roots while preserving version-level OSV hits.
    shared_pkg_roots: dict[tuple[str, str], set[str]] = defaultdict(set)
    shared_pkg_weak_versions: dict[tuple[str, str], set[str]] = defaultdict(set)
    shared_pkg_vuln_versions: dict[tuple[str, str], dict[str, list[str]]] = defaultdict(
        dict
    )

    for eco, eco_roots in sorted(by_eco.items()):
        check_failures: Counter[str] = Counter()
        dep_total = 0
        dep_scored = 0
        dep_stale = 0
        dep_no_repo = 0
        dep_no_scorecard = 0
        dep_weak = 0
        dep_with_osv = 0
        direct_weak = 0
        transitive_weak = 0
        direct_osv = 0
        transitive_osv = 0

        roots_no_graph = 0
        good_roots = 0
        good_roots_with_graph = 0
        good_roots_with_inherited_risk = 0
        good_roots_with_weak_dep = 0
        good_roots_with_osv_dep = 0

        for root in eco_roots:
            for chk in root.failing_checks:
                check_failures[chk] += 1

            has_graph = root.graph_status == "resolved"
            if not has_graph:
                roots_no_graph += 1

            is_good_root = (
                root.scorecard_score is not None
                and root.scorecard_score >= good_score_threshold
            )
            if is_good_root:
                good_roots += 1
                if has_graph:
                    good_roots_with_graph += 1

            root_has_weak_dep = False
            root_has_osv_dep = False

            for dep in root.dependencies:
                dep_total += 1
                if dep.scorecard_status == "scored":
                    dep_scored += 1
                    if is_scorecard_stale(dep.scorecard_date):
                        dep_stale += 1
                elif dep.scorecard_status == "no_repo":
                    dep_no_repo += 1
                else:
                    dep_no_scorecard += 1

                for chk in dep.failing_checks:
                    check_failures[chk] += 1

                is_weak = (
                    dep.scorecard_score is not None
                    and dep.scorecard_score < weak_score_threshold
                )
                has_vuln = len(dep.osv_ids) > 0

                if is_weak:
                    dep_weak += 1
                    root_has_weak_dep = True
                    if dep.depth == 1:
                        direct_weak += 1
                    else:
                        transitive_weak += 1

                if has_vuln:
                    dep_with_osv += 1
                    root_has_osv_dep = True
                    if dep.depth == 1:
                        direct_osv += 1
                    else:
                        transitive_osv += 1

                pkg_id = (dep.system, dep.name)
                shared_pkg_roots[pkg_id].add(f"{root.system}:{root.name}")
                if is_weak:
                    shared_pkg_weak_versions[pkg_id].add(dep.version)
                if has_vuln:
                    shared_pkg_vuln_versions[pkg_id][dep.version] = list(dep.osv_ids)

            if is_good_root and has_graph:
                if root_has_weak_dep:
                    good_roots_with_weak_dep += 1
                if root_has_osv_dep:
                    good_roots_with_osv_dep += 1
                if root_has_weak_dep or root_has_osv_dep:
                    good_roots_with_inherited_risk += 1

        ecosystem_summaries[eco] = {
            "roots_analyzed": len(eco_roots),
            "roots_no_graph": roots_no_graph,
            "good_roots_count": good_roots,
            "good_roots_with_graph": good_roots_with_graph,
            "good_roots_with_inherited_risk": good_roots_with_inherited_risk,
            "good_roots_with_weak_dep": good_roots_with_weak_dep,
            "good_roots_with_osv_dep": good_roots_with_osv_dep,
            "dependencies_total": dep_total,
            "scorecard_coverage": {
                "scored": dep_scored,
                "stale_over_90d": dep_stale,
                "no_repo": dep_no_repo,
                "no_scorecard": dep_no_scorecard,
            },
            "weak_dependencies": {
                "total": dep_weak,
                "direct": direct_weak,
                "transitive": transitive_weak,
            },
            "vulnerable_dependencies": {
                "total": dep_with_osv,
                "direct": direct_osv,
                "transitive": transitive_osv,
            },
            "top_failing_checks": check_failures.most_common(6),
        }

    shared_weak_points = []
    for pkg_id, consumers in sorted(
        shared_pkg_roots.items(), key=lambda kv: (-len(kv[1]), kv[0])
    ):
        if len(consumers) < 2:
            continue
        weak_vers = sorted(shared_pkg_weak_versions.get(pkg_id, set()))
        vuln_vers = shared_pkg_vuln_versions.get(pkg_id, {})
        if not weak_vers and not vuln_vers:
            continue
        shared_weak_points.append(
            {
                "system": pkg_id[0],
                "name": pkg_id[1],
                "dependent_root_count": len(consumers),
                "dependent_roots": sorted(consumers),
                "weak_scorecard_versions": weak_vers,
                "vulnerable_versions": vuln_vers,
            }
        )

    return {
        "thresholds": {
            "good_score_threshold": good_score_threshold,
            "weak_score_threshold": weak_score_threshold,
        },
        "ecosystems": ecosystem_summaries,
        "shared_weak_points": shared_weak_points,
    }
