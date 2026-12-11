#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Small, snapshot-based inherited-risk study. Python 3.11+, no Python dependencies."""
from __future__ import annotations

import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import io
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import Request, urlopen
import zipfile

VERSION = "0.1.0"
SYSTEMS = {"PYPI": ("pypi", "PyPI"), "NPM": ("npm", "npm")}
MAX_DOWNLOAD = 30 * 1024 * 1024


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def write_json(path, value, *, sort_keys=True):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=sort_keys) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def sort_analysis_keys(value):
    if isinstance(value, list):
        return [sort_analysis_keys(item) for item in value]
    if isinstance(value, dict):
        items = {}
        for k, v in sorted(value.items()):
            if k == "by_depth" and isinstance(v, dict):
                items[k] = {
                    dk: sort_analysis_keys(dv)
                    for dk, dv in sorted(v.items(), key=lambda pair: int(pair[0]))
                }
            else:
                items[k] = sort_analysis_keys(v)
        return items
    return value


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def canonical_name(system, name):
    if system == "PYPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def purl(key):
    kind = SYSTEMS[key["system"]][0]
    name = quote(canonical_name(key["system"], key["name"]), safe="/")
    return f"pkg:{kind}/{name}@{quote(key['version'], safe='')}"


def canonical_syft_purl(value):
    """Normalize npm package-name casing in Syft or registry pURLs without changing other ecosystems."""
    base = value.split("#", 1)[0].split("?", 1)[0]
    if not base.startswith("pkg:npm/"):
        return base
    remainder = base[len("pkg:npm/"):]
    name_part, sep, version_part = remainder.rpartition("@")
    if not sep or not name_part:
        return base
    canonical = quote(canonical_name("NPM", unquote(name_part)), safe="/")
    return f"pkg:npm/{canonical}@{version_part}"


def digest(value):
    return hashlib.sha256(value).hexdigest()


class HTTP:
    """Preserve response bytes, request and collection time; reuse a run's snapshot."""
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def fetch(self, url, payload=None):
        body = None if payload is None else json.dumps(payload, sort_keys=True).encode()
        key = digest(url.encode() + b"\0" + (body or b""))
        meta_path = self.root / (key + ".json")
        data_path = self.root / (key + ".body")
        if meta_path.exists():
            meta = read_json(meta_path)
            status = meta.get("http_status")
            transient = meta.get("error") is not None and (
                status is None or status == 429 or status >= 500
            )
            if not transient:
                data = data_path.read_bytes()
                if digest(data) != meta["sha256"]:
                    raise ValueError(f"Cached response checksum mismatch: {data_path}")
                return data, meta
            # A transient failure (network error, 429, 5xx) is retried on resume.
        headers = {"User-Agent": f"bear-inherited-risk-pilot/{VERSION}", "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        data = b""
        status, error = None, None
        for attempt in range(3):
            try:
                with urlopen(Request(url, data=body, headers=headers), timeout=30) as response:
                    status = response.status
                    data = response.read(MAX_DOWNLOAD + 1)
                    if len(data) > MAX_DOWNLOAD:
                        raise ValueError("Response exceeds 30 MiB download limit")
                error = None
                break
            except HTTPError as exc:
                status = exc.code
                data = exc.read(MAX_DOWNLOAD + 1)
                error = f"HTTP {status}"
                if status != 429 and status < 500:
                    break
            except (URLError, TimeoutError, OSError) as exc:
                status, error = None, str(exc)
            if attempt < 2:
                time.sleep(2 ** attempt)
        meta = {"url": url, "request": payload, "collected_at": now(), "http_status": status,
                "error": error, "sha256": digest(data), "response_file": data_path.name}
        data_path.write_bytes(data)
        write_json(meta_path, meta)
        return data, meta

    def json(self, url, payload=None):
        data, meta = self.fetch(url, payload)
        if meta["error"]:
            return {"status": "not_found" if meta["http_status"] == 404 else "error",
                    "evidence": meta, "data": None}
        try:
            parsed = json.loads(data)
        except (ValueError, UnicodeError):
            return {"status": "invalid", "evidence": meta, "data": None}
        return {"status": "ok", "evidence": meta, "data": parsed}


def dependency_url(key):
    package_name = key["name"] if key["system"] == "NPM" else canonical_name(key["system"], key["name"])
    return (f"https://api.deps.dev/v3/systems/{key['system']}/packages/"
            f"{quote(package_name, safe='')}/versions/"
            f"{quote(key['version'], safe='')}")


def normalize_graph(data, root):
    """Validate indices and compute shortest observed distance, including cyclic graphs."""
    nodes = data.get("nodes", [])
    if not nodes:
        raise ValueError("Dependency response has no nodes")
    self_nodes = [i for i, node in enumerate(nodes) if node.get("relation") == "SELF"]
    if len(self_nodes) != 1 or purl(nodes[self_nodes[0]]["versionKey"]) != purl(root):
        raise ValueError("Dependency response SELF node does not match the requested version")
    identifiers = [purl(node["versionKey"]) for node in nodes]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("Duplicate package-version nodes in dependency graph")
    adjacency = [[] for _ in nodes]
    edges = []
    for edge in data.get("edges", []):
        a, b = edge.get("fromNode"), edge.get("toNode")
        if any(type(i) is not int or i < 0 or i >= len(nodes) for i in (a, b)):
            raise ValueError("Dependency edge references an invalid node index")
        adjacency[a].append(b)
        edges.append({"from": identifiers[a], "to": identifiers[b], "requirement": edge.get("requirement", "")})
    depths, queue = {self_nodes[0]: 0}, deque([self_nodes[0]])
    while queue:
        index = queue.popleft()
        for child in adjacency[index]:
            if child not in depths:
                depths[child] = depths[index] + 1
                queue.append(child)
    errors = [data["error"]] if data.get("error") else []
    errors += [f"{identifiers[i]}: {node['errors']}" for i, node in enumerate(nodes) if node.get("errors")]
    if len(depths) != len(nodes):
        errors.append("Some returned nodes are unreachable from the root")
    return {"root": purl(root), "status": "partial" if errors else "ok", "errors": errors,
            "nodes": [{"purl": identifiers[i], "key": node["versionKey"], "depth": depths.get(i)}
                      for i, node in enumerate(nodes)], "edges": edges}


def repository_mapping(metadata):
    """Use explicit source associations only; retain evidence and conflicting candidates."""
    if metadata["status"] != "ok" or not isinstance(metadata["data"], dict):
        return {"status": "unknown", "repository": None, "candidates": []}
    candidates = []
    for related in metadata["data"].get("relatedProjects", []):
        if related.get("relationType") != "SOURCE_REPO":
            continue
        name = related.get("projectKey", {}).get("id", "").removeprefix("https://").rstrip("/")
        if re.fullmatch(r"github\.com/[^/]+/[^/]+", name):
            candidates.append({"repository": name.removesuffix(".git").lower(),
                               "provenance": related.get("relationProvenance", "UNKNOWN")})
    unique = {item["repository"] for item in candidates}
    return {"status": "mapped" if len(unique) == 1 else "ambiguous" if unique else "unknown",
            "repository": next(iter(unique)) if len(unique) == 1 else None, "candidates": candidates}


def scorecard_value(response):
    if response.get("status") != "ok" or not isinstance(response.get("data"), dict):
        return None
    value = response["data"].get("score")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 10:
        return None
    return value


def syft_observation(package):
    """Return True/False only when an artifact was available for Syft to scan."""
    if package.get("artifact", {}).get("status") != "ok":
        return None
    observed = package.get("syft_observed")
    return observed if type(observed) is bool else None


def project_url(repo):
    return f"https://api.deps.dev/v3/projects/{quote(repo, safe='')}"


def scorecard_url(repo):
    return "https://api.securityscorecards.dev/projects/" + repo


def clean_github_repo(name):
    if not isinstance(name, str):
        return None
    cleaned = name.removeprefix("https://").rstrip("/").removesuffix(".git").rstrip("/")
    if not re.fullmatch(r"github\.com/[^/\s?#]+/[^/\s?#]+", cleaned):
        return None
    return cleaned


def original_repository_name(project_response):
    if project_response.get("status") != "ok" or not isinstance(project_response.get("data"), dict):
        return None
    scorecard = project_response["data"].get("scorecard")
    if not isinstance(scorecard, dict):
        return None
    repository = scorecard.get("repository")
    if not isinstance(repository, dict):
        return None
    return clean_github_repo(repository.get("name"))


def parse_scorecard_date(data):
    if not isinstance(data, dict):
        return None
    raw = data.get("date")
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            return datetime.fromisoformat(text + "T00:00:00+00:00")
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def valid_scorecard_candidate(response, expected_repo):
    """Validate Scorecard response status, structure, numeric score, and repository identity."""
    if response.get("status") != "ok" or not isinstance(response.get("data"), dict):
        return False, "status_" + str(response.get("status"))
    data = response["data"]
    if scorecard_value(response) is None:
        return False, "invalid_score"
    if "checks" in data and (
        not isinstance(data["checks"], list)
        or not all(isinstance(check, dict) and isinstance(check.get("name"), str) for check in data["checks"])
    ):
        return False, "invalid_checks"
    if "repo" in data:
        repo_info = data["repo"]
        if not isinstance(repo_info, dict):
            return False, "invalid_repo_metadata"
        cleaned = clean_github_repo(repo_info.get("name"))
        if cleaned is None:
            return False, "invalid_repo_metadata"
        if cleaned.lower() != expected_repo.lower():
            return False, "repository_mismatch"
    return True, None


def scorecard_result_summary(response):
    data = response.get("data")
    return {
        "status": response["status"],
        "score": scorecard_value(response),
        "date": data.get("date") if isinstance(data, dict) and isinstance(data.get("date"), str) else None,
        "repository": (
            clean_github_repo(data["repo"].get("name"))
            if isinstance(data, dict) and isinstance(data.get("repo"), dict)
            else None
        ),
        "evidence": response["evidence"],
    }


def select_scorecard_response(initial, retry, repo, original_repo):
    """Explicitly choose between initial lowercase and canonical Scorecard responses."""
    retry_valid, retry_reason = valid_scorecard_candidate(retry, original_repo)
    if initial["status"] == "not_found":
        if retry_valid:
            return retry, "retry", "recovered_from_not_found"
        return initial, "initial", f"canonical_retry_{retry_reason}"

    initial_valid, _ = valid_scorecard_candidate(initial, repo)
    if not retry_valid:
        return initial, "initial", f"canonical_retry_{retry_reason}"
    if not initial_valid:
        return retry, "retry", "initial_invalid_canonical_selected"

    initial_date = parse_scorecard_date(initial.get("data"))
    retry_date = parse_scorecard_date(retry.get("data"))
    if retry_date is None:
        return initial, "initial", "canonical_result_undated"
    if initial_date is None:
        return initial, "initial", "initial_result_undated"
    if retry_date > initial_date:
        return retry, "retry", "canonical_result_newer"
    return initial, "initial", "initial_result_current_or_newer"


def fetch_scorecard(http, repo):
    """Look up Scorecard by lowercase repo; verify canonical GitHub casing via deps.dev GetProject."""
    initial = http.json(scorecard_url(repo))
    initial_result = scorecard_result_summary(initial)
    if initial["status"] not in ("ok", "not_found"):
        return {
            **initial,
            "casing_recovery": {
                "attempted": False,
                "retry_attempted": False,
                "selected": "initial",
                "selection_reason": "initial_error_not_retried",
                "initial_result": initial_result,
                "get_project_status": None,
                "get_project_evidence": None,
                "original_repository": None,
                "retry_result": None,
            },
        }

    project_response = http.json(project_url(repo))
    original_repo = original_repository_name(project_response)
    should_retry = (
        original_repo is not None
        and original_repo.lower() == repo.lower()
        and original_repo != repo
    )
    if not should_retry:
        if project_response["status"] != "ok" or original_repo is None:
            reason = "canonical_repository_unavailable"
        elif original_repo.lower() != repo.lower():
            reason = "canonical_repository_mismatch"
        else:
            reason = "canonical_repository_identical"
        return {
            **initial,
            "casing_recovery": {
                "attempted": True,
                "retry_attempted": False,
                "selected": "initial",
                "selection_reason": reason,
                "initial_result": initial_result,
                "get_project_status": project_response["status"],
                "get_project_evidence": project_response["evidence"],
                "original_repository": original_repo,
                "retry_result": None,
            },
        }

    retry = http.json(scorecard_url(original_repo))
    retry_result = scorecard_result_summary(retry)
    effective, selected, reason = select_scorecard_response(initial, retry, repo, original_repo)
    return {
        **effective,
        "casing_recovery": {
            "attempted": True,
            "retry_attempted": True,
            "selected": selected,
            "selection_reason": reason,
            "initial_result": initial_result,
            "get_project_status": project_response["status"],
            "get_project_evidence": project_response["evidence"],
            "original_repository": original_repo,
            "retry_result": retry_result,
        },
    }


def valid_osv_results(response, expected):
    if response["status"] != "ok" or not isinstance(response["data"], dict):
        return None
    results = response["data"].get("results")
    if not isinstance(results, list) or len(results) != expected:
        return None
    for result in results:
        if not isinstance(result, dict) or result.get("error") or result.get("next_page_token"):
            return None  # Unknown until every page is obtained; never report these as clean.
        if "vulns" in result and (not isinstance(result["vulns"], list) or
                any(not isinstance(v, dict) or not isinstance(v.get("id"), str) for v in result["vulns"])):
            return None
    return results


def artifact_metadata(http, key, destination):
    """Scan authentic distribution metadata, without installing or running package code."""
    name, version, system = key["name"], key["version"], key["system"]
    if system == "PYPI":
        registry = http.json(f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json")
        if registry["status"] != "ok":
            return {"status": "error", "reason": "PyPI metadata unavailable"}
        wheels = [f for f in registry["data"].get("urls", []) if f.get("packagetype") == "bdist_wheel"]
        wheels.sort(key=lambda f: (not f["filename"].endswith("-none-any.whl"), f["filename"]))
        if not wheels:
            return {"status": "unavailable", "reason": "No wheel; source builds are not executed"}
        selected = wheels[0]
        url, wanted = selected["url"], selected.get("digests", {}).get("sha256")
        allowed = urlsplit(url).hostname == "files.pythonhosted.org"
    else:
        registry = http.json(f"https://registry.npmjs.org/{quote(name, safe='')}/{quote(version, safe='')}")
        if registry["status"] != "ok":
            return {"status": "error", "reason": "npm metadata unavailable"}
        selected = registry["data"].get("dist", {})
        url, wanted = selected.get("tarball", ""), selected.get("shasum")
        allowed = urlsplit(url).hostname == "registry.npmjs.org"
    if not allowed or urlsplit(url).scheme != "https" or not wanted:
        return {"status": "error", "reason": "Missing archive digest or unsupported registry URL"}
    blob, evidence = http.fetch(url)
    if evidence["error"]:
        return {"status": "error", "reason": evidence["error"]}
    actual = digest(blob) if system == "PYPI" else hashlib.sha1(blob).hexdigest()
    if actual != wanted:
        return {"status": "error", "reason": "Distribution archive checksum mismatch"}
    destination.mkdir(parents=True, exist_ok=True)
    if system == "PYPI":
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            found = [m for m in archive.infolist() if m.filename.endswith(".dist-info/METADATA")]
            if len(found) != 1 or found[0].file_size > 4 * 1024 * 1024:
                raise ValueError("Expected one bounded wheel METADATA file")
            folder = found[0].filename.rsplit("/", 1)[0].rsplit("/", 1)[-1]
            if folder in ("", ".", "..") or "\\" in folder:
                raise ValueError("Invalid wheel metadata directory")
            target = destination / folder / "METADATA"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(found[0]))
    else:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            members = archive.getmembers()
            top_levels = set()
            manifests = []
            for member in members:
                name = member.name
                # Tar paths must be safe, relative POSIX paths.
                if not isinstance(name, str) or not name or "\\" in name or name.startswith("/"):
                    raise ValueError("Unsafe npm archive member path")
                normalized = name[:-1] if name.endswith("/") else name
                parts = normalized.split("/")
                if not normalized or any(part in ("", ".", "..") for part in parts):
                    raise ValueError("Unsafe npm archive member path")
                top_levels.add(parts[0])
                if len(parts) == 2 and parts[1] == "package.json":
                    manifests.append(member)
            if len(top_levels) != 1 or len(manifests) != 1:
                raise ValueError("Expected one package.json under a single npm archive root")
            member = manifests[0]
            if not member.isfile() or member.size < 0 or member.size > 4 * 1024 * 1024:
                raise ValueError("Expected bounded npm package.json")
            target = destination / "node_modules" / "package" / "package.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source:
                content = source.read(member.size + 1)
            if len(content) != member.size:
                raise ValueError("Unexpected npm package.json size")
            target.write_bytes(content)
    declared_version = registry["data"]["info"]["version"] if system == "PYPI" else registry["data"]["version"]
    return {"status": "ok", "url": url, "archive_sha256": digest(blob),
            "registry_digest": wanted, "registry_version": declared_version,
            "registry_purl": purl({**key, "version": declared_version}),
            "scope": "distribution metadata only; not an installed runtime", "evidence": evidence}


def collect(args):
    root = Path(args.output).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root / "dataset.json").exists():
        raise ValueError("Run already collected; use analyze for replay or choose a new output directory")
    http = HTTP(root / "raw")
    sample = read_json(args.sample)
    projects, keys = [], {}
    for project in sample["projects"]:
        print(f"Collecting graph: {purl(project)}", flush=True)
        response = http.json(dependency_url(project) + ":dependencies")
        if response["status"] != "ok":
            projects.append({"root": purl(project), "status": response["status"], "nodes": [], "edges": [],
                             "errors": ["Dependency graph unavailable"], "evidence": response["evidence"]})
            continue
        graph = normalize_graph(response["data"], project)
        graph["evidence"] = response["evidence"]
        projects.append(graph)
        for node in graph["nodes"]:
            keys[node["purl"]] = node["key"]
    packages = {}
    for identifier, key in sorted(keys.items()):
        packages[identifier] = {"purl": identifier, "key": key}

    def metadata_job(item):
        identifier, item = item
        metadata = http.json(dependency_url(item["key"]))
        return identifier, {"metadata": metadata, "mapping": repository_mapping(metadata)}

    with ThreadPoolExecutor(max_workers=4) as pool:
        for identifier, result in pool.map(metadata_job, packages.items()):
            packages[identifier].update(result)
    repositories = sorted({p["mapping"]["repository"] for p in packages.values() if p["mapping"]["repository"]})
    scorecards = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        responses = pool.map(lambda repo: fetch_scorecard(http, repo), repositories)
        for repo, response in zip(repositories, responses):
            scorecards[repo] = response
    identifiers = sorted(packages)
    for offset in range(0, len(identifiers), 100):
        batch = identifiers[offset:offset + 100]
        response = http.json("https://api.osv.dev/v1/querybatch", {"queries": [{"package": {"purl": identifier}} for identifier in batch]})
        results = valid_osv_results(response, len(batch))
        for index, identifier in enumerate(batch):
            packages[identifier]["osv"] = {"status": "ok" if results is not None else "unknown",
                "ids": sorted({v["id"] for v in results[index].get("vulns", [])}) if results is not None else None,
                "evidence": response["evidence"]}

    print(f"Collecting distribution metadata: {len(packages)} package versions", flush=True)
    def download_job(item):
        identifier, package = item
        try:
            result = artifact_metadata(http, package["key"], root / "distribution-metadata" / digest(identifier.encode())[:20])
        except (ValueError, KeyError, OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
            result = {"status": "error", "reason": str(exc)}
        return identifier, result

    with ThreadPoolExecutor(max_workers=4) as pool:
        for identifier, result in pool.map(download_job, packages.items()):
            packages[identifier]["artifact"] = result
    syft = str(Path(args.syft).resolve()) if "/" in args.syft else args.syft
    version = subprocess.run([syft, "version", "-o", "json"], check=True, capture_output=True, text=True).stdout
    subprocess.run([syft, "scan", "dir:" + str(root / "distribution-metadata"),
                    "--override-default-catalogers", "python-installed-package-cataloger,javascript-package-cataloger",
                    "-o", "syft-json=" + str(root / "syft.json"),
                    "-o", "cyclonedx-json=" + str(root / "syft.cdx.json"), "--quiet"], check=True, timeout=180)
    inventory = read_json(root / "syft.json")
    observed = {
        canonical_syft_purl(artifact.get("purl", ""))
        for artifact in inventory.get("artifacts", [])
        if isinstance(artifact.get("purl"), str) and artifact.get("purl")
    }
    for identifier, package in packages.items():
        # Registry version aliases are supported by the saved registry response.
        # An unavailable artifact was never evaluated by Syft.
        if package["artifact"]["status"] == "ok":
            registry_purl = canonical_syft_purl(package["artifact"].get("registry_purl") or identifier)
            package["syft_observed"] = registry_purl in observed
        else:
            package["syft_observed"] = None
    dataset = {"schema_version": 1, "collector_version": VERSION, "collected_at": now(),
               "sample": sample, "projects": projects, "packages": packages, "scorecards": scorecards,
               "syft_version": json.loads(version), "syft_scope": "distribution metadata; dependencies from deps.dev, not inferred from a flat SBOM"}
    write_json(root / "dataset.json", dataset)
    print(f"Saved {len(projects)} graphs, {len(packages)} package versions, {len(scorecards)} repository lookups", flush=True)
    analyze_dataset(dataset, root, 7, 5)


def analyze_dataset(data, output, good, low, max_depth=None):
    packages, cards = data["packages"], data["scorecards"]
    projects = []
    weak_shared = {}
    check_rows = {}
    for graph in data["projects"]:
        identifier = graph["root"]
        graph_status = graph.get("status", "unknown")
        graph_available = graph_status in ("ok", "partial") and bool(graph.get("nodes"))
        root_package = packages.get(identifier, {})
        root_repo = root_package.get("mapping", {}).get("repository")
        root_score = scorecard_value(cards.get(root_repo, {}))
        if not graph_available:
            row = {"root": identifier, "graph_status": graph_status,
                   "dependency_data_status": "unavailable", "repository_score": root_score,
                   "dependencies": None, "direct": None, "transitive": None,
                   "low_scoring_dependencies": None, "osv_matched_dependencies": None,
                   "unknown_scores": None, "unknown_osv": None,
                   "syft_unobserved_dependencies": None,
                   "syft_not_evaluated_dependencies": None, "by_depth": None}
            projects.append(row)
            continue

        descendants = [node for node in graph["nodes"] if node["depth"] is not None and node["depth"] > 0
                       and (max_depth is None or node["depth"] <= max_depth)]
        row = {"root": identifier, "graph_status": graph_status,
               "dependency_data_status": "complete" if graph_status == "ok" else "partial",
               "repository_score": root_score,
               "dependencies": len(descendants), "direct": sum(node["depth"] == 1 for node in descendants),
               "transitive": sum(node["depth"] > 1 for node in descendants), "low_scoring_dependencies": 0,
               "osv_matched_dependencies": 0, "unknown_scores": 0, "unknown_osv": 0,
               "syft_unobserved_dependencies": 0, "syft_not_evaluated_dependencies": 0, "by_depth": {}}
        for node in descendants:
            package = packages[node["purl"]]
            repo = package["mapping"]["repository"]
            score = scorecard_value(cards.get(repo, {}))
            osv = package["osv"]
            weak = score is not None and score < low
            matched = osv["status"] == "ok" and bool(osv["ids"])
            observation = syft_observation(package)
            syft_unobserved = observation is False
            syft_not_evaluated = observation is None
            unknown_score = score is None
            unknown_osv = osv["status"] != "ok"

            depth = str(node["depth"])
            depth_row = row["by_depth"].setdefault(depth, {
                "dependencies": 0,
                "low_scoring_dependencies": 0,
                "osv_matched_dependencies": 0,
                "unknown_scores": 0,
                "unknown_osv": 0,
                "syft_unobserved_dependencies": 0,
                "syft_not_evaluated_dependencies": 0,
            })
            depth_row["dependencies"] += 1
            depth_row["low_scoring_dependencies"] += weak
            depth_row["osv_matched_dependencies"] += matched
            depth_row["unknown_scores"] += unknown_score
            depth_row["unknown_osv"] += unknown_osv
            depth_row["syft_unobserved_dependencies"] += syft_unobserved
            depth_row["syft_not_evaluated_dependencies"] += syft_not_evaluated

            row["low_scoring_dependencies"] += weak
            row["osv_matched_dependencies"] += matched
            row["unknown_scores"] += unknown_score
            row["unknown_osv"] += unknown_osv
            row["syft_unobserved_dependencies"] += syft_unobserved
            row["syft_not_evaluated_dependencies"] += syft_not_evaluated
            if weak or matched:
                item = weak_shared.setdefault(node["purl"], {"purl": node["purl"], "roots": [], "score": score,
                                                           "osv_ids": osv["ids"]})
                item["roots"].append(identifier)
        row["by_depth"] = dict(sorted(row["by_depth"].items(), key=lambda item: int(item[0])))
        projects.append(row)

        # Count distinct repositories per root ecosystem, not package versions or repeated graph visits.
        ecosystem = root_package.get("key", {}).get("system", "unknown")
        eligible_nodes = [
            node for node in graph["nodes"]
            if node["depth"] is not None
            and (max_depth is None or node["depth"] <= max_depth)
        ]
        repos = {
            packages[node["purl"]]["mapping"]["repository"]
            for node in eligible_nodes
            if node["purl"] in packages
        }
        for repo in repos - {None}:
            if (ecosystem, repo) in check_rows:
                continue
            response = cards.get(repo, {})
            checks = response.get("data", {}).get("checks", []) if response.get("status") == "ok" else []
            check_rows[ecosystem, repo] = checks
    checks_by_ecosystem = {}
    for (ecosystem, repo), checks in check_rows.items():
        for check in checks:
            score = check.get("score")
            if type(score) is not int or score < 0 or score > 10:
                continue
            group = checks_by_ecosystem.setdefault(ecosystem, {}).setdefault(check["name"], {"assessed_repositories": 0, "zero_scores": 0, "below_ten": 0})
            group["assessed_repositories"] += 1
            group["zero_scores"] += score == 0
            group["below_ten"] += score < 10
    sensitivity = []
    unavailable_roots = sum(p["dependencies"] is None for p in projects)
    for high in sorted({6, 7, 8, good}):
        for cutoff in sorted({3, 5, low}):
            eligible = [p for p in projects if p["repository_score"] is not None and p["repository_score"] >= high
                        and p["graph_status"] == "ok" and p["dependencies"] is not None]
            exposed = 0
            for project in eligible:
                graph = next(g for g in data["projects"] if g["root"] == project["root"])
                for node in graph["nodes"]:
                    if node["depth"] is None or node["depth"] == 0 or (max_depth is not None and node["depth"] > max_depth):
                        continue
                    package = packages[node["purl"]]
                    score = scorecard_value(cards.get(package["mapping"]["repository"], {}))
                    if (score is not None and score < cutoff) or (package["osv"]["status"] == "ok" and package["osv"]["ids"]):
                        exposed += 1
                        break
            sensitivity.append({"good_at_least": high, "low_below": cutoff, "eligible_roots": len(eligible), "roots_with_observed_signal": exposed,
                                "eligible_roots_with_unknown_dependency_scores": sum(p["unknown_scores"] > 0 for p in eligible),
                                "eligible_roots_with_unknown_osv_results": sum(p["unknown_osv"] > 0 for p in eligible),
                                "unavailable_graph_roots": unavailable_roots})
    result = {"collected_at": data["collected_at"], "thresholds": {"good_at_least": good, "low_below": low}, "max_depth": max_depth,
              "projects": projects, "checks_by_root_ecosystem": checks_by_ecosystem,
              "shared_observed_signals": sorted((p for p in weak_shared.values() if len(p["roots"]) > 1), key=lambda p: (-len(p["roots"]), p["purl"])),
              "threshold_sensitivity": sensitivity,
              "coverage": {"projects": len(projects),
                           "graph_status": dict(Counter(p["graph_status"] for p in projects)),
                           "unavailable_dependency_graphs": unavailable_roots,
                           "package_versions": len(packages), "mapping_status": dict(Counter(p["mapping"]["status"] for p in packages.values())),
                           "artifact_status": dict(Counter(p["artifact"]["status"] for p in packages.values())),
                           "syft_observed": sum(syft_observation(p) is True for p in packages.values()),
                           "syft_unobserved": sum(syft_observation(p) is False for p in packages.values()),
                           "syft_not_evaluated": sum(syft_observation(p) is None for p in packages.values())}}
    write_json(Path(output) / "analysis.json", sort_analysis_keys(result), sort_keys=False)
    lines = ["Inherited supply chain risk — integration pilot", "", f"Collected: {data['collected_at']}",
             "Convenience sample; no ecosystem prevalence or maintainer ranking is estimated.",
             "Root and dependency scores are current repository practices, not release-time scores.",
             "OSV matches are public advisory matches, not evidence of exploitability.", "",
             "Root | Graph status | Repo score | Dependencies (direct/transitive) | Low scores | OSV matches | Unknown scores/OSV"]
    for row in projects:
        if row["dependencies"] is None:
            lines.append(f"{row['root']} | {row['graph_status']} | {row['repository_score']} | "
                         f"unknown | unknown | unknown | unknown/unknown")
        else:
            lines.append(f"{row['root']} | {row['graph_status']} | {row['repository_score']} | "
                         f"{row['dependencies']} ({row['direct']}/{row['transitive']}) | "
                         f"{row['low_scoring_dependencies']} | {row['osv_matched_dependencies']} | {row['unknown_scores']}/{row['unknown_osv']}")
    lines += ["", "Coverage: " + json.dumps(result["coverage"], sort_keys=True), "",
              "A missing score or unavailable dependency graph is unknown, never zero. OSV errors and truncated responses are unknown, never clean.",
              "Dependency depth is the shortest path in the observed deps.dev graph; build/dev/platform coverage is not assumed.",
              "The Syft inventory is an independent scan of published distribution metadata, not a complete runtime SBOM.",
              "See analysis.json for check denominators, shared package versions and threshold sensitivity."]
    (Path(output) / "report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collector = commands.add_parser("collect")
    collector.add_argument("--sample", default=str(Path(__file__).with_name("sample.json")))
    collector.add_argument("--output", required=True)
    collector.add_argument("--syft", default="syft")
    analyzer = commands.add_parser("analyze")
    analyzer.add_argument("--run", required=True)
    analyzer.add_argument("--good", type=float, default=7)
    analyzer.add_argument("--low", type=float, default=5)
    analyzer.add_argument("--max-depth", type=int, help="Shortest observed distance from root; omit for all returned depths")
    exporter = commands.add_parser("export")
    exporter.add_argument("--run", required=True)
    exporter.add_argument("--output", required=True)
    args = parser.parse_args()
    if args.command == "collect":
        collect(args)
    elif args.command == "analyze":
        if not 0 <= args.good <= 10 or not 0 <= args.low <= 10:
            parser.error("Thresholds must lie between 0 and 10")
        if args.max_depth is not None and args.max_depth < 1:
            parser.error("--max-depth must be positive")
        root = Path(args.run)
        analyze_dataset(read_json(root / "dataset.json"), root, args.good, args.low, args.max_depth)
    else:
        data = read_json(Path(args.run) / "dataset.json")
        # A portable, analysis-replayable dataset. Full HTTP bytes and archives
        # remain local; their URLs, hashes and collection times remain included.
        for package in data["packages"].values():
            package["metadata"].pop("data", None)
            # The batch request is already recoverable from all dataset pURLs.
            # Do not repeat the same list of 80 queries in all 80 package rows.
            package["osv"]["evidence"].pop("request", None)
        for card in data["scorecards"].values():
            if card["status"] == "ok" and isinstance(card["data"], dict):
                card["data"] = {k: v for k, v in card["data"].items() if k in ("date", "repo", "scorecard", "score", "checks")}
                card["data"]["checks"] = [{"name": c["name"], "score": c["score"]} for c in card["data"].get("checks", [])]
        output = Path(args.output)
        output.mkdir(parents=True, exist_ok=True)
        # One line per package/repository record keeps the public data diff readable.
        lines = []
        for name, value in sorted(data.items()):
            if name in ("packages", "scorecards"):
                records = ["    " + json.dumps(k) + ": " + json.dumps(v, sort_keys=True) for k, v in sorted(value.items())]
                lines.append("  " + json.dumps(name) + ": {\n" + ",\n".join(records) + "\n  }")
            else:
                lines.append("  " + json.dumps(name) + ": " + json.dumps(value, sort_keys=True))
        (output / "dataset.json").write_text("{\n" + ",\n".join(lines) + "\n}\n", encoding="utf-8", newline="\n")
        analyze_dataset(data, output, 7, 5)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"pilot: {error}", file=sys.stderr)
        sys.exit(1)
