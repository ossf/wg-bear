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
            data = data_path.read_bytes()
            if digest(data) != meta["sha256"]:
                raise ValueError(f"Cached response checksum mismatch: {data_path}")
            return data, meta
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


def osv_query(key):
    """Build an OSV batch query item using original registry name and ecosystem."""
    return {
        "package": {"name": key["name"], "ecosystem": SYSTEMS[key["system"]][1]},
        "version": key["version"],
    }


def normalize_graph(data, root):
    """Validate indices and compute shortest observed distance, including cyclic graphs."""
    if not isinstance(data, dict):
        raise ValueError("Dependency response must be a JSON object")
    nodes = data.get("nodes", [])
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("Dependency response has no nodes")
    for node in nodes:
        if not isinstance(node, dict) or not isinstance(node.get("versionKey"), dict):
            raise ValueError("Malformed dependency node")
        vkey = node["versionKey"]
        if (
            vkey.get("system") not in SYSTEMS
            or not isinstance(vkey.get("name"), str)
            or not vkey["name"]
            or not isinstance(vkey.get("version"), str)
            or not vkey["version"]
        ):
            raise ValueError("Malformed dependency node versionKey")
    self_nodes = [i for i, node in enumerate(nodes) if node.get("relation") == "SELF"]
    if len(self_nodes) != 1 or purl(nodes[self_nodes[0]]["versionKey"]) != purl(root):
        raise ValueError("Dependency response SELF node does not match the requested version")
    identifiers = [purl(node["versionKey"]) for node in nodes]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("Duplicate package-version nodes in dependency graph")
    edges_raw = data.get("edges", [])
    if not isinstance(edges_raw, list):
        raise ValueError("Malformed dependency edges")
    adjacency = [[] for _ in nodes]
    edges = []
    for edge in edges_raw:
        if not isinstance(edge, dict):
            raise ValueError("Malformed dependency edge")
        a, b = edge.get("fromNode"), edge.get("toNode")
        if any(type(i) is not int or i < 0 or i >= len(nodes) for i in (a, b)):
            raise ValueError("Dependency edge references an invalid node index")
        adjacency[a].append(b)
        req = edge.get("requirement", "")
        edges.append({"from": identifiers[a], "to": identifiers[b], "requirement": req if isinstance(req, str) else ""})
    depths, queue = {self_nodes[0]: 0}, deque([self_nodes[0]])
    while queue:
        index = queue.popleft()
        for child in adjacency[index]:
            if child not in depths:
                depths[child] = depths[index] + 1
                queue.append(child)
    errors = [str(data["error"])] if data.get("error") else []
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
    if not isinstance(response, dict) or response.get("status") != "ok" or not isinstance(response.get("data"), dict):
        return None
    value = response["data"].get("score")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 10:
        return None
    return value


def syft_observation(package):
    """Return True/False only when an artifact was available for Syft to scan."""
    if not isinstance(package, dict):
        return None
    artifact = package.get("artifact")
    if not isinstance(artifact, dict) or artifact.get("status") != "ok":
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


def _build_osv_query(identifier, package_keys=None, page_token=None):
    """Build an OSV batch query using osv_query(key) when available, else pURL fallback."""
    if package_keys is not None:
        query = osv_query(package_keys[identifier])
    else:
        query = {"package": {"purl": identifier}}
    if page_token is not None:
        query = {**query, "page_token": page_token}
    return query


def parse_osv_entry(result):
    """Parse a single OSV batch entry into (ok, advisory_ids, next_page_token)."""
    if not isinstance(result, dict):
        return False, None, None
    if "error" in result and result["error"] is not None:
        return False, None, None
    token = result.get("next_page_token")
    if token is not None and (not isinstance(token, str) or (token != "" and not token.strip())):
        return False, None, None
    vulns = result.get("vulns", [])
    if "vulns" in result and (
        not isinstance(vulns, list)
        or any(
            not isinstance(v, dict)
            or not isinstance(v.get("id"), str)
            or not v["id"].strip()
            for v in vulns
        )
    ):
        return False, None, None
    return True, sorted({v["id"] for v in vulns}), token or None


def _osv_batch_results(response, expected):
    """Validate an OSV batch response envelope and return its ordered results list."""
    if not isinstance(response, dict) or response.get("status") != "ok" or not isinstance(response.get("data"), dict):
        return None
    results = response["data"].get("results")
    if not isinstance(results, list) or len(results) != expected:
        return None
    return results


def valid_osv_entry(result):
    """Return True if a single OSV batch result entry is complete and well-formed."""
    ok, _, token = parse_osv_entry(result)
    return ok and token is None


def osv_batch_entries(response, expected):
    """Validate an OSV batch response per entry, preserving valid items when length matches."""
    results = _osv_batch_results(response, expected)
    if results is None:
        return None
    return [result if valid_osv_entry(result) else None for result in results]


def valid_osv_results(response, expected):
    entries = osv_batch_entries(response, expected)
    if entries is None or any(entry is None for entry in entries):
        return None
    return entries


def _partial_osv_record(seen_ids, evidence, page_evidence, advisory_evidence=None):
    """Build an incomplete or unknown OSV record without overwriting primary evidence."""
    if seen_ids:
        return {
            "status": "incomplete",
            "ids": sorted(seen_ids),
            "evidence": evidence,
            "page_evidence": page_evidence,
            "advisory_evidence": advisory_evidence if advisory_evidence is not None else {},
        }
    return {
        "status": "unknown",
        "ids": None,
        "evidence": evidence,
        "page_evidence": page_evidence,
        "advisory_evidence": {},
    }


def fetch_osv_batches(http, identifiers, *, package_keys=None, batch_size=100, max_pages=20):
    """Query OSV /v1/querybatch with per-entry isolation and bounded per-query pagination."""
    out = {}
    url = "https://api.osv.dev/v1/querybatch"
    for offset in range(0, len(identifiers), batch_size):
        batch = identifiers[offset:offset + batch_size]
        response = http.json(
            url,
            {"queries": [_build_osv_query(identifier, package_keys) for identifier in batch]},
        )
        results = _osv_batch_results(response, len(batch))
        if results is None:
            for identifier in batch:
                out[identifier] = {"status": "unknown", "ids": None, "evidence": dict(response["evidence"])}
            continue

        pending = []
        seen_ids = {}
        seen_tokens = {}
        pages = {}
        page_evidences = {}
        last_ok_evidence = {}
        advisory_evidences = {}
        page1_ev = dict(response["evidence"])
        for identifier, entry in zip(batch, results):
            ok, entry_ids, token = parse_osv_entry(entry)
            if not ok:
                out[identifier] = {"status": "unknown", "ids": None, "evidence": dict(page1_ev)}
            elif token:
                seen_ids[identifier] = set(entry_ids)
                seen_tokens[identifier] = {token}
                pages[identifier] = 1
                page_evidences[identifier] = [dict(page1_ev)]
                last_ok_evidence[identifier] = dict(page1_ev)
                advisory_evidences[identifier] = {
                    advisory_id: dict(page1_ev) for advisory_id in entry_ids
                }
                pending.append((identifier, token))
            else:
                out[identifier] = {"status": "ok", "ids": entry_ids, "evidence": dict(page1_ev)}

        while pending:
            next_pending = []
            for p_offset in range(0, len(pending), batch_size):
                chunk = pending[p_offset:p_offset + batch_size]
                active = []
                for identifier, token in chunk:
                    if pages[identifier] >= max_pages:
                        out[identifier] = _partial_osv_record(
                            seen_ids[identifier],
                            last_ok_evidence[identifier],
                            page_evidences[identifier],
                            advisory_evidences[identifier],
                        )
                    else:
                        active.append((identifier, token))
                if not active:
                    continue
                next_resp = http.json(
                    url,
                    {
                        "queries": [
                            _build_osv_query(identifier, package_keys, page_token=token)
                            for identifier, token in active
                        ]
                    },
                )
                next_results = _osv_batch_results(next_resp, len(active))
                if next_results is None:
                    for identifier, _ in active:
                        out[identifier] = _partial_osv_record(
                            seen_ids[identifier],
                            last_ok_evidence[identifier],
                            page_evidences[identifier] + [dict(next_resp["evidence"])],
                            advisory_evidences[identifier],
                        )
                    continue
                for (identifier, _), entry in zip(active, next_results):
                    pages[identifier] += 1
                    page_ev = dict(next_resp["evidence"])
                    page_evidences[identifier].append(page_ev)
                    ok, entry_ids, next_token = parse_osv_entry(entry)
                    if not ok:
                        out[identifier] = _partial_osv_record(
                            seen_ids[identifier],
                            last_ok_evidence[identifier],
                            page_evidences[identifier],
                            advisory_evidences[identifier],
                        )
                        continue
                    last_ok_evidence[identifier] = dict(page_ev)
                    seen_ids[identifier].update(entry_ids)
                    for advisory_id in entry_ids:
                        advisory_evidences[identifier].setdefault(advisory_id, dict(page_ev))
                    if not next_token:
                        out[identifier] = {
                            "status": "ok",
                            "ids": sorted(seen_ids[identifier]),
                            "evidence": last_ok_evidence[identifier],
                            "page_evidence": page_evidences[identifier],
                            "advisory_evidence": advisory_evidences[identifier],
                        }
                    elif next_token in seen_tokens[identifier] or pages[identifier] >= max_pages:
                        out[identifier] = _partial_osv_record(
                            seen_ids[identifier],
                            last_ok_evidence[identifier],
                            page_evidences[identifier],
                            advisory_evidences[identifier],
                        )
                    else:
                        seen_tokens[identifier].add(next_token)
                        next_pending.append((identifier, next_token))
            pending = next_pending
    return out


def scorecard_checks(response):
    """Return well-formed Scorecard check entries from an ok response, or an empty list."""
    if not isinstance(response, dict) or response.get("status") != "ok":
        return []
    data = response.get("data")
    if not isinstance(data, dict):
        return []
    checks = data.get("checks")
    if not isinstance(checks, list):
        return []
    return [
        check for check in checks
        if isinstance(check, dict) and isinstance(check.get("name"), str)
    ]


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


def validate_sample(sample):
    """Validate structure and required versionKey fields of an imported sample JSON object."""
    if not isinstance(sample, dict):
        raise ValueError("Sample file must be a JSON object")
    projects = sample.get("projects")
    if not isinstance(projects, list):
        raise ValueError("Sample file 'projects' must be a JSON array")
    for project in projects:
        if not isinstance(project, dict):
            raise ValueError("Sample project entry must be a JSON object")
        if (
            project.get("system") not in SYSTEMS
            or not isinstance(project.get("name"), str)
            or not project["name"].strip()
            or not isinstance(project.get("version"), str)
            or not project["version"].strip()
        ):
            raise ValueError("Sample project entry requires valid system, name, and version")
    return sample


def validate_syft_inventory(inventory):
    """Validate Syft JSON inventory structure before extracting observed pURLs."""
    if not isinstance(inventory, dict):
        raise ValueError("Syft inventory must be a JSON object")
    artifacts = inventory.get("artifacts", [])
    if not isinstance(artifacts, list) or any(not isinstance(item, dict) for item in artifacts):
        raise ValueError("Syft inventory 'artifacts' must be a JSON array of objects")
    return {
        canonical_syft_purl(artifact.get("purl", ""))
        for artifact in artifacts
        if isinstance(artifact.get("purl"), str) and artifact.get("purl")
    }


def collect(args):
    root = Path(args.output).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root / "dataset.json").exists():
        raise ValueError("Run already collected; use analyze for replay or choose a new output directory")
    http = HTTP(root / "raw")
    sample = validate_sample(read_json(args.sample))
    projects, keys = [], {}
    seen_collection_keys = set()
    for project in sample["projects"]:
        root_purl = purl(project)
        collection_key = (dependency_url(project), root_purl)
        if collection_key in seen_collection_keys:
            continue
        seen_collection_keys.add(collection_key)
        print(f"Collecting graph: {root_purl}", flush=True)
        response = http.json(dependency_url(project) + ":dependencies")
        if response["status"] != "ok":
            projects.append({"root": purl(project), "status": response["status"], "nodes": [], "edges": [],
                             "errors": ["Dependency graph unavailable"], "evidence": response["evidence"]})
            continue
        try:
            graph = normalize_graph(response["data"], project)
        except ValueError as exc:
            projects.append({"root": purl(project), "status": "invalid", "nodes": [], "edges": [],
                             "errors": [str(exc)], "evidence": response["evidence"]})
            continue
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
    package_keys = {identifier: packages[identifier]["key"] for identifier in identifiers}
    osv_results = fetch_osv_batches(http, identifiers, package_keys=package_keys)
    for identifier in identifiers:
        packages[identifier]["osv"] = osv_results[identifier]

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
    (root / "distribution-metadata").mkdir(parents=True, exist_ok=True)
    syft = str(Path(args.syft).resolve()) if "/" in args.syft else args.syft
    version = subprocess.run([syft, "version", "-o", "json"], check=True, capture_output=True, text=True).stdout
    subprocess.run([syft, "scan", "dir:" + str(root / "distribution-metadata"),
                    "--override-default-catalogers", "python-installed-package-cataloger,javascript-package-cataloger",
                    "-o", "syft-json=" + str(root / "syft.json"),
                    "-o", "cyclonedx-json=" + str(root / "syft.cdx.json"), "--quiet"], check=True, timeout=180)
    inventory = read_json(root / "syft.json")
    observed = validate_syft_inventory(inventory)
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


def graph_signature(graph):
    """Compute a deterministic canonical signature for comparing duplicate root records."""
    nodes = tuple(sorted(
        [
            (
                canonical_syft_purl(n["purl"]) if isinstance(n.get("purl"), str) else None,
                n.get("depth") if type(n.get("depth")) is int else None,
            )
            for n in (graph.get("nodes") or [])
            if isinstance(n, dict)
        ],
        key=lambda item: (item[0] is None, item[0] or "", item[1] is None, item[1] or 0),
    ))
    edges = tuple(sorted(
        [
            (
                canonical_syft_purl(e["from"]) if isinstance(e.get("from"), str) else None,
                canonical_syft_purl(e["to"]) if isinstance(e.get("to"), str) else None,
                e.get("requirement") if isinstance(e.get("requirement"), str) else "",
            )
            for e in (graph.get("edges") or [])
            if isinstance(e, dict)
        ],
        key=lambda item: (item[0] is None, item[0] or "", item[1] is None, item[1] or "", item[2]),
    ))
    errors = tuple(sorted(str(err) for err in (graph.get("errors") or [])))
    return graph.get("status", "unknown"), nodes, edges, errors


def deduplicate_project_graphs(raw_projects):
    """Return one deterministic record per canonical root; mark conflicting duplicates explicitly."""
    if not isinstance(raw_projects, list):
        raise ValueError("Dataset 'projects' must be a JSON array")
    by_root = {}
    signatures = {}
    conflicted = set()
    unique = []
    invalid_records = []
    for graph in raw_projects:
        if not isinstance(graph, dict):
            invalid_records.append({
                "root": None,
                "status": "invalid",
                "nodes": [],
                "edges": [],
                "errors": ["Malformed project graph record"],
            })
            continue
        raw_root = graph.get("root")
        if not isinstance(raw_root, str) or not raw_root.strip():
            invalid_records.append(graph)
            continue
        canonical_root = canonical_syft_purl(raw_root)
        sig = graph_signature(graph)
        if canonical_root not in by_root:
            normalized = graph if graph.get("root") == canonical_root else {**graph, "root": canonical_root}
            by_root[canonical_root] = normalized
            signatures[canonical_root] = sig
        elif signatures[canonical_root] != sig:
            conflicted.add(canonical_root)
    for canonical_root, graph in by_root.items():
        if canonical_root in conflicted:
            unique.append({
                "root": canonical_root,
                "status": "conflicting",
                "nodes": [],
                "edges": [],
                "errors": ["Conflicting duplicate project records for root"],
            })
        else:
            unique.append(graph)
    return unique + invalid_records


def valid_osv_record(osv):
    """Return True when an OSV record has status ok/incomplete and well-formed advisory IDs."""
    if not isinstance(osv, dict):
        return False
    if osv.get("status") not in ("ok", "incomplete"):
        return False
    ids = osv.get("ids")
    if not isinstance(ids, list):
        return False
    return all(isinstance(advisory, str) and bool(advisory.strip()) for advisory in ids)


def has_osv_matches(osv):
    """Return True when an OSV record carries confirmed advisory IDs, including incomplete pagination."""
    return (
        isinstance(osv, dict)
        and osv.get("status") in ("ok", "incomplete")
        and isinstance(osv.get("ids"), list)
        and any(isinstance(advisory, str) and bool(advisory.strip()) for advisory in osv["ids"])
    )


def validate_dataset(data):
    """Validate required top-level dataset schema before analysis or export."""
    if not isinstance(data, dict):
        raise ValueError("Dataset must be a JSON object")
    if not isinstance(data.get("projects"), list):
        raise ValueError("Dataset 'projects' must be a JSON array")
    if not isinstance(data.get("packages"), dict):
        raise ValueError("Dataset 'packages' must be a JSON object")
    if not isinstance(data.get("scorecards"), dict):
        raise ValueError("Dataset 'scorecards' must be a JSON object")
    return data


def _validate_analysis_graph(graph):
    """Validate imported graph nodes, depths, edges, and unique pURLs; return (ok, errors)."""
    nodes = graph.get("nodes")
    if not isinstance(nodes, list):
        return False, ["Malformed dependency graph nodes"]
    seen_purls = set()
    for node in nodes:
        if not isinstance(node, dict):
            return False, ["Malformed dependency graph node"]
        node_purl = node.get("purl")
        if not isinstance(node_purl, str) or not node_purl.strip():
            return False, ["Dependency graph node is missing a valid pURL"]
        if "depth" not in node:
            return False, ["Dependency graph node is missing depth"]
        depth = node["depth"]
        if depth is not None and (type(depth) is not int or depth < 0):
            return False, ["Dependency graph node depth must be None or a non-negative integer"]
        canon = canonical_syft_purl(node_purl)
        if canon in seen_purls:
            return False, ["Duplicate package-version nodes in dependency graph"]
        seen_purls.add(canon)
    if "edges" in graph:
        edges = graph["edges"]
        if not isinstance(edges, list) or any(
            not isinstance(edge, dict)
            or not isinstance(edge.get("from"), str)
            or not edge["from"].strip()
            or not isinstance(edge.get("to"), str)
            or not edge["to"].strip()
            for edge in edges
        ):
            return False, ["Malformed dependency graph edges"]
    return True, []


def _resolve_package(packages, by_canonical, identifier):
    """Look up a package record cleanly by exact or unique canonical pURL, else return empty dict."""
    pkg = packages.get(identifier)
    if pkg is None and isinstance(identifier, str):
        pkg = by_canonical.get(canonical_syft_purl(identifier))
    return pkg if isinstance(pkg, dict) else {}


def analyze_dataset(data, output, good, low, max_depth=None):
    validate_dataset(data)
    packages, cards = data["packages"], data["scorecards"]
    canonical_counts = Counter(
        canonical_syft_purl(pkg_id) for pkg_id in packages if isinstance(pkg_id, str)
    )
    by_canonical = {
        canonical_syft_purl(pkg_id): pkg
        for pkg_id, pkg in packages.items()
        if isinstance(pkg_id, str) and canonical_counts[canonical_syft_purl(pkg_id)] == 1
    }
    unique_projects = deduplicate_project_graphs(data["projects"])
    projects = []
    weak_shared = {}
    check_rows = {}
    usable_graphs = {}
    for graph in unique_projects:
        raw_identifier = graph.get("root")
        has_valid_root = isinstance(raw_identifier, str) and bool(raw_identifier.strip())
        identifier = raw_identifier if has_valid_root else None
        graph_status = graph.get("status") if isinstance(graph.get("status"), str) else "unknown"
        nodes = graph.get("nodes")
        graph_errors = list(graph["errors"]) if isinstance(graph.get("errors"), list) else []
        if not has_valid_root:
            graph_status = "invalid"
            graph_available = False
            if not graph_errors:
                graph_errors = ["Missing or invalid project root"]
        elif graph_status in ("ok", "partial"):
            if isinstance(nodes, list) and not nodes:
                graph_available = False
            else:
                valid_graph, validation_errors = _validate_analysis_graph(graph)
                graph_available = valid_graph
                if not valid_graph:
                    graph_status = "invalid"
                    graph_errors = validation_errors
        else:
            graph_available = False

        root_package = _resolve_package(packages, by_canonical, identifier) if isinstance(identifier, str) else {}
        root_mapping = root_package.get("mapping") if isinstance(root_package.get("mapping"), dict) else {}
        root_repo = root_mapping.get("repository") if isinstance(root_mapping.get("repository"), str) else None
        root_score = scorecard_value(cards.get(root_repo))
        if not graph_available:
            row = {"root": identifier, "graph_status": graph_status,
                   "dependency_data_status": "unavailable", "repository_score": root_score,
                   "dependencies": None, "direct": None, "transitive": None,
                   "low_scoring_dependencies": None, "osv_matched_dependencies": None,
                   "unknown_scores": None, "unknown_osv": None,
                   "syft_unobserved_dependencies": None,
                   "syft_not_evaluated_dependencies": None, "by_depth": None}
            if graph_status in ("conflicting", "invalid") and graph_errors:
                row["errors"] = graph_errors
            projects.append(row)
            continue

        usable_graphs[identifier] = graph
        descendants = [node for node in nodes if node["depth"] is not None and node["depth"] > 0
                       and (max_depth is None or node["depth"] <= max_depth)]
        row = {"root": identifier, "graph_status": graph_status,
               "dependency_data_status": "complete" if graph_status == "ok" else "partial",
               "repository_score": root_score,
               "dependencies": len(descendants), "direct": sum(node["depth"] == 1 for node in descendants),
               "transitive": sum(node["depth"] > 1 for node in descendants), "low_scoring_dependencies": 0,
               "osv_matched_dependencies": 0, "unknown_scores": 0, "unknown_osv": 0,
               "syft_unobserved_dependencies": 0, "syft_not_evaluated_dependencies": 0, "by_depth": {}}
        for node in descendants:
            package = _resolve_package(packages, by_canonical, node["purl"])
            mapping = package.get("mapping") if isinstance(package.get("mapping"), dict) else {}
            repo = mapping.get("repository") if isinstance(mapping.get("repository"), str) else None
            score = scorecard_value(cards.get(repo))
            osv = package.get("osv")
            osv_valid = valid_osv_record(osv)
            weak = score is not None and score < low
            matched = osv_valid and bool(osv["ids"])
            observation = syft_observation(package)
            syft_unobserved = observation is False
            syft_not_evaluated = observation is None
            unknown_score = score is None
            unknown_osv = not osv_valid or osv["status"] != "ok"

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
                canonical_node_purl = canonical_syft_purl(node["purl"])
                osv_ids = osv["ids"] if osv_valid else None
                item = weak_shared.setdefault(canonical_node_purl, {"purl": canonical_node_purl, "roots": [], "score": score,
                                                           "osv_ids": osv_ids})
                if identifier not in item["roots"]:
                    item["roots"].append(identifier)
        row["by_depth"] = dict(sorted(row["by_depth"].items(), key=lambda item: int(item[0])))
        projects.append(row)

        # Count distinct repositories per root ecosystem, not package versions or repeated graph visits.
        root_key = root_package.get("key") if isinstance(root_package.get("key"), dict) else {}
        ecosystem = root_key.get("system") if isinstance(root_key.get("system"), str) and root_key.get("system") else "unknown"
        eligible_nodes = [
            node for node in nodes
            if node["depth"] is not None
            and (max_depth is None or node["depth"] <= max_depth)
        ]
        repos = set()
        for node in eligible_nodes:
            node_pkg = _resolve_package(packages, by_canonical, node["purl"])
            node_map = node_pkg.get("mapping") if isinstance(node_pkg.get("mapping"), dict) else {}
            node_repo = node_map.get("repository")
            if isinstance(node_repo, str) and node_repo:
                repos.add(node_repo)
        for repo in repos:
            if (ecosystem, repo) in check_rows:
                continue
            check_rows[ecosystem, repo] = scorecard_checks(cards.get(repo))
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
    partial_roots = sum(p["dependency_data_status"] == "partial" for p in projects)
    for high in sorted({6, 7, 8, good}):
        for cutoff in sorted({3, 5, low}):
            eligible = [p for p in projects if p["repository_score"] is not None and p["repository_score"] >= high
                        and p["graph_status"] == "ok" and p["dependencies"] is not None]
            exposed = 0
            for project in eligible:
                graph = usable_graphs[project["root"]]
                for node in graph["nodes"]:
                    if node["depth"] is None or node["depth"] == 0 or (max_depth is not None and node["depth"] > max_depth):
                        continue
                    package = _resolve_package(packages, by_canonical, node["purl"])
                    pkg_mapping = package.get("mapping") if isinstance(package.get("mapping"), dict) else {}
                    pkg_repo = pkg_mapping.get("repository") if isinstance(pkg_mapping.get("repository"), str) else None
                    score = scorecard_value(cards.get(pkg_repo))
                    osv = package.get("osv")
                    if (score is not None and score < cutoff) or (valid_osv_record(osv) and bool(osv["ids"])):
                        exposed += 1
                        break
            sensitivity.append({"good_at_least": high, "low_below": cutoff, "eligible_roots": len(eligible), "roots_with_observed_signal": exposed,
                                "eligible_roots_with_unknown_dependency_scores": sum(p["unknown_scores"] > 0 for p in eligible),
                                "eligible_roots_with_unknown_osv_results": sum(p["unknown_osv"] > 0 for p in eligible),
                                "partial_graph_roots": partial_roots,
                                "unavailable_graph_roots": unavailable_roots})
    shared_signals = sorted(
        ({**item, "roots": sorted(item["roots"])} for item in weak_shared.values() if len(item["roots"]) > 1),
        key=lambda item: (-len(item["roots"]), item["purl"]),
    )
    mapping_statuses = Counter(
        p["mapping"]["status"]
        if isinstance(p, dict) and isinstance(p.get("mapping"), dict) and isinstance(p["mapping"].get("status"), str)
        else "unknown"
        for p in packages.values()
    )
    artifact_statuses = Counter(
        p["artifact"]["status"]
        if isinstance(p, dict) and isinstance(p.get("artifact"), dict) and isinstance(p["artifact"].get("status"), str)
        else "unknown"
        for p in packages.values()
    )
    collected_at = data.get("collected_at")
    result = {"collected_at": collected_at, "thresholds": {"good_at_least": good, "low_below": low}, "max_depth": max_depth,
              "projects": projects, "checks_by_root_ecosystem": checks_by_ecosystem,
              "shared_observed_signals": shared_signals,
              "threshold_sensitivity": sensitivity,
              "coverage": {"projects": len(projects),
                           "graph_status": dict(Counter(p["graph_status"] for p in projects)),
                           "unavailable_dependency_graphs": unavailable_roots,
                           "package_versions": len(packages), "mapping_status": dict(mapping_statuses),
                           "artifact_status": dict(artifact_statuses),
                           "syft_observed": sum(syft_observation(p) is True for p in packages.values()),
                           "syft_unobserved": sum(syft_observation(p) is False for p in packages.values()),
                           "syft_not_evaluated": sum(syft_observation(p) is None for p in packages.values())}}
    write_json(Path(output) / "analysis.json", sort_analysis_keys(result), sort_keys=False)
    lines = ["Inherited supply chain risk — integration pilot", "", f"Collected: {collected_at}",
             "Convenience sample; no ecosystem prevalence or maintainer ranking is estimated.",
             "Root and dependency scores are current repository practices, not release-time scores.",
             "OSV matches are public advisory matches, not evidence of exploitability.", "",
             "Root | Graph status | Repo score | Dependencies (direct/transitive) | Low scores | OSV matches | Unknown scores/OSV"]
    for row in projects:
        root_label = row["root"] if row["root"] is not None else "unknown"
        if row["dependencies"] is None:
            lines.append(f"{root_label} | {row['graph_status']} | {row['repository_score']} | "
                         f"unknown | unknown | unknown | unknown/unknown")
        else:
            lines.append(f"{root_label} | {row['graph_status']} | {row['repository_score']} | "
                         f"{row['dependencies']} ({row['direct']}/{row['transitive']}) | "
                         f"{row['low_scoring_dependencies']} | {row['osv_matched_dependencies']} | {row['unknown_scores']}/{row['unknown_osv']}")
    lines += ["", "Coverage: " + json.dumps(result["coverage"], sort_keys=True), "",
              "A missing score or unavailable dependency graph is unknown, never zero. OSV errors and truncated responses are unknown, never clean.",
              "Dependency depth is the shortest path in the observed deps.dev graph; build/dev/platform coverage is not assumed.",
              "The Syft inventory is an independent scan of published distribution metadata, not a complete runtime SBOM.",
              "See analysis.json for check denominators, shared package versions and threshold sensitivity."]
    if any(row["graph_status"] == "conflicting" for row in projects):
        lines.append("Conflicting duplicate root records are excluded from eligible metrics and marked conflicting/unknown.")
    if any(row["graph_status"] == "invalid" for row in projects):
        lines.append("Malformed project graph records are excluded from eligible metrics and marked invalid/unknown.")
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
        data = validate_dataset(read_json(Path(args.run) / "dataset.json"))
        # A portable, analysis-replayable dataset. Full HTTP bytes and archives
        # remain local; their URLs, hashes and collection times remain included.
        for pkg_id, package in data["packages"].items():
            if not isinstance(package, dict):
                raise ValueError(f"Dataset package entry must be a JSON object: {pkg_id}")
            if isinstance(package.get("metadata"), dict):
                package["metadata"].pop("data", None)
            # The batch request is already recoverable from all dataset pURLs.
            # Do not repeat the same list of 80 queries in all 80 package rows.
            osv = package.get("osv")
            if isinstance(osv, dict):
                if isinstance(osv.get("evidence"), dict):
                    osv["evidence"].pop("request", None)
                if isinstance(osv.get("page_evidence"), list):
                    for page_ev in osv["page_evidence"]:
                        if isinstance(page_ev, dict):
                            page_ev.pop("request", None)
                if isinstance(osv.get("advisory_evidence"), dict):
                    for adv_ev in osv["advisory_evidence"].values():
                        if isinstance(adv_ev, dict):
                            adv_ev.pop("request", None)
        for card in data["scorecards"].values():
            if isinstance(card, dict) and card.get("status") == "ok" and isinstance(card.get("data"), dict):
                card["data"] = {k: v for k, v in card["data"].items() if k in ("date", "repo", "scorecard", "score", "checks")}
                card["data"]["checks"] = [{"name": c["name"], "score": c.get("score")} for c in scorecard_checks(card)]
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
