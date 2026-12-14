#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Ingest an existing pilot snapshot into GUAC v1.1.0, with no external enrichment."""
import argparse
from collections import defaultdict
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
from urllib.request import Request, urlopen

from pilot import (
    VERSION,
    analysis_purl,
    canonical_name,
    canonical_syft_purl,
    deduplicate_project_graphs,
    has_osv_matches,
    normalize_purl,
    now,
    read_json,
    resolve_executable,
    scorecard_checks,
    scorecard_value,
    syft_observation,
    usable_mapping_repository,
    validate_dataset,
    write_json,
    write_text_utf8,
)


def validate_sbom_dataset(dataset):
    """Validate required dataset structure for joined_sbom derivation."""
    if not isinstance(dataset, dict):
        raise ValueError("Dataset must be a JSON object")
    if not isinstance(dataset.get("projects"), list):
        raise ValueError("Dataset 'projects' must be a JSON array")
    if not isinstance(dataset.get("packages"), dict):
        raise ValueError("Dataset 'packages' must be a JSON object")
    return dataset


def validate_syft_sbom(syft):
    """Validate CycloneDX Syft SBOM top-level structure and normalize missing/null components."""
    if not isinstance(syft, dict):
        raise ValueError("Syft CycloneDX SBOM must be a JSON object")
    if "components" not in syft or syft["components"] is None:
        return []
    components = syft["components"]
    if not isinstance(components, list):
        raise ValueError("Syft CycloneDX 'components' must be a JSON array")
    return components


def _valid_graph_nodes(nodes):
    """Validate graph nodes consistently with pilot analysis rules."""
    if not isinstance(nodes, list) or not nodes:
        return False
    seen_purls = set()
    for node in nodes:
        if not isinstance(node, dict):
            return False
        node_purl = node.get("purl")
        if not isinstance(node_purl, str) or not node_purl.strip():
            return False
        if "depth" not in node:
            return False
        depth = node["depth"]
        if depth is not None and (type(depth) is not int or depth < 0):
            return False
        canon = analysis_purl(node_purl)
        if canon in seen_purls:
            return False
        seen_purls.add(canon)
    return True


def usable_project_edges(unique_projects):
    """Extract deduplicated valid (from, to) edges strictly from usable ok/partial graphs."""
    edges = set()
    for graph in unique_projects:
        if not isinstance(graph, dict):
            continue
        raw_root = graph.get("root")
        if not isinstance(raw_root, str) or not raw_root.strip():
            continue
        if graph.get("status") not in ("ok", "partial"):
            continue
        if not _valid_graph_nodes(graph.get("nodes")):
            continue
        raw_edges = graph.get("edges", [])
        if raw_edges is None:
            continue
        if not isinstance(raw_edges, list):
            continue
        for edge in raw_edges:
            if not isinstance(edge, dict):
                continue
            src, dst = edge.get("from"), edge.get("to")
            if isinstance(src, str) and src.strip() and isinstance(dst, str) and dst.strip():
                edges.add((src, dst))
    return edges


def joined_sbom(dataset, syft):
    """Derive a labelled CycloneDX 1.5 view; original Syft and deps.dev files stay intact."""
    validate_sbom_dataset(dataset)
    raw_components = validate_syft_sbom(syft)
    components = []
    exact_inventory = {}
    conflicting_exact = set()
    normalized_inventory = {}
    conflicting_normalized = set()
    for component in raw_components:
        if not isinstance(component, dict):
            continue
        raw_purl = component.get("purl")
        if not isinstance(raw_purl, str) or not raw_purl.strip():
            continue
        norm_info = normalize_purl(raw_purl)
        norm_purl = norm_info["normalized_purl"]
        if norm_purl is None:
            continue
        parsed_comp = norm_info["components"]
        base_purl = raw_purl.split("#", 1)[0].split("?", 1)[0]
        if norm_info["identity_qualifiers"]:
            q_str = "&".join(f"{k}={v}" for k, v in sorted(norm_info["identity_qualifiers"].items()))
            base_key = f"{base_purl}?{q_str}"
        else:
            base_key = base_purl
        if base_key in exact_inventory:
            if exact_inventory[base_key].get("hashes") != component.get("hashes"):
                conflicting_exact.add(base_key)
        else:
            exact_inventory[base_key] = component
        if norm_purl in normalized_inventory:
            existing = normalized_inventory[norm_purl]
            existing_purl = existing.get("purl")
            existing_base = existing_purl.split("#", 1)[0].split("?", 1)[0] if isinstance(existing_purl, str) else ""
            if existing_base != base_purl or existing.get("hashes") != component.get("hashes"):
                conflicting_normalized.add(norm_purl)
        else:
            normalized_inventory[norm_purl] = component
    unique_projects = deduplicate_project_graphs(dataset["projects"])
    conflicting_roots = sorted(
        graph["root"] for graph in unique_projects
        if isinstance(graph, dict) and isinstance(graph.get("root"), str) and graph.get("status") == "conflicting"
    )
    edges = defaultdict(set)
    for source, target in usable_project_edges(unique_projects):
        edges[source].add(target)
    for identifier, package in sorted(dataset["packages"].items()):
        if not isinstance(identifier, str) or not identifier.strip() or not isinstance(package, dict):
            continue
        key = package.get("key")
        if (
            not isinstance(key, dict)
            or not isinstance(key.get("name"), str)
            or not key["name"].strip()
            or not isinstance(key.get("version"), str)
            or not key["version"].strip()
        ):
            continue
        artifact = package.get("artifact") if isinstance(package.get("artifact"), dict) else {}
        raw_registry_purl = artifact.get("registry_purl")
        registry_id = (
            raw_registry_purl
            if isinstance(raw_registry_purl, str) and raw_registry_purl.strip()
            else identifier
        )
        reg_norm_info = normalize_purl(registry_id)
        norm_registry_id = reg_norm_info["normalized_purl"]
        reg_base = registry_id.split("#", 1)[0].split("?", 1)[0]
        if reg_norm_info["identity_qualifiers"]:
            q_str = "&".join(f"{k}={v}" for k, v in sorted(reg_norm_info["identity_qualifiers"].items()))
            reg_exact_key = f"{reg_base}?{q_str}"
        else:
            reg_exact_key = reg_base
        original = None if (norm_registry_id is None or reg_exact_key in conflicting_exact) else exact_inventory.get(reg_exact_key)
        if (
            original is None
            and reg_exact_key not in conflicting_exact
            and norm_registry_id is not None
            and norm_registry_id not in conflicting_normalized
        ):
            original = normalized_inventory.get(norm_registry_id)
        properties = []
        observation = syft_observation(package)
        if observation is not None:
            properties.append({
                "name": "bear:syft-observed",
                "value": str(observation).lower(),
            })
        properties.append({
            "name": "bear:dependency-evidence",
            "value": "deps.dev resolved dependency graph",
        })
        component = {
            "type": "library",
            "name": key["name"],
            "version": key["version"],
            "purl": identifier,
            "bom-ref": identifier,
            "properties": properties,
        }
        if original:
            if "hashes" in original:
                component["hashes"] = copy.deepcopy(original["hashes"])
            orig_purl = original.get("purl")
            if isinstance(orig_purl, str):
                observed_purl = orig_purl.split("#", 1)[0].split("?", 1)[0]
                component["properties"].append({"name": "bear:syft-purl", "value": observed_purl})
                if norm_registry_id is not None:
                    component["properties"].append({"name": "bear:syft-normalized-purl", "value": norm_registry_id})
        if registry_id != identifier:
            component["properties"].append({"name": "bear:version-alias-evidence", "value": "saved registry response for requested version"})
        components.append(component)
    metadata_properties = [{"name": "bear:scope", "value": "Derived research view; not a runtime SBOM or a native Syft output"}]
    if conflicting_roots:
        metadata_properties.append({
            "name": "bear:conflicting-project-roots",
            "value": json.dumps(conflicting_roots),
        })
    metadata = {
        "component": {"type": "file", "name": "bear-study-sample.json", "bom-ref": "bear:study-sample"},
        "properties": metadata_properties,
    }
    if isinstance(dataset.get("collected_at"), str) and dataset["collected_at"].strip():
        metadata["timestamp"] = dataset["collected_at"]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": metadata,
            "components": components,
            "dependencies": [{"ref": source, "dependsOn": sorted(targets)} for source, targets in sorted(edges.items())]}


def guac_package_input(key):
    """Build a GUAC packageInput using canonical name semantics while preserving version."""
    canonical = canonical_name(key["system"], key["name"])
    namespace, name = canonical.rsplit("/", 1) if "/" in canonical else ("", canonical)
    return {
        "packageInput": {
            "type": "pypi" if key["system"] == "PYPI" else "npm",
            "namespace": namespace,
            "name": name,
            "version": key["version"],
        }
    }


_DATE_ONLY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_RFC3339_RE = re.compile(r"(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)([Zz]|[+-]\d{2}:\d{2})")
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)


def format_guac_scorecard_time(raw_date):
    """Validate and format a Scorecard scan date as an RFC3339Nano timestamp for GUAC Time!."""
    if not isinstance(raw_date, str):
        return None
    text = raw_date.strip()
    if not text:
        return None
    if _DATE_ONLY_RE.fullmatch(text):
        try:
            datetime.fromisoformat(text + "T00:00:00+00:00")
        except ValueError:
            return None
        return text + "T00:00:00Z"
    match = _RFC3339_RE.fullmatch(text)
    if not match:
        return None
    normalized = f"{match.group(1)}T{match.group(2)}{match.group(3).upper()}"
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return None
    return normalized


def scorecard_timestamp(raw_time):
    """Parse an RFC3339Nano Scorecard timestamp into a UTC (datetime, nanos) tuple."""
    formatted = format_guac_scorecard_time(raw_time)
    if formatted is None:
        return None
    match = _RFC3339_RE.fullmatch(formatted)
    if match is None:
        return None
    time_part, _, frac = match.group(2).partition(".")
    dt = datetime.fromisoformat(f"{match.group(1)}T{time_part}{match.group(3)}").astimezone(timezone.utc)
    nanos = int(frac.ljust(9, "0")) if frac else 0
    return dt, nanos


def format_scorecard_timestamp(ts):
    """Format a UTC (datetime, nanos) tuple back to normalized RFC3339Nano."""
    dt, nanos = ts
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if nanos:
        return f"{base}.{nanos:09d}".rstrip("0") + "Z"
    return base + "Z"


def source_repositories(source):
    """Extract lowercase git repository identifiers from a GUAC Source node."""
    if not isinstance(source, dict) or source.get("type") != "git":
        return []
    return [
        f"{ns['namespace']}/{name['name']}".lower()
        for ns in source.get("namespaces") or []
        if isinstance(ns, dict)
        for name in ns.get("names") or []
        if isinstance(name, dict)
        and isinstance(ns.get("namespace"), str)
        and ns["namespace"]
        and isinstance(name.get("name"), str)
        and name["name"]
    ]


def scorecard_input(card):
    """Build a GUAC ScorecardInputSpec when score and scan date are valid RFC3339, else return None."""
    if scorecard_value(card) is None:
        return None
    data = card["data"]
    time_scanned = format_guac_scorecard_time(data.get("date"))
    if time_scanned is None:
        return None
    sc_meta = data.get("scorecard") if isinstance(data.get("scorecard"), dict) else {}
    # Scorecard check scores use -1 for undetermined checks and 0..10 for assessed checks.
    checks = [
        {"check": check["name"], "score": check["score"]}
        for check in scorecard_checks(card)
        if type(check.get("score")) is int and -1 <= check["score"] <= 10
    ]
    evidence = card.get("evidence") if isinstance(card.get("evidence"), dict) else {}
    sha256 = evidence.get("sha256") if isinstance(evidence.get("sha256"), str) else ""
    url = evidence.get("url") if isinstance(evidence.get("url"), str) else ""
    return {
        "aggregateScore": data["score"],
        "checks": checks,
        "timeScanned": time_scanned,
        "scorecardVersion": sc_meta.get("version", "") if isinstance(sc_meta.get("version"), str) else "",
        "scorecardCommit": sc_meta.get("commit", "") if isinstance(sc_meta.get("commit"), str) else "",
        "origin": url,
        "collector": "bear-pilot/" + VERSION,
        "documentRef": "sha256:" + sha256 if sha256 else "",
    }


def osv_advisory_evidence(osv, advisory):
    """Resolve page-specific OSV evidence for an advisory, or return (None, reason)."""
    if not isinstance(osv, dict):
        return None, "missing_osv_evidence"
    paginated = "advisory_evidence" in osv or "page_evidence" in osv
    if paginated:
        by_advisory = osv.get("advisory_evidence")
        if not isinstance(by_advisory, dict):
            return None, "missing_advisory_evidence"
        ev = by_advisory.get(advisory)
        if not isinstance(ev, dict) or not ev:
            return None, "missing_advisory_evidence"
        return ev, None
    ev = osv.get("evidence")
    if not isinstance(ev, dict) or not ev:
        return None, "missing_osv_evidence"
    return ev, None


def osv_scan_metadata(osv, advisory):
    """Build ScanMetadataInput only when OSV advisory provenance and timestamps are valid."""
    ev, reason = osv_advisory_evidence(osv, advisory)
    if ev is None:
        return None, reason
    if ev.get("error") is not None:
        return None, "errored_osv_evidence"
    time_scanned = format_guac_scorecard_time(ev.get("collected_at"))
    if time_scanned is None:
        return None, "missing_or_invalid_osv_scan_time"
    sha256 = ev.get("sha256")
    if not isinstance(sha256, str) or _SHA256_RE.fullmatch(sha256) is None:
        return None, "missing_or_invalid_osv_sha256"
    return {
        "timeScanned": time_scanned,
        "dbUri": "https://osv.dev",
        "dbVersion": "unversioned public API snapshot",
        "scannerUri": "https://api.osv.dev/v1/querybatch",
        "scannerVersion": "v1",
        "origin": "https://api.osv.dev/v1/querybatch",
        "collector": "bear-pilot/" + VERSION,
        "documentRef": "sha256:" + sha256.lower(),
    }, None


def valid_source_repository(repo):
    """Return validated repository identifier with non-empty segments and no whitespace, else None."""
    if not isinstance(repo, str) or not repo or any(ch.isspace() for ch in repo):
        return None
    segments = repo.split("/")
    if len(segments) < 2 or any(not segment for segment in segments):
        return None
    return repo


def has_source_at_input(package):
    """Build HasSourceAtInputSpec only when metadata provenance and timestamp are valid."""
    metadata = package.get("metadata")
    if not isinstance(metadata, dict):
        return None, "missing_metadata_evidence"
    evidence = metadata.get("evidence")
    if not isinstance(evidence, dict) or not evidence:
        return None, "missing_metadata_evidence"
    if evidence.get("error") is not None:
        return None, "errored_metadata_evidence"
    known_since = format_guac_scorecard_time(evidence.get("collected_at"))
    if known_since is None:
        return None, "missing_or_invalid_metadata_time"
    sha256 = evidence.get("sha256")
    if not isinstance(sha256, str) or _SHA256_RE.fullmatch(sha256) is None:
        return None, "missing_or_invalid_metadata_sha256"
    mapping = package.get("mapping")
    raw_candidates = mapping.get("candidates") if isinstance(mapping, dict) else []
    candidates = raw_candidates if isinstance(raw_candidates, list) else []
    url = evidence.get("url") if isinstance(evidence.get("url"), str) else ""
    return {
        "knownSince": known_since,
        "justification": "deps.dev SOURCE_REPO association; " + json.dumps(candidates, sort_keys=True),
        "origin": url,
        "collector": "bear-pilot/" + VERSION,
        "documentRef": "sha256:" + sha256.lower(),
    }, None


def _valid_package_key(package):
    if not isinstance(package, dict):
        return None
    key = package.get("key")
    if (
        not isinstance(key, dict)
        or key.get("system") not in ("PYPI", "NPM")
        or not isinstance(key.get("name"), str)
        or not key["name"].strip()
        or not isinstance(key.get("version"), str)
        or not key["version"].strip()
    ):
        return None
    return key


class GraphQL:
    def __init__(self, endpoint, output):
        self.endpoint, self.output, self.index = endpoint, Path(output), 0

    def call(self, query, variables=None):
        payload = {"query": query, "variables": variables or {}}
        body = json.dumps(payload).encode("utf-8")
        with urlopen(Request(self.endpoint, data=body, headers={"Content-Type": "application/json"}), timeout=60) as response:
            result = json.loads(response.read().decode("utf-8"))
        self.index += 1
        write_json(self.output / f"request-{self.index:04d}.json", {"request": payload, "response": result, "at": now()})
        if result.get("errors") or "data" not in result:
            raise ValueError(f"GUAC GraphQL error: {result.get('errors', result)}")
        return result["data"]


def ingest(args):
    root = Path(args.run).resolve()
    output = root / "guac"
    output.mkdir(exist_ok=True)
    dataset = validate_dataset(read_json(root / "dataset.json"))
    cdx = joined_sbom(dataset, read_json(root / "syft.cdx.json"))
    write_json(root / "joined.cdx.json", cdx)
    binary = resolve_executable(args.guacone)
    # No add-* flags: GUAC consumes the collected snapshot, without refreshing evidence.
    result = subprocess.run(
        [binary, "collect", "--gql-addr", args.endpoint, "files", str(root / "joined.cdx.json")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    write_text_utf8(output / "ingest.log", (result.stdout or "") + (result.stderr or ""))
    result.check_returncode()
    gql = GraphQL(args.endpoint, output)
    packages = dataset["packages"]
    identifiers = []
    skipped_packages = []
    for identifier in sorted(packages):
        pkg_key = _valid_package_key(packages[identifier])
        if pkg_key is None:
            skipped_packages.append({"purl": identifier, "reason": "malformed_package_record"})
        else:
            identifiers.append(identifier)
    inputs = [guac_package_input(packages[identifier]["key"]) for identifier in identifiers]
    if inputs:
        gql.call("mutation($p:[IDorPkgInput!]!){ingestPackages(pkgs:$p){packageVersionID}}", {"p": inputs})
    # Use full inputs: GUAC v1.1.0's keyvalue HasSourceAt match helper dereferences
    # packageInput even for an otherwise valid packageVersionID-only argument.
    package_ids = dict(zip(identifiers, inputs))

    attested_mappings = []
    skipped_source_associations = []
    excluded_inferred_mappings = []
    valid_repos = set()
    inferred_reasons = {
        "unverified_inferred_mapping",
        "missing_verified_mapping_candidates",
        "unverified_mapping_provenance",
    }
    for identifier in identifiers:
        package = packages[identifier]
        mapping = package.get("mapping")
        if mapping is None:
            continue
        if not isinstance(mapping, dict):
            skipped_source_associations.append({"purl": identifier, "repository": None, "reason": "malformed_mapping"})
            continue
        repo = mapping.get("repository")
        candidates = mapping.get("candidates")
        if (
            repo is None
            and mapping.get("status") in (None, "unknown", "missing")
            and mapping.get("confidence") in (None, "unknown", "missing")
            and not (isinstance(candidates, list) and candidates)
        ):
            continue
        usable_repo, mapping_err = usable_mapping_repository(mapping, allow_inferred=False)
        if usable_repo is None:
            record = {
                "purl": identifier,
                "repository": repo if isinstance(repo, str) else None,
                "reason": mapping_err,
            }
            if mapping_err in inferred_reasons:
                excluded_inferred_mappings.append(record)
            else:
                skipped_source_associations.append(record)
            continue
        clean_repo = valid_source_repository(usable_repo)
        if clean_repo is None:
            skipped_source_associations.append({"purl": identifier, "repository": repo if isinstance(repo, str) else None, "reason": "invalid_repository_identifier"})
            continue
        hsa_spec, skip_reason = has_source_at_input(package)
        if hsa_spec is None:
            skipped_source_associations.append({"purl": identifier, "repository": clean_repo, "reason": skip_reason})
        else:
            valid_repos.add(clean_repo)
            attested_mappings.append((identifier, clean_repo, hsa_spec))

    repos = sorted(valid_repos)
    sources = [{"sourceInput": {"type": "git", "namespace": repo.rsplit("/", 1)[0], "name": repo.rsplit("/", 1)[1]}} for repo in repos]
    if sources:
        gql.call("mutation($s:[IDorSourceInput!]!){ingestSources(sources:$s){sourceNameID}}", {"s": sources})
    source_ids = dict(zip(repos, sources))
    if attested_mappings:
        gql.call("""mutation($p:[IDorPkgInput!]!,$s:[IDorSourceInput!]!,$h:[HasSourceAtInputSpec!]!){
            ingestHasSourceAts(pkgs:$p,pkgMatchType:{pkg:SPECIFIC_VERSION},sources:$s,hasSourceAts:$h)}""",
            {"p": [package_ids[i] for i, _, _ in attested_mappings],
             "s": [source_ids[repo] for _, repo, _ in attested_mappings],
             "h": [spec for _, _, spec in attested_mappings]})
    candidate_cards = [
        (repo, card) for repo, card in dataset["scorecards"].items()
        if isinstance(repo, str) and scorecard_value(card) is not None
    ]
    ingested_cards = []
    skipped_scorecards = []
    unmapped_scorecards = []
    for repo, card in candidate_cards:
        if repo not in source_ids:
            skipped_scorecards.append({
                "repository": repo,
                "reason": "unmapped_scorecard_repository",
            })
            unmapped_scorecards.append(repo)
            continue
        spec = scorecard_input(card)
        if spec is None:
            skipped_scorecards.append({
                "repository": repo,
                "reason": "missing_or_invalid_scorecard_scan_date",
            })
        else:
            ingested_cards.append((repo, spec))
    if ingested_cards:
        gql.call("mutation($s:[IDorSourceInput!]!,$c:[ScorecardInputSpec!]!){ingestScorecards(sources:$s,scorecards:$c)}",
                 {"s": [source_ids[repo] for repo, _ in ingested_cards],
                  "c": [spec for _, spec in ingested_cards]})
    candidate_positives = []
    for identifier in identifiers:
        osv = packages[identifier].get("osv")
        if not has_osv_matches(osv):
            continue
        seen_advisories = set()
        for advisory in osv["ids"]:
            if not isinstance(advisory, str) or not advisory.strip():
                continue
            if advisory in seen_advisories:
                continue
            seen_advisories.add(advisory)
            candidate_positives.append((identifier, advisory))

    attested_positives = []
    scan_metadata = []
    skipped_vulnerability_attestations = []
    for identifier, advisory in candidate_positives:
        meta, skip_reason = osv_scan_metadata(packages[identifier].get("osv"), advisory)
        if meta is None:
            skipped_vulnerability_attestations.append({
                "purl": identifier,
                "vulnerability_id": advisory,
                "reason": skip_reason,
            })
        else:
            attested_positives.append((identifier, advisory))
            scan_metadata.append(meta)

    if attested_positives:
        gql.call("mutation($v:[IDorVulnerabilityInput!]!){ingestVulnerabilities(vulns:$v){vulnerabilityNodeID}}",
                 {"v": [{"vulnerabilityInput": {"type": "osv", "vulnerabilityID": advisory}}
                        for advisory in sorted({a for _, a in attested_positives})]})
        gql.call("""mutation($p:[IDorPkgInput!]!,$v:[IDorVulnerabilityInput!]!,$c:[ScanMetadataInput!]!){
            ingestCertifyVulns(pkgs:$p,vulnerabilities:$v,certifyVulns:$c)}""",
                 {"p": [package_ids[identifier] for identifier, _ in attested_positives],
                  "v": [{"vulnerabilityInput": {"type": "osv", "vulnerabilityID": advisory}}
                        for identifier, advisory in attested_positives],
                  "c": scan_metadata})
    response = gql.call("""{packages(pkgSpec:{}){namespaces{names{versions{purl}}}}
        IsDependency(isDependencySpec:{}){id package{namespaces{names{versions{purl}}}}
          dependencyPackage{namespaces{names{versions{purl}}}}}
        HasSourceAt(hasSourceAtSpec:{}){id package{namespaces{names{versions{purl}}}}
          source{type namespaces{namespace names{name}}}}
        scorecards(scorecardSpec:{}){id source{type namespaces{namespace names{name}}}
          scorecard{timeScanned}}
        CertifyVuln(certifyVulnSpec:{}){id
          package{namespaces{names{versions{purl}}}} vulnerability{type vulnerabilityIDs{vulnerabilityID}}}}""")
    def package_purls(package):
        if not isinstance(package, dict):
            return []
        return [
            v["purl"]
            for ns in package.get("namespaces") or []
            if isinstance(ns, dict)
            for name in ns.get("names") or []
            if isinstance(name, dict)
            for v in name.get("versions") or []
            if isinstance(v, dict) and isinstance(v.get("purl"), str)
        ]

    raw_packages = response.get("packages") if isinstance(response.get("packages"), list) else []
    raw_deps = response.get("IsDependency") if isinstance(response.get("IsDependency"), list) else []
    raw_sources = response.get("HasSourceAt") if isinstance(response.get("HasSourceAt"), list) else []
    raw_scorecards = response.get("scorecards") if isinstance(response.get("scorecards"), list) else []
    raw_vulns = response.get("CertifyVuln") if isinstance(response.get("CertifyVuln"), list) else []

    returned = {purl for package in raw_packages for purl in package_purls(package)}
    missing = sorted(set(identifiers) - returned)
    unique_projects = deduplicate_project_graphs(dataset["projects"])
    conflicting_roots = sorted(
        graph["root"] for graph in unique_projects
        if isinstance(graph, dict) and isinstance(graph.get("root"), str) and graph.get("status") == "conflicting"
    )
    expected_edges = usable_project_edges(unique_projects)
    actual_edges = {
        (source, target)
        for edge in raw_deps
        if isinstance(edge, dict)
        for source in package_purls(edge.get("package"))
        for target in package_purls(edge.get("dependencyPackage"))
    }
    missing_edges = sorted(expected_edges - actual_edges)
    expected_sources = {(identifier, repo.lower()) for identifier, repo, _ in attested_mappings}
    actual_sources = {
        (identifier, repo)
        for item in raw_sources
        if isinstance(item, dict)
        for identifier in package_purls(item.get("package"))
        for repo in source_repositories(item.get("source"))
    }
    missing_sources = sorted(expected_sources - actual_sources)
    expected_scorecards = {
        (repo.lower(), scorecard_timestamp(spec["timeScanned"]))
        for repo, spec in ingested_cards
    }
    actual_scorecards = {
        (repo, ts)
        for item in raw_scorecards
        if isinstance(item, dict)
        for repo in source_repositories(item.get("source"))
        for sc in [item.get("scorecard")]
        if isinstance(sc, dict)
        for ts in [scorecard_timestamp(sc.get("timeScanned"))]
        if ts is not None
    }
    missing_scorecards = sorted(
        (repo, format_scorecard_timestamp(ts))
        for repo, ts in (expected_scorecards - actual_scorecards)
    )
    actual_positives = {
        (identifier, advisory["vulnerabilityID"])
        for item in raw_vulns
        if isinstance(item, dict)
        and isinstance(item.get("vulnerability"), dict)
        and item["vulnerability"].get("type") == "osv"
        for identifier in package_purls(item.get("package"))
        for advisory in item["vulnerability"].get("vulnerabilityIDs") or []
        if isinstance(advisory, dict) and isinstance(advisory.get("vulnerabilityID"), str)
    }
    expected_positives = {(identifier, advisory.lower()) for identifier, advisory in attested_positives}
    missing_positives = sorted(expected_positives - actual_positives)
    verified_sources = len(expected_sources & actual_sources)
    verified_scorecards = len(expected_scorecards & actual_scorecards)
    verified_positives = len(expected_positives & actual_positives)
    counts = {"package_versions_returned": len(returned), "expected_package_versions": len(identifiers),
              "skipped_packages": len(skipped_packages),
              "dependency_attestations": len(raw_deps), "expected_distinct_edges": len(expected_edges),
              "conflicting_project_roots": len(conflicting_roots),
              "source_associations": len(raw_sources),
              "expected_source_associations": len(expected_sources),
              "verified_source_associations": verified_sources,
              "missing_source_associations": len(missing_sources),
              "skipped_source_associations": len(skipped_source_associations),
              "excluded_inferred_mappings": len(excluded_inferred_mappings),
              "scorecards": len(raw_scorecards),
              "expected_scorecards": len(expected_scorecards),
              "verified_scorecards": verified_scorecards,
              "missing_scorecards": len(missing_scorecards),
              "candidate_scorecards": len(candidate_cards),
              "skipped_scorecards": len(skipped_scorecards),
              "unmapped_scorecards": len(unmapped_scorecards),
              "vulnerability_attestations": len(raw_vulns),
              "candidate_positive_osv_matches": len(candidate_positives),
              "attested_positive_osv_matches": len(attested_positives),
              "expected_positive_osv_matches": len(attested_positives),
              "verified_positive_osv_matches": verified_positives,
              "missing_positive_osv_matches": len(missing_positives),
              "skipped_vulnerability_attestations": len(skipped_vulnerability_attestations)}
    failures = []
    if missing:
        failures.append(f"GUAC did not return collected package versions: {missing}")
    if missing_edges:
        failures.append("GUAC is missing specific collected dependency edges")
    if missing_sources:
        failures.append(f"GUAC is missing specific collected source associations: {missing_sources}")
    if missing_scorecards:
        failures.append(f"GUAC is missing specific collected scorecards: {missing_scorecards}")
    if missing_positives:
        failures.append("GUAC is missing specific collected OSV matches")
    if skipped_vulnerability_attestations:
        failures.append("OSV vulnerability attestations were skipped because provenance was invalid or unavailable")
    if skipped_packages:
        failures.append("Malformed package records were skipped during ingestion")
    if skipped_source_associations:
        failures.append("Source associations were skipped because mapping or metadata evidence was invalid")
    if counts["dependency_attestations"] < len(expected_edges):
        failures.append("GUAC has fewer dependency attestations than the collected graph")
    write_json(output / "verification.json", {"verified_at": now(), "endpoint": args.endpoint, "verified": not failures,
        "failures": failures, "counts": counts,
        "skipped_packages": skipped_packages,
        "skipped_scorecards": skipped_scorecards,
        "unmapped_scorecards": sorted(unmapped_scorecards),
        "skipped_source_associations": skipped_source_associations,
        "excluded_inferred_mappings": excluded_inferred_mappings,
        "skipped_vulnerability_attestations": skipped_vulnerability_attestations,
        "missing_source_associations": [{"purl": p, "repository": r} for p, r in missing_sources],
        "missing_scorecards": [{"repository": r, "timeScanned": t} for r, t in missing_scorecards],
        "missing_positive_osv_matches": [{"purl": p, "vulnerabilityID": v} for p, v in missing_positives],
        "conflicting_project_roots": conflicting_roots,
        "note": "Use a fresh backend. Scores attach to repository-level sources; scanned repository commits remain in raw Scorecard responses. No release-to-commit assertion is made."})
    if failures:
        raise ValueError("; ".join(failures))
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--endpoint", default="http://127.0.0.1:18787/query")
    parser.add_argument("--guacone", default="guacone")
    ingest(parser.parse_args())
