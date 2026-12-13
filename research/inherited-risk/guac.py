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
    canonical_name,
    canonical_syft_purl,
    deduplicate_project_graphs,
    has_osv_matches,
    now,
    read_json,
    scorecard_checks,
    scorecard_value,
    syft_observation,
    write_json,
)


def joined_sbom(dataset, syft):
    """Derive a labelled CycloneDX 1.5 view; original Syft and deps.dev files stay intact."""
    components = []
    exact_inventory = {}
    conflicting_exact = set()
    normalized_inventory = {}
    conflicting_normalized = set()
    for component in syft.get("components", []):
        raw_purl = component.get("purl")
        if not isinstance(raw_purl, str) or not raw_purl.strip():
            continue
        base_purl = raw_purl.split("#", 1)[0].split("?", 1)[0]
        if base_purl in exact_inventory:
            if exact_inventory[base_purl].get("hashes") != component.get("hashes"):
                conflicting_exact.add(base_purl)
        else:
            exact_inventory[base_purl] = component
        norm_purl = canonical_syft_purl(base_purl)
        if norm_purl in normalized_inventory:
            existing = normalized_inventory[norm_purl]
            existing_base = existing.get("purl", "").split("#", 1)[0].split("?", 1)[0]
            if existing_base != base_purl or existing.get("hashes") != component.get("hashes"):
                conflicting_normalized.add(norm_purl)
        else:
            normalized_inventory[norm_purl] = component
    unique_projects = deduplicate_project_graphs(dataset.get("projects", []))
    conflicting_roots = sorted(
        graph["root"] for graph in unique_projects
        if isinstance(graph.get("root"), str) and graph.get("status") == "conflicting"
    )
    edges = defaultdict(set)
    for graph in unique_projects:
        for edge in graph.get("edges", []):
            edges[edge["from"]].add(edge["to"])
    for identifier, package in sorted(dataset["packages"].items()):
        registry_id = package.get("artifact", {}).get("registry_purl") or identifier
        norm_registry_id = canonical_syft_purl(registry_id)
        original = None if registry_id in conflicting_exact else exact_inventory.get(registry_id)
        if original is None and registry_id not in conflicting_exact and norm_registry_id not in conflicting_normalized:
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
            "name": package["key"]["name"],
            "version": package["key"]["version"],
            "purl": identifier,
            "bom-ref": identifier,
            "properties": properties,
        }
        if original:
            if "hashes" in original:
                component["hashes"] = copy.deepcopy(original["hashes"])
            observed_purl = original["purl"].split("#", 1)[0].split("?", 1)[0]
            component["properties"].append({"name": "bear:syft-purl", "value": observed_purl})
        if registry_id != identifier:
            component["properties"].append({"name": "bear:version-alias-evidence", "value": "saved registry response for requested version"})
        components.append(component)
    metadata_properties = [{"name": "bear:scope", "value": "Derived research view; not a runtime SBOM or a native Syft output"}]
    if conflicting_roots:
        metadata_properties.append({
            "name": "bear:conflicting-project-roots",
            "value": json.dumps(conflicting_roots),
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": dataset["collected_at"],
                         "component": {"type": "file", "name": "bear-study-sample.json", "bom-ref": "bear:study-sample"},
                         "properties": metadata_properties},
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


class GraphQL:
    def __init__(self, endpoint, output):
        self.endpoint, self.output, self.index = endpoint, Path(output), 0

    def call(self, query, variables=None):
        payload = {"query": query, "variables": variables or {}}
        body = json.dumps(payload).encode()
        with urlopen(Request(self.endpoint, data=body, headers={"Content-Type": "application/json"}), timeout=60) as response:
            result = json.load(response)
        self.index += 1
        write_json(self.output / f"request-{self.index:04d}.json", {"request": payload, "response": result, "at": now()})
        if result.get("errors") or "data" not in result:
            raise ValueError(f"GUAC GraphQL error: {result.get('errors', result)}")
        return result["data"]


def ingest(args):
    root = Path(args.run).resolve()
    output = root / "guac"
    output.mkdir(exist_ok=True)
    dataset = read_json(root / "dataset.json")
    cdx = joined_sbom(dataset, read_json(root / "syft.cdx.json"))
    write_json(root / "joined.cdx.json", cdx)
    binary = str(Path(args.guacone).resolve()) if "/" in args.guacone else args.guacone
    # No add-* flags: GUAC consumes the collected snapshot, without refreshing evidence.
    result = subprocess.run([binary, "collect", "--gql-addr", args.endpoint, "files", str(root / "joined.cdx.json")],
                            capture_output=True, text=True, timeout=180)
    (output / "ingest.log").write_text(result.stdout + result.stderr)
    result.check_returncode()
    gql = GraphQL(args.endpoint, output)
    packages = dataset["packages"]
    identifiers = sorted(packages)
    inputs = [guac_package_input(packages[identifier]["key"]) for identifier in identifiers]
    response = gql.call("mutation($p:[IDorPkgInput!]!){ingestPackages(pkgs:$p){packageVersionID}}", {"p": inputs})
    # Use full inputs: GUAC v1.1.0's keyvalue HasSourceAt match helper dereferences
    # packageInput even for an otherwise valid packageVersionID-only argument.
    package_ids = dict(zip(identifiers, inputs))
    repos = sorted({p["mapping"]["repository"] for p in packages.values() if p["mapping"]["repository"]})
    sources = [{"sourceInput": {"type": "git", "namespace": repo.rsplit("/", 1)[0], "name": repo.rsplit("/", 1)[1]}} for repo in repos]
    response = gql.call("mutation($s:[IDorSourceInput!]!){ingestSources(sources:$s){sourceNameID}}", {"s": sources})
    source_ids = dict(zip(repos, sources))
    mappings = [(identifier, p) for identifier, p in packages.items() if p["mapping"]["repository"]]
    if mappings:
        gql.call("""mutation($p:[IDorPkgInput!]!,$s:[IDorSourceInput!]!,$h:[HasSourceAtInputSpec!]!){
            ingestHasSourceAts(pkgs:$p,pkgMatchType:{pkg:SPECIFIC_VERSION},sources:$s,hasSourceAts:$h)}""",
            {"p": [package_ids[i] for i, p in mappings], "s": [source_ids[p["mapping"]["repository"]] for i, p in mappings],
             "h": [{"knownSince": p["metadata"]["evidence"]["collected_at"],
                    "justification": "deps.dev SOURCE_REPO association; " + json.dumps(p["mapping"]["candidates"], sort_keys=True),
                    "origin": p["metadata"]["evidence"]["url"], "collector": "bear-pilot/" + VERSION,
                    "documentRef": "sha256:" + p["metadata"]["evidence"]["sha256"]} for i, p in mappings]})
    candidate_cards = [(repo, response) for repo, response in dataset["scorecards"].items() if scorecard_value(response) is not None]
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
    unique_projects = deduplicate_project_graphs(dataset.get("projects", []))
    conflicting_roots = sorted(
        graph["root"] for graph in unique_projects
        if isinstance(graph.get("root"), str) and graph.get("status") == "conflicting"
    )
    expected_edges = {(edge["from"], edge["to"]) for graph in unique_projects for edge in graph.get("edges", [])}
    actual_edges = {
        (source, target)
        for edge in raw_deps
        if isinstance(edge, dict)
        for source in package_purls(edge.get("package"))
        for target in package_purls(edge.get("dependencyPackage"))
    }
    missing_edges = sorted(expected_edges - actual_edges)
    expected_sources = {(identifier, p["mapping"]["repository"].lower()) for identifier, p in mappings}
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
    counts = {"package_versions_returned": len(returned), "expected_package_versions": len(packages),
              "dependency_attestations": len(raw_deps), "expected_distinct_edges": len(expected_edges),
              "conflicting_project_roots": len(conflicting_roots),
              "source_associations": len(raw_sources),
              "expected_source_associations": len(expected_sources),
              "verified_source_associations": verified_sources,
              "missing_source_associations": len(missing_sources),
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
    if counts["dependency_attestations"] < len(expected_edges):
        failures.append("GUAC has fewer dependency attestations than the collected graph")
    write_json(output / "verification.json", {"verified_at": now(), "endpoint": args.endpoint, "verified": not failures,
        "failures": failures, "counts": counts,
        "skipped_scorecards": skipped_scorecards,
        "unmapped_scorecards": sorted(unmapped_scorecards),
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
