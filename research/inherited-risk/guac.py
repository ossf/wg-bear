#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Ingest an existing pilot snapshot into GUAC v1.1.0, with no external enrichment."""
import argparse
from collections import defaultdict
import copy
import json
from pathlib import Path
import subprocess
from urllib.request import Request, urlopen

from pilot import VERSION, canonical_name, now, read_json, scorecard_value, syft_observation, write_json


def joined_sbom(dataset, syft):
    """Derive a labelled CycloneDX 1.5 view; original Syft and deps.dev files stay intact."""
    components = []
    inventory = {c.get("purl", "").split("?", 1)[0]: c for c in syft.get("components", [])}
    edges = defaultdict(set)
    for graph in dataset["projects"]:
        for edge in graph["edges"]:
            edges[edge["from"]].add(edge["to"])
    for identifier, package in sorted(dataset["packages"].items()):
        registry_id = package["artifact"].get("registry_purl", identifier)
        original = inventory.get(registry_id)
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
            component["properties"].append({"name": "bear:syft-purl", "value": registry_id})
        if registry_id != identifier:
            component["properties"].append({"name": "bear:version-alias-evidence", "value": "saved registry response for requested version"})
        components.append(component)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"timestamp": dataset["collected_at"],
                         "component": {"type": "file", "name": "bear-study-sample.json", "bom-ref": "bear:study-sample"},
                         "properties": [{"name": "bear:scope", "value": "Derived research view; not a runtime SBOM or a native Syft output"}]},
            "components": components,
            "dependencies": [{"ref": source, "dependsOn": sorted(targets)} for source, targets in sorted(edges.items())]}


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
    inputs = []
    for identifier in identifiers:
        key = packages[identifier]["key"]
        name = key["name"]
        namespace, name = name.rsplit("/", 1) if "/" in name else ("", name)
        inputs.append({"packageInput": {"type": "pypi" if key["system"] == "PYPI" else "npm", "namespace": namespace,
                                        "name": canonical_name(key["system"], name),
                                        "version": key["version"]}})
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
    cards = [(repo, response) for repo, response in dataset["scorecards"].items() if scorecard_value(response) is not None]
    if cards:
        gql.call("mutation($s:[IDorSourceInput!]!,$c:[ScorecardInputSpec!]!){ingestScorecards(sources:$s,scorecards:$c)}",
                 {"s": [source_ids[repo] for repo, card in cards], "c": [
                     {"aggregateScore": card["data"]["score"],
                      "checks": [{"check": check["name"], "score": check["score"]} for check in card["data"]["checks"]],
                      "timeScanned": card["data"]["date"] + "T00:00:00Z" if len(card["data"]["date"]) == 10 else card["data"]["date"],
                      "scorecardVersion": card["data"]["scorecard"]["version"], "scorecardCommit": card["data"]["scorecard"]["commit"],
                      "origin": card["evidence"]["url"], "collector": "bear-pilot/" + VERSION,
                      "documentRef": "sha256:" + card["evidence"]["sha256"]} for repo, card in cards]})
    positives = [(identifier, advisory) for identifier, package in packages.items()
                 if package["osv"]["status"] == "ok" for advisory in package["osv"]["ids"]]
    if positives:
        gql.call("mutation($v:[IDorVulnerabilityInput!]!){ingestVulnerabilities(vulns:$v){vulnerabilityNodeID}}",
                 {"v": [{"vulnerabilityInput": {"type": "osv", "vulnerabilityID": advisory}} for advisory in sorted({a for i, a in positives})]})
        gql.call("""mutation($p:[IDorPkgInput!]!,$v:[IDorVulnerabilityInput!]!,$c:[ScanMetadataInput!]!){
            ingestCertifyVulns(pkgs:$p,vulnerabilities:$v,certifyVulns:$c)}""",
                 {"p": [package_ids[identifier] for identifier, advisory in positives],
                  "v": [{"vulnerabilityInput": {"type": "osv", "vulnerabilityID": advisory}} for identifier, advisory in positives],
                  "c": [{"timeScanned": packages[identifier]["osv"]["evidence"]["collected_at"], "dbUri": "https://osv.dev",
                         "dbVersion": "unversioned public API snapshot", "scannerUri": "https://api.osv.dev/v1/querybatch",
                         "scannerVersion": "v1", "origin": "https://api.osv.dev/v1/querybatch", "collector": "bear-pilot/" + VERSION,
                         "documentRef": "sha256:" + packages[identifier]["osv"]["evidence"]["sha256"]} for identifier, advisory in positives]})
    response = gql.call("""{packages(pkgSpec:{}){namespaces{names{versions{purl}}}}
        IsDependency(isDependencySpec:{}){id package{namespaces{names{versions{purl}}}}
          dependencyPackage{namespaces{names{versions{purl}}}}} HasSourceAt(hasSourceAtSpec:{}){id}
        scorecards(scorecardSpec:{}){id} CertifyVuln(certifyVulnSpec:{}){id
          package{namespaces{names{versions{purl}}}} vulnerability{type vulnerabilityIDs{vulnerabilityID}}}}""")
    returned = {version["purl"] for package in response["packages"] for namespace in package["namespaces"]
                for name in namespace["names"] for version in name["versions"]}
    missing = sorted(set(identifiers) - returned)
    if missing:
        raise ValueError(f"GUAC did not return collected package versions: {missing}")
    expected_edges = {(edge["from"], edge["to"]) for graph in dataset["projects"] for edge in graph["edges"]}
    def package_purls(package):
        return [v["purl"] for ns in package["namespaces"] for name in ns["names"] for v in name["versions"]]
    actual_edges = {(source, target) for edge in response["IsDependency"]
                    for source in package_purls(edge["package"]) for target in package_purls(edge["dependencyPackage"])}
    if expected_edges - actual_edges:
        raise ValueError("GUAC is missing specific collected dependency edges")
    actual_positives = {(identifier, advisory["vulnerabilityID"]) for item in response["CertifyVuln"]
                        if item["vulnerability"]["type"] == "osv" for identifier in package_purls(item["package"])
                        for advisory in item["vulnerability"]["vulnerabilityIDs"]}
    if {(identifier, advisory.lower()) for identifier, advisory in positives} - actual_positives:
        raise ValueError("GUAC is missing specific collected OSV matches")
    counts = {"package_versions_returned": len(returned), "expected_package_versions": len(packages),
              "dependency_attestations": len(response["IsDependency"]), "expected_distinct_edges": len(expected_edges),
              "source_associations": len(response["HasSourceAt"]), "scorecards": len(response["scorecards"]),
              "vulnerability_attestations": len(response["CertifyVuln"]), "expected_positive_osv_matches": len(positives)}
    if counts["dependency_attestations"] < len(expected_edges):
        raise ValueError("GUAC has fewer dependency attestations than the collected graph")
    if counts["scorecards"] < len(cards) or counts["source_associations"] < len(mappings):
        raise ValueError("GUAC is missing collected repository evidence")
    write_json(output / "verification.json", {"verified_at": now(), "endpoint": args.endpoint, "counts": counts,
        "note": "Use a fresh backend. Scores attach to repository-level sources; scanned repository commits remain in raw Scorecard responses. No release-to-commit assertion is made."})
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--endpoint", default="http://127.0.0.1:18787/query")
    parser.add_argument("--guacone", default="guacone")
    ingest(parser.parse_args())
