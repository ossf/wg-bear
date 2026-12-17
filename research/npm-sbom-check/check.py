"""Compare npm query '*' JSON with explicit CycloneDX dependency links."""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote


def references(value):
    if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
        raise ValueError("expected an array of references")
    return value


def reachable(start, adjacency):
    seen, pending = set(), [start]
    while pending:
        node = pending.pop()
        if node not in seen:
            seen.add(node)
            pending.extend(adjacency.get(node, ()))
    return seen


def installation(rows, root):
    """Follow npm's resolved locations before translating to package versions."""
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("expected the JSON array from npm query '*'")
    packages = {row["location"]: row for row in rows}
    if (
        not all(isinstance(loc, str) for loc in packages)
        or len(packages) != len(rows)
        or root not in packages
    ):
        raise ValueError("duplicate location or selected root missing from npm query")
    targets = {loc: references(row["to"]) for loc, row in packages.items()}
    keys = {}
    for loc in reachable(root, targets):
        if loc not in packages:
            raise ValueError(f"npm query omitted dependency location {loc!r}")
        row = packages[loc]
        if not row.get("name") or not row.get("version"):
            raise ValueError(f"missing package identity at {loc!r}")
        keys[loc] = row["name"] + "@" + row["version"]
    if len(set(keys.values())) != len(keys):
        raise ValueError("multiple installed paths for one name@version")
    edges = {(key, keys[to]) for loc, key in keys.items() for to in targets[loc]}
    return keys[root], set(keys.values()), edges


def cyclonedx(bom):
    """Use opaque bom-ref identifiers for joins. Never match by name alone."""
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX JSON document")
    refs, packages = {}, set()
    components = list(bom.get("components", []))
    if "component" in bom.get("metadata", {}):
        components.append(bom["metadata"]["component"])
    while components:
        component = components.pop()
        components.extend(component.get("components", []))
        ref = component.get("bom-ref")
        purl = component.get("purl", "")
        key = None
        if purl.startswith("pkg:npm/"):
            key = unquote(purl[8:].split("?", 1)[0].split("#", 1)[0], errors="strict")
            name, _, version = key.rpartition("@")
            if (
                not isinstance(ref, str)
                or not ref
                or not name
                or not version
                or name.endswith("/")
                or "/" in version
            ):
                raise ValueError(
                    f"invalid npm identity or missing bom-ref for {purl!r}"
                )
            if key in packages and refs.get(ref) != key:
                raise ValueError(f"multiple component references for {key}")
            packages.add(key)
        if ref and refs.setdefault(ref, key) != key:
            raise ValueError(f"conflicting identities for bom-ref {ref!r}")

    links = set()
    for entry in bom.get("dependencies", []):
        parent = refs[entry["ref"]]
        for target in references(entry.get("dependsOn", [])):
            child = refs[target]
            if parent and child:
                links.add((parent, child))
    return packages, links


def compare(rows, bom, root=""):
    key, installed, expected = installation(rows, root)
    catalog, links = cyclonedx(bom)
    if key not in catalog:
        raise ValueError(f"selected root {key} missing from SBOM")
    active = {(a, b) for a, b in links if a in installed and b in installed}
    outside = {(a, b) for a, b in links if a in installed and b not in installed}
    adjacency = defaultdict(set)
    for a, b in active:
        adjacency[a].add(b)
    # Count absent packages separately from absent relationships between listed packages.
    listed = installed & catalog
    missing = {(a, b) for a, b in expected - active if a in listed and b in listed}
    return {
        "root": key,
        "installed_dependencies": len(installed) - 1,
        "installed_edges": len(expected),
        "matched_edges": len(active & expected),
        "missing_components": sorted(installed - catalog),
        "missing_links": sorted(missing),
        "extra_links": sorted(active - expected),
        "unreachable_components": sorted(listed - reachable(key, adjacency)),
        "outside_target_links": sorted(outside),
        "target_matches": installed <= catalog and active == expected,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", type=Path, help="JSON from npm query '*'")
    parser.add_argument("sbom", type=Path, help="CycloneDX JSON")
    parser.add_argument(
        "--root", default="", help="npm location, e.g. node_modules/rollup"
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="also fail on links from installed packages to packages outside the selected tree",
    )
    args = parser.parse_args(argv)
    try:
        result = compare(
            json.loads(args.query.read_bytes()),
            json.loads(args.sbom.read_bytes()),
            args.root,
        )
    except KeyError as err:
        print(f"Missing field or unresolved reference: {err}", file=sys.stderr)
        return 2
    except (OSError, AttributeError, ValueError, TypeError) as err:
        print(f"Invalid input: {err}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    if args.strict and result["outside_target_links"]:
        return 1
    return 0 if result["target_matches"] else 1


if __name__ == "__main__":
    sys.exit(main())
