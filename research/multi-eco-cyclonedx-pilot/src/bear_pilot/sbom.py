# SPDX-License-Identifier: Apache-2.0
"""CycloneDX 1.6 SBOM export and offline graph ingestion for BEAR."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, unquote
import uuid

from .analyzer import RootAnalysis

SYSTEM_TO_PURL_TYPE: dict[str, str] = {
    "PYPI": "pypi",
    "NPM": "npm",
    "MAVEN": "maven",
    "CARGO": "cargo",
    "GO": "golang",
}

PURL_TYPE_TO_SYSTEM: dict[str, str] = {v: k for k, v in SYSTEM_TO_PURL_TYPE.items()}


def build_purl(system: str, name: str, version: str) -> str:
    """Build a canonical Package URL (PURL) for deps.dev ecosystems."""
    sys_upper = system.upper()
    purl_type = SYSTEM_TO_PURL_TYPE.get(sys_upper, sys_upper.lower())
    if sys_upper == "MAVEN" and ":" in name:
        group_id, artifact_id = name.split(":", 1)
        return f"pkg:{purl_type}/{group_id}/{artifact_id}@{version}"
    if sys_upper == "NPM" and name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        return f"pkg:{purl_type}/{quote(scope, safe='')} /{pkg}@{version}".replace(" ", "")
    return f"pkg:{purl_type}/{name}@{version}"


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Extract (SYSTEM, name, version) from a PURL string."""
    if not purl.startswith("pkg:"):
        return ("UNKNOWN", purl, "")
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return ("UNKNOWN", body, "")
    purl_type, rest = body.split("/", 1)
    if "@" in rest:
        pkg_part, version = rest.rsplit("@", 1)
    else:
        pkg_part, version = rest, ""
    system = PURL_TYPE_TO_SYSTEM.get(purl_type.lower(), purl_type.upper())
    decoded_pkg = unquote(pkg_part)
    if system == "MAVEN" and "/" in decoded_pkg:
        group_id, artifact_id = decoded_pkg.split("/", 1)
        name = f"{group_id}:{artifact_id}"
    else:
        name = decoded_pkg
    return (system, name, unquote(version))


def export_cyclonedx_sbom(root: RootAnalysis) -> dict[str, Any]:
    """Serialize a RootAnalysis tree into a CycloneDX 1.6 SBOM dictionary."""
    root_ref = build_purl(root.system, root.name, root.version)
    components: list[dict[str, Any]] = []
    direct_refs: list[str] = []
    transitive_refs: list[str] = []

    for dep in root.dependencies:
        ref = build_purl(dep.system, dep.name, dep.version)
        components.append(
            {
                "type": "library",
                "bom-ref": ref,
                "name": dep.name,
                "version": dep.version,
                "purl": ref,
                "properties": [
                    {"name": "bear:depth", "value": str(dep.depth)},
                    {"name": "bear:scorecard_status", "value": dep.scorecard_status},
                ],
            }
        )
        if dep.depth <= 1:
            direct_refs.append(ref)
        else:
            transitive_refs.append(ref)

    dep_entries: list[dict[str, Any]] = [{"ref": root_ref, "dependsOn": direct_refs}]
    if direct_refs and transitive_refs:
        # Link transitive tail under the first direct node when exporting flat summaries
        dep_entries.append({"ref": direct_refs[0], "dependsOn": transitive_refs})
        for extra_ref in direct_refs[1:]:
            dep_entries.append({"ref": extra_ref, "dependsOn": []})
    elif transitive_refs:
        dep_entries[0]["dependsOn"].extend(transitive_refs)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, root_ref)}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": root.name,
                "version": root.version,
                "purl": root_ref,
            }
        },
        "components": components,
        "dependencies": dep_entries,
    }


def parse_cyclonedx_sbom(
    sbom: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse a CycloneDX 1.5/1.6 SBOM into analyzer-compatible (nodes, edges).

    Uses a two-pass ref-index mapping so component/dependency ordering inside
    the SBOM never drops indirect relationships.
    """
    ref_to_pkg: dict[str, tuple[str, str, str]] = {}

    meta_comp = (sbom.get("metadata") or {}).get("component") or {}
    root_ref = meta_comp.get("bom-ref") or meta_comp.get("purl") or "root"
    if meta_comp.get("purl"):
        root_pkg = parse_purl(str(meta_comp["purl"]))
    else:
        root_pkg = ("UNKNOWN", str(meta_comp.get("name") or root_ref), str(meta_comp.get("version") or ""))
    ref_to_pkg[str(root_ref)] = root_pkg

    ordered_refs: list[str] = [str(root_ref)]
    for comp in sbom.get("components") or []:
        if not isinstance(comp, dict):
            continue
        ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("name") or "")
        if not ref or ref in ref_to_pkg:
            continue
        if comp.get("purl"):
            pkg = parse_purl(str(comp["purl"]))
        else:
            pkg = ("UNKNOWN", str(comp.get("name") or ref), str(comp.get("version") or ""))
        ref_to_pkg[ref] = pkg
        ordered_refs.append(ref)

    ref_to_index = {ref: idx for idx, ref in enumerate(ordered_refs)}
    nodes: list[dict[str, Any]] = []
    for idx, ref in enumerate(ordered_refs):
        sys_name, pkg_name, pkg_ver = ref_to_pkg[ref]
        nodes.append(
            {
                "versionKey": {"system": sys_name, "name": pkg_name, "version": pkg_ver},
                "relation": "SELF" if idx == 0 else "INDIRECT",
            }
        )

    edges: list[dict[str, Any]] = []
    direct_indices: set[int] = set()
    for dep_entry in sbom.get("dependencies") or []:
        if not isinstance(dep_entry, dict):
            continue
        src_ref = str(dep_entry.get("ref") or "")
        src_idx = ref_to_index.get(src_ref)
        if src_idx is None:
            continue
        for dst_ref in dep_entry.get("dependsOn") or []:
            dst_idx = ref_to_index.get(str(dst_ref))
            if dst_idx is None or dst_idx == src_idx:
                continue
            edges.append({"fromNode": src_idx, "toNode": dst_idx})
            if src_idx == 0:
                direct_indices.add(dst_idx)

    for idx in direct_indices:
        nodes[idx]["relation"] = "DIRECT"

    return nodes, edges
