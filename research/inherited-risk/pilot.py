#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Small, snapshot-based inherited-risk study. Python 3.11+, no Python dependencies."""
from __future__ import annotations

import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.parser import BytesParser
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import math
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urljoin, urlsplit
from urllib.request import HTTPHandler, HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener, getproxies, urlopen
import zipfile

_STDLIB_URLOPEN = urlopen
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = build_opener(_NoRedirectHandler)

VERSION = "0.1.0"
SYSTEMS = {"PYPI": ("pypi", "PyPI"), "NPM": ("npm", "npm")}
MAX_DOWNLOAD = 30 * 1024 * 1024
MAX_WHEEL_ENTRIES = 10000
MAX_WHEEL_METADATA_BYTES = 4 * 1024 * 1024
MAX_WHEEL_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_WHEEL_COMPRESSION_RATIO = 100


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def write_text_utf8(path, text):
    """Write UTF-8 text deterministically with normalized LF line endings."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    path.write_text(normalized, encoding="utf-8", newline="\n")


def write_json(path, value, *, sort_keys=True):
    write_text_utf8(path, json.dumps(value, indent=2, sort_keys=sort_keys) + "\n")


def resolve_executable(command):
    """Resolve explicit Windows or POSIX binary paths while preserving bare PATH commands."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("Executable command must be a non-empty string")
    if "/" in command or "\\" in command:
        return str(Path(command).resolve())
    return command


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


_SUPPORTED_PURL_TYPES = frozenset({"npm", "pypi", "cargo", "golang", "maven", "nuget", "gem"})
_IDENTITY_QUALIFIERS = frozenset({"arch", "classifier", "distro", "epoch", "os", "platform", "qualifier"})
_PURL_TYPE_RE = re.compile(r"^[a-z][a-z0-9.+-]*$")


def parse_purl(value):
    """Parse a Package URL (pkg:type/namespace/name@version?qualifiers#subpath) safely."""
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        return None
    if not value.startswith("pkg:"):
        return None
    rest = value[4:]
    subpath = None
    if "#" in rest:
        rest, raw_subpath = rest.split("#", 1)
        subpath = unquote(raw_subpath.strip("/")) or None
    qualifiers = {}
    if "?" in rest:
        rest, raw_qualifiers = rest.split("?", 1)
        if raw_qualifiers:
            for item in raw_qualifiers.split("&"):
                if "=" not in item:
                    return None
                qk, qv = item.split("=", 1)
                qk_norm = qk.strip().lower()
                if not qk_norm or not qv:
                    return None
                qualifiers[qk_norm] = unquote(qv)
    if "/" not in rest:
        return None
    raw_type, remainder = rest.split("/", 1)
    pkg_type = raw_type.lower()
    if not _PURL_TYPE_RE.fullmatch(pkg_type):
        return None
    if not remainder or remainder.startswith("/"):
        return None

    version = None
    if "@" in remainder:
        path_part, raw_version = remainder.rsplit("@", 1)
        if not raw_version:
            return None
        version = unquote(raw_version)
    else:
        path_part = remainder

    if "/" in path_part:
        raw_ns, raw_name = path_part.rsplit("/", 1)
        ns_segments = raw_ns.split("/")
        if not raw_ns or any(not seg for seg in ns_segments):
            return None
        namespace = "/".join(unquote(seg) for seg in ns_segments)
    else:
        namespace = None
        raw_name = path_part
    if not raw_name:
        return None
    name = unquote(raw_name)
    return {
        "original_purl": value,
        "type": pkg_type,
        "namespace": namespace,
        "name": name,
        "version": version,
        "qualifiers": dict(sorted(qualifiers.items())),
        "subpath": subpath,
    }


def normalize_purl(value, *, supported_types=_SUPPORTED_PURL_TYPES, preserve_identity_qualifiers=True):
    """Normalize supported pURLs deterministically while preserving original evidence and material qualifiers."""
    parsed = parse_purl(value)
    if parsed is None:
        return {
            "original_purl": value,
            "normalized_purl": None,
            "normalization_status": "invalid_purl",
            "reason": "malformed_purl",
            "components": None,
            "identity_qualifiers": {},
        }
    pkg_type = parsed["type"]
    if pkg_type not in supported_types:
        return {
            "original_purl": value,
            "normalized_purl": None,
            "normalization_status": "unsupported_type",
            "reason": f"unsupported_purl_type:{pkg_type}",
            "components": parsed,
            "identity_qualifiers": {},
        }

    ns = parsed["namespace"]
    name = parsed["name"]
    version = parsed["version"]
    if pkg_type == "npm":
        norm_ns = canonical_name("NPM", ns) if ns is not None else None
        norm_name = canonical_name("NPM", name)
    elif pkg_type == "pypi":
        norm_ns = ns
        norm_name = canonical_name("PYPI", name)
    else:
        norm_ns = ns
        norm_name = name

    encoded_ns = "/".join(quote(seg, safe="") for seg in norm_ns.split("/")) if norm_ns is not None else None
    encoded_name = quote(norm_name, safe="")
    core_path = f"{encoded_ns}/{encoded_name}" if encoded_ns is not None else encoded_name
    rebuilt = f"pkg:{pkg_type}/{core_path}"
    if version is not None:
        rebuilt += f"@{quote(version, safe='')}"

    identity_qualifiers = {}
    if preserve_identity_qualifiers and parsed["qualifiers"]:
        identity_qualifiers = {
            k: v for k, v in parsed["qualifiers"].items() if k in _IDENTITY_QUALIFIERS
        }
        if identity_qualifiers:
            q_str = "&".join(f"{k}={quote(v, safe='')}" for k, v in sorted(identity_qualifiers.items()))
            rebuilt += f"?{q_str}"
    if preserve_identity_qualifiers and parsed["subpath"]:
        rebuilt += f"#{quote(parsed['subpath'], safe='/')}"

    norm_status = "exact" if rebuilt == value else "normalized"
    return {
        "original_purl": value,
        "normalized_purl": rebuilt,
        "normalization_status": norm_status,
        "reason": None,
        "components": parsed,
        "identity_qualifiers": identity_qualifiers,
    }


def match_syft_purl(target_purl, syft_components):
    """Safely match a registry/graph pURL against Syft components, preserving ambiguity and errors."""
    target_info = normalize_purl(target_purl)
    if target_info["normalization_status"] in ("invalid_purl", "unsupported_type"):
        return {
            "status": target_info["normalization_status"],
            "original_purl": target_purl,
            "normalized_purl": target_info["normalized_purl"],
            "matched_component": None,
            "matched_syft_purl": None,
            "reason": target_info["reason"],
        }
    target_parsed = target_info["components"]
    if target_parsed["version"] is None:
        return {
            "status": "no_match",
            "original_purl": target_purl,
            "normalized_purl": target_info["normalized_purl"],
            "matched_component": None,
            "matched_syft_purl": None,
            "reason": "missing_target_version",
        }

    exact_matches = []
    canonical_matches = []
    for comp in syft_components or []:
        if not isinstance(comp, dict):
            continue
        raw_comp_purl = comp.get("purl")
        comp_info = normalize_purl(raw_comp_purl)
        if comp_info["normalized_purl"] is None:
            continue
        comp_parsed = comp_info["components"]
        if raw_comp_purl == target_purl:
            exact_matches.append((raw_comp_purl, comp))
        elif comp_info["normalized_purl"] == target_info["normalized_purl"]:
            if comp_parsed["version"] == target_parsed["version"]:
                canonical_matches.append((raw_comp_purl, comp))

    if len(exact_matches) == 1:
        matched_raw, comp = exact_matches[0]
        return {
            "status": "exact_match",
            "original_purl": target_purl,
            "normalized_purl": target_info["normalized_purl"],
            "matched_component": comp,
            "matched_syft_purl": matched_raw,
            "reason": None,
        }
    if len(exact_matches) > 1:
        distinct_hashes = {json.dumps(c.get("hashes"), sort_keys=True) for _, c in exact_matches}
        if len(distinct_hashes) > 1:
            return {
                "status": "ambiguous_match",
                "original_purl": target_purl,
                "normalized_purl": target_info["normalized_purl"],
                "matched_component": None,
                "matched_syft_purl": None,
                "reason": "conflicting_exact_components",
            }
        matched_raw, comp = exact_matches[0]
        return {
            "status": "exact_match",
            "original_purl": target_purl,
            "normalized_purl": target_info["normalized_purl"],
            "matched_component": comp,
            "matched_syft_purl": matched_raw,
            "reason": None,
        }
    if len(canonical_matches) == 1:
        matched_raw, comp = canonical_matches[0]
        return {
            "status": "canonical_match",
            "original_purl": target_purl,
            "normalized_purl": target_info["normalized_purl"],
            "matched_component": comp,
            "matched_syft_purl": matched_raw,
            "reason": None,
        }
    if len(canonical_matches) > 1:
        sigs = {(raw.split("#", 1)[0].split("?", 1)[0], json.dumps(c.get("hashes"), sort_keys=True)) for raw, c in canonical_matches}
        if len(sigs) > 1:
            return {
                "status": "ambiguous_match",
                "original_purl": target_purl,
                "normalized_purl": target_info["normalized_purl"],
                "matched_component": None,
                "matched_syft_purl": None,
                "reason": "conflicting_canonical_components",
            }
        matched_raw, comp = canonical_matches[0]
        return {
            "status": "canonical_match",
            "original_purl": target_purl,
            "normalized_purl": target_info["normalized_purl"],
            "matched_component": comp,
            "matched_syft_purl": matched_raw,
            "reason": None,
        }
    return {
        "status": "no_match",
        "original_purl": target_purl,
        "normalized_purl": target_info["normalized_purl"],
        "matched_component": None,
        "matched_syft_purl": None,
        "reason": "not_observed",
    }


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


def analysis_purl(value):
    """Return ecosystem-aware normalized pURL for analysis identity matching while preserving version sensitivity."""
    if not isinstance(value, str):
        return value
    normalized = normalize_purl(value).get("normalized_purl")
    return normalized or canonical_syft_purl(value)


def digest(value):
    return hashlib.sha256(value).hexdigest()


_SHA512_RE = re.compile(r"[0-9a-fA-F]{128}", re.ASCII)
_STANDARD_ARTIFACTS = (
    "analysis.json",
    "dataset.json",
    "joined.cdx.json",
    "report.txt",
    "syft.cdx.json",
    "syft.json",
)


def sha512_file(path, chunk_size=1024 * 1024):
    """Compute hex SHA-512 digest of a file incrementally without buffering all bytes."""
    hasher = hashlib.sha512()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _safe_artifact_path(run_dir, relpath):
    """Validate relative artifact path inside run_dir; reject traversal and absolute paths."""
    if not isinstance(relpath, str) or not relpath.strip() or "\\" in relpath or relpath.startswith("/"):
        return None
    candidate = Path(relpath)
    if candidate.is_absolute() or any(part in ("", ".", "..") for part in candidate.parts):
        return None
    root = Path(run_dir).resolve()
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return None
    return resolved


def build_integrity_manifest(run_dir, artifacts=None):
    """Build a deterministic SHA-512 integrity manifest for generated artifacts."""
    root = Path(run_dir)
    if artifacts is None:
        names = [name for name in sorted(_STANDARD_ARTIFACTS) if (root / name).is_file()]
    else:
        if not isinstance(artifacts, (list, tuple)) or not artifacts:
            raise ValueError("Manifest artifacts list must be non-empty")
        names = sorted(dict.fromkeys(artifacts))
    entries = []
    for relpath in names:
        target = _safe_artifact_path(root, relpath)
        if target is None:
            raise ValueError(f"Unsafe artifact path in integrity manifest: {relpath!r}")
        if not target.is_file():
            raise ValueError(f"Missing artifact for integrity manifest: {relpath}")
        entries.append({
            "artifact": relpath,
            "algorithm": "sha512",
            "digest": sha512_file(target),
            "size_bytes": target.stat().st_size,
        })
    if not entries:
        raise ValueError("No generated artifacts found to record in integrity manifest")
    return {
        "schema_version": 1,
        "collector_version": VERSION,
        "created_at": now(),
        "algorithm": "sha512",
        "scope": "Generated artifact integrity only; separate from package identity and SHA-256 OSV/GUAC provenance",
        "artifacts": entries,
    }


def write_integrity_manifest(run_dir, artifacts=None, *, manifest_name="artifact-integrity.json"):
    """Write an artifact SHA-512 integrity manifest inside run_dir and return its payload."""
    manifest = build_integrity_manifest(run_dir, artifacts=artifacts)
    write_json(Path(run_dir) / manifest_name, manifest)
    return manifest


def verify_integrity_manifest(run_dir, manifest_path=None, expected_artifacts=None):
    """Verify generated artifacts against a SHA-512 integrity manifest without failing silently."""
    if expected_artifacts is not None and not isinstance(expected_artifacts, (list, tuple, set, frozenset)):
        raise ValueError("expected_artifacts must be a collection of artifact paths")
    root = Path(run_dir)
    manifest_file = Path(manifest_path) if manifest_path is not None else (root / "artifact-integrity.json")
    if not manifest_file.is_file():
        return {
            "verified": False,
            "status": "manifest_missing",
            "manifest": str(manifest_file),
            "failures": [{"artifact": None, "status": "manifest_missing", "reason": "Integrity manifest file not found"}],
            "results": [],
        }
    try:
        manifest = read_json(manifest_file)
    except (ValueError, OSError) as exc:
        return {
            "verified": False,
            "status": "malformed_manifest",
            "manifest": str(manifest_file),
            "failures": [{"artifact": None, "status": "malformed_manifest", "reason": str(exc)}],
            "results": [],
        }
    if not isinstance(manifest, dict):
        return {
            "verified": False,
            "status": "malformed_manifest",
            "manifest": str(manifest_file),
            "failures": [{"artifact": None, "status": "malformed_manifest", "reason": "Manifest must be a JSON object"}],
            "results": [],
        }
    if "schema_version" in manifest and (type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1):
        return {
            "verified": False,
            "status": "malformed_manifest",
            "manifest": str(manifest_file),
            "failures": [{"artifact": None, "status": "malformed_manifest", "reason": f"Unsupported schema_version: {manifest['schema_version']!r}"}],
            "results": [],
        }
    manifest_algo = manifest.get("algorithm")
    if manifest_algo is None or not isinstance(manifest_algo, str) or not manifest_algo.strip():
        return {
            "verified": False,
            "status": "malformed_manifest",
            "manifest": str(manifest_file),
            "failures": [{"artifact": None, "status": "malformed_manifest", "reason": "Manifest 'algorithm' must be 'sha512'"}],
            "results": [],
        }
    if manifest_algo != "sha512":
        return {
            "verified": False,
            "status": "unsupported_algorithm",
            "manifest": str(manifest_file),
            "failures": [{"artifact": None, "status": "unsupported_algorithm", "reason": f"Unsupported algorithm: {manifest_algo}"}],
            "results": [],
        }
    raw_entries = manifest.get("artifacts")
    if not isinstance(raw_entries, list) or not raw_entries:
        return {
            "verified": False,
            "status": "malformed_manifest",
            "manifest": str(manifest_file),
            "failures": [{"artifact": None, "status": "malformed_manifest", "reason": "Manifest 'artifacts' must be a non-empty list"}],
            "results": [],
        }

    results = []
    failures = []
    seen_artifacts = set()
    for entry in raw_entries:
        if not isinstance(entry, dict):
            failure = {"artifact": None, "status": "malformed_manifest", "reason": "Manifest entry must be a JSON object"}
            failures.append(failure)
            results.append(failure)
            continue
        relpath = entry.get("artifact")
        target = _safe_artifact_path(root, relpath)
        if target is None:
            failure = {"artifact": relpath, "status": "unsafe_artifact_path", "reason": "Artifact path is invalid or escapes run directory"}
            failures.append(failure)
            results.append(failure)
            continue
        if relpath in seen_artifacts:
            failure = {"artifact": relpath, "status": "malformed_manifest", "reason": "Duplicate artifact entry in manifest"}
            failures.append(failure)
            results.append(failure)
            continue
        seen_artifacts.add(relpath)

        entry_algo = entry.get("algorithm")
        if entry_algo != "sha512":
            failure = {"artifact": relpath, "status": "unsupported_algorithm", "reason": f"Unsupported algorithm: {entry_algo}"}
            failures.append(failure)
            results.append(failure)
            continue
        expected_digest = entry.get("digest")
        if not isinstance(expected_digest, str) or _SHA512_RE.fullmatch(expected_digest) is None:
            failure = {"artifact": relpath, "status": "invalid_digest", "reason": "Expected 128-character hexadecimal SHA-512 digest"}
            failures.append(failure)
            results.append(failure)
            continue
        expected_size = entry.get("size_bytes")
        if type(expected_size) is not int or expected_size < 0:
            failure = {"artifact": relpath, "status": "malformed_manifest", "reason": "Manifest entry size_bytes must be a non-negative integer"}
            failures.append(failure)
            results.append(failure)
            continue
        if not target.is_file():
            failure = {"artifact": relpath, "status": "artifact_missing", "reason": "Artifact file missing"}
            failures.append(failure)
            results.append(failure)
            continue

        actual_size = target.stat().st_size
        actual_digest = sha512_file(target)
        digest_ok = hmac.compare_digest(actual_digest, expected_digest.lower())
        size_ok = actual_size == expected_size
        if not digest_ok:
            failure = {
                "artifact": relpath,
                "status": "digest_mismatch",
                "reason": "Artifact content digest mismatch" if size_ok else "Artifact truncated or modified (size and digest mismatch)",
                "expected_size": expected_size,
                "actual_size": actual_size,
            }
            failures.append(failure)
            results.append(failure)
            continue
        if not size_ok:
            failure = {
                "artifact": relpath,
                "status": "size_mismatch",
                "reason": "Artifact size mismatch",
                "expected_size": expected_size,
                "actual_size": actual_size,
            }
            failures.append(failure)
            results.append(failure)
            continue
        results.append({
            "artifact": relpath,
            "status": "verified",
            "algorithm": "sha512",
            "digest": actual_digest,
            "size_bytes": actual_size,
        })

    if expected_artifacts is not None:
        expected_list = sorted({str(name) for name in expected_artifacts})
        expected_set = set(expected_list)
        for name in expected_list:
            if name not in seen_artifacts:
                failure = {
                    "artifact": name,
                    "status": "missing_manifest_entry",
                    "reason": "Expected artifact is missing from integrity manifest",
                }
                failures.append(failure)
                results.append(failure)
        for name in sorted(seen_artifacts):
            if name not in expected_set:
                failure = {
                    "artifact": name,
                    "status": "unexpected_manifest_entry",
                    "reason": "Manifest contains unexpected artifact outside expected set",
                }
                failures.append(failure)
                results.append(failure)

    return {
        "verified": not failures,
        "status": "verified" if not failures else failures[0]["status"],
        "manifest": str(manifest_file),
        "failures": failures,
        "results": results,
    }


def _read_bounded_stream(stream, max_bytes=MAX_DOWNLOAD):
    """Read an HTTP stream incrementally while enforcing MAX_DOWNLOAD regardless of Content-Length."""
    if isinstance(stream, io.IOBase):
        chunks = []
        total = 0
        while True:
            chunk = stream.read(min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Response exceeds {max_bytes // (1024 * 1024) or 1} MiB download limit")
            chunks.append(chunk)
        return b"".join(chunks)
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Response exceeds {max_bytes // (1024 * 1024) or 1} MiB download limit")
    return data


_SHA256_HEX_RE = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
_COLLECTION_ALLOWED_HOSTS = frozenset({
    "api.deps.dev",
    "api.osv.dev",
    "api.securityscorecards.dev",
    "files.pythonhosted.org",
    "pypi.org",
    "registry.npmjs.org",
})


class _UnsafeDestinationError(ValueError):
    """Raised when a connection-time destination IP violates SSRF policy."""


def _is_blocked_ip(ip_obj):
    """Return True if an IPv4/IPv6 address (including IPv4-mapped IPv6) is non-public/unsafe."""
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        if _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _validate_http_url_with_ips(url, *, require_https=True, allowed_hosts=None, check_dns=True):
    """Validate URL policy and return (url, pinned_ips, error_reason) for connection-time pinning."""
    if not isinstance(url, str) or not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return None, None, "Malformed URL or control/whitespace characters"
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None, None, f"Malformed URL port or authority: {url}"
    scheme = parts.scheme.lower()
    if require_https and scheme != "https":
        return None, None, f"Blocked non-HTTPS URL scheme: {url}"
    if scheme not in ("http", "https"):
        return None, None, f"Unsupported URL scheme: {url}"
    if parts.username is not None or parts.password is not None:
        return None, None, f"URL userinfo is not permitted: {url}"
    if port is not None:
        return None, None, f"Explicit URL port is not permitted: {url}"
    if parts.fragment:
        return None, None, f"URL fragment is not permitted: {url}"

    raw_host = parts.hostname or ""
    host = raw_host.rstrip(".").lower()
    if not host:
        return None, None, f"URL missing valid hostname: {url}"

    ip_literal = None
    try:
        ip_literal = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_blocked_ip(ip_literal):
            return None, None, f"Blocked non-public IP literal destination: {host}"
        pinned_ips = [str(ip_literal)]
    else:
        if (
            host == "localhost"
            or host.endswith(".localhost")
            or host.endswith(".local")
            or host.endswith(".internal")
            or "." not in host
        ):
            return None, None, f"Blocked local or internal hostname: {host}"
        pinned_ips = None

    if allowed_hosts is not None:
        normalized_allowed = {h.rstrip(".").lower() for h in allowed_hosts}
        if host not in normalized_allowed:
            return None, None, f"Target host not in allowlist: {host}"

    if check_dns and ip_literal is None and not getproxies():
        try:
            infos = socket.getaddrinfo(host, 443 if scheme == "https" else 80, type=socket.SOCK_STREAM)
        except OSError:
            infos = []
        validated_ips = []
        for _, _, _, _, sockaddr in infos:
            addr = sockaddr[0].split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if _is_blocked_ip(resolved_ip):
                return None, None, f"Blocked destination hostname resolving to non-public IP: {host}"
            norm_addr = str(resolved_ip)
            if norm_addr not in validated_ips:
                validated_ips.append(norm_addr)
        if validated_ips:
            pinned_ips = validated_ips
    return url, pinned_ips, None


def validate_http_url(url, *, require_https=True, allowed_hosts=None, check_dns=True):
    """Validate URL syntax, scheme, host allowlist, literal IP ranges, and resolved DNS destinations."""
    valid_url, _, err = _validate_http_url_with_ips(
        url,
        require_https=require_https,
        allowed_hosts=allowed_hosts,
        check_dns=check_dns,
    )
    return valid_url, err


def _pinned_create_connection(pinned_ips=None, *, check_dns=True):
    """Return a socket-creation callable that connects strictly to validated numeric IPs without re-resolving DNS."""
    def create_conn(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
        host, port = address
        clean_host = (host or "").rstrip(".").lower()
        ips_to_try = list(pinned_ips) if pinned_ips else None
        if not ips_to_try:
            try:
                lit = ipaddress.ip_address(clean_host.split("%", 1)[0])
                ips_to_try = [str(lit)]
            except ValueError:
                infos = socket.getaddrinfo(clean_host, port, 0, socket.SOCK_STREAM)
                ips_to_try = []
                for _, _, _, _, sa in infos:
                    ip_str = sa[0].split("%", 1)[0]
                    if ip_str not in ips_to_try:
                        ips_to_try.append(ip_str)
        if not ips_to_try:
            raise OSError(f"No valid address resolved for {host}")

        # Verify every candidate address against IP policy right before TCP connect.
        sockaddrs = []
        for ip_str in ips_to_try:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise _UnsafeDestinationError(f"Invalid resolved IP address for {host}: {ip_str}") from exc
            if check_dns and _is_blocked_ip(ip_obj):
                raise _UnsafeDestinationError(f"Blocked non-public destination IP {ip_str} for {host}")
            resolved = socket.getaddrinfo(ip_str, port, 0, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)
            sockaddrs.extend(resolved)

        last_err = None
        for af, socktype, proto, _, sa in sockaddrs:
            sock = None
            try:
                sock = socket.socket(af, socktype, proto)
                if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(timeout)
                if source_address:
                    sock.bind(source_address)
                sock.connect(sa)
                return sock
            except OSError as exc:
                last_err = exc
                if sock is not None:
                    sock.close()
        if last_err is not None:
            raise last_err
        raise OSError(f"Failed connecting to {host}")

    return create_conn


def _build_pinned_opener(pinned_ips=None, *, check_dns=True):
    """Build a non-redirecting urllib opener pinning TCP sockets to validated IPs while preserving TLS SNI/cert verification."""
    connector = _pinned_create_connection(pinned_ips, check_dns=check_dns)

    class _PinnedHTTPConnection(http.client.HTTPConnection):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._create_connection = connector

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._create_connection = connector

    class _PinnedHTTPHandler(HTTPHandler):
        def http_open(self, req):
            return self.do_open(_PinnedHTTPConnection, req)

    class _PinnedHTTPSHandler(HTTPSHandler):
        def __init__(self):
            super().__init__(context=ssl.create_default_context())

        def https_open(self, req):
            return self.do_open(_PinnedHTTPSConnection, req, context=self._context)

    return build_opener(_NoRedirectHandler, ProxyHandler({}), _PinnedHTTPHandler, _PinnedHTTPSHandler)


_SENSITIVE_REDIRECT_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})


def _normalized_origin(url):
    """Return normalized (scheme, host, effective_port) origin tuple for HTTP(S) URLs."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else (80 if scheme == "http" else None)
    return scheme, host, port


def _strip_sensitive_cross_origin_headers(headers, current_url, target_url):
    """Strip sensitive auth/cookie headers case-insensitively when redirecting across normalized origins."""
    if _normalized_origin(current_url) == _normalized_origin(target_url):
        return
    for name in [key for key in headers if key.lower() in _SENSITIVE_REDIRECT_HEADERS]:
        headers.pop(name, None)


def _validate_redirect_with_ips(current_url, location, *, require_https=True, allowed_hosts=None, check_dns=True):
    """Resolve and validate redirect target, returning (target_url, pinned_ips, err)."""
    if not isinstance(location, str) or not location.strip():
        return None, None, "Redirect missing Location header"
    target = urljoin(current_url, location.strip())
    src_scheme = urlsplit(current_url).scheme.lower()
    dst_scheme = urlsplit(target).scheme.lower()
    if src_scheme == "https" and dst_scheme != "https":
        return None, None, f"Blocked HTTPS protocol downgrade redirect: {target}"
    return _validate_http_url_with_ips(
        target,
        require_https=require_https,
        allowed_hosts=allowed_hosts,
        check_dns=check_dns,
    )


def _validate_redirect(current_url, location, *, require_https=True, allowed_hosts=None, check_dns=True):
    """Resolve and validate redirect target against the centralized destination policy."""
    target, _, err = _validate_redirect_with_ips(
        current_url,
        location,
        require_https=require_https,
        allowed_hosts=allowed_hosts,
        check_dns=check_dns,
    )
    return target, err


def _retry_after_seconds(headers, default_delay, max_delay=10.0):
    """Parse numeric Retry-After headers safely with an explicit upper bound."""
    if headers is None:
        return min(default_delay, max_delay)
    raw = headers.get("Retry-After") if hasattr(headers, "get") else None
    if raw is None:
        return min(default_delay, max_delay)
    try:
        delay = float(str(raw).strip())
    except ValueError:
        return min(default_delay, max_delay)
    if not math.isfinite(delay) or delay < 0:
        return min(default_delay, max_delay)
    return min(delay, max_delay)


class HTTP:
    """Preserve response bytes, cache provenance, safe redirects, and bounded retries."""
    def __init__(
        self,
        root,
        *,
        timeout=30,
        max_retries=3,
        max_redirects=5,
        max_cache_age=None,
        allow_cached_errors=True,
        allowed_hosts=None,
        allowed_redirect_hosts=None,
        require_https=True,
        check_dns=True,
        max_download=MAX_DOWNLOAD,
        max_retry_delay=10.0,
    ):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.max_retries = max_retries
        self.max_redirects = max_redirects
        self.max_cache_age = max_cache_age
        self.allow_cached_errors = allow_cached_errors
        self.allowed_hosts = allowed_hosts
        self.allowed_redirect_hosts = allowed_redirect_hosts if allowed_redirect_hosts is not None else allowed_hosts
        self.require_https = require_https
        self.check_dns = check_dns
        self.max_download = max_download
        self.max_retry_delay = max_retry_delay
        self.cache_events = []

    def _cache_key(self, method, url, body, headers):
        header_bytes = json.dumps(sorted((k.lower(), v) for k, v in headers.items())).encode("utf-8")
        return digest(method.encode("utf-8") + b"\0" + url.encode("utf-8") + b"\0" + header_bytes + b"\0" + (body or b""))

    def _age_seconds(self, collected_at):
        if not isinstance(collected_at, str) or not collected_at.strip():
            return None
        try:
            dt = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).total_seconds())

    def _validate_cache_entry(self, meta_path, data_path, expected_url):
        """Validate cached JSON metadata schema, types, URL identity, and SHA-256 body checksum."""
        try:
            meta = read_json(meta_path)
        except (ValueError, OSError) as exc:
            return None, None, f"malformed_cache_json: {exc}"
        if not isinstance(meta, dict):
            return None, None, "malformed_cache_schema"
        if meta.get("url") != expected_url:
            return None, None, "cache_url_mismatch"
        sha = meta.get("sha256")
        if not isinstance(sha, str) or _SHA256_HEX_RE.fullmatch(sha) is None:
            return None, None, "invalid_cache_sha256"
        if "error" not in meta or (meta["error"] is not None and not isinstance(meta["error"], str)):
            return None, None, "invalid_cache_error_field"
        if "http_status" not in meta or (meta["http_status"] is not None and type(meta["http_status"]) is not int):
            return None, None, "invalid_cache_http_status"
        if not isinstance(meta.get("response_file"), str) or not meta["response_file"]:
            return None, None, "invalid_cache_response_file"
        if not data_path.is_file():
            return None, None, "missing_cache_body"
        data = data_path.read_bytes()
        if digest(data) != sha.lower():
            return None, None, "cache_checksum_mismatch"
        return data, meta, None

    def _validate_cached_security_policy(self, url, meta):
        """Re-validate cached URL, final_url, and every intermediate redirect_chain hop against active HTTP policy."""
        _, url_err = validate_http_url(
            url,
            require_https=self.require_https,
            allowed_hosts=self.allowed_hosts,
            check_dns=False,
        )
        if url_err is not None:
            return url_err
        if "final_url" not in meta or not isinstance(meta["final_url"], str) or not meta["final_url"].strip():
            return "malformed_cache_final_url"
        cached_final = meta["final_url"]
        if "redirect_chain" not in meta or not isinstance(meta["redirect_chain"], list):
            return "malformed_cache_redirect_chain"
        chain = meta["redirect_chain"]
        if not chain:
            if cached_final != url:
                return "malformed_cache_redirect_chain"
            return None
        prev_url = url
        for hop_entry in chain:
            if not isinstance(hop_entry, dict):
                return "malformed_cache_redirect_chain"
            if "from" in hop_entry and hop_entry["from"] != prev_url:
                return "malformed_cache_redirect_chain"
            hop_to = hop_entry.get("to")
            if not isinstance(hop_to, str) or not hop_to.strip():
                return "malformed_cache_redirect_chain"
            resolved_hop, redir_err = _validate_redirect(
                prev_url,
                hop_to,
                require_https=self.require_https,
                allowed_hosts=self.allowed_redirect_hosts,
                check_dns=False,
            )
            if redir_err is not None:
                return redir_err
            prev_url = resolved_hop
        if cached_final != prev_url:
            return "malformed_cache_redirect_chain"
        return None

    def _open_once(self, req, *, pinned_ips=None):
        if urlopen is not _STDLIB_URLOPEN:
            return urlopen(req, timeout=self.timeout)
        if getproxies():
            return _NO_REDIRECT_OPENER.open(req, timeout=self.timeout)
        return _build_pinned_opener(pinned_ips, check_dns=self.check_dns).open(req, timeout=self.timeout)

    def fetch(self, url, payload=None, *, headers=None):
        body = None if payload is None else json.dumps(payload, sort_keys=True).encode("utf-8")
        method = "GET" if body is None else "POST"
        req_headers = {"User-Agent": f"bear-inherited-risk-pilot/{VERSION}", "Accept": "application/json"}
        if body is not None:
            req_headers["Content-Type"] = "application/json"
        if isinstance(headers, dict):
            for hk, hv in headers.items():
                if isinstance(hk, str) and isinstance(hv, str):
                    req_headers[hk] = hv

        key = self._cache_key(method, url, body, req_headers)
        meta_path = self.root / (key + ".json")
        data_path = self.root / (key + ".body")
        legacy_key = digest(url.encode("utf-8") + b"\0" + (body or b""))
        legacy_meta_path = self.root / (legacy_key + ".json")
        legacy_data_path = self.root / (legacy_key + ".body")
        active_meta_path = meta_path if meta_path.exists() else (legacy_meta_path if legacy_meta_path.exists() and not headers else None)
        active_data_path = data_path if meta_path.exists() else (legacy_data_path if active_meta_path is not None else None)
        if active_meta_path is not None:
            data, meta, cache_err = self._validate_cache_entry(active_meta_path, active_data_path, url)
            if cache_err is not None:
                self.cache_events.append({
                    "url": url,
                    "cache_key": active_meta_path.stem,
                    "cached": False,
                    "cache_rejected_reason": cache_err,
                    "age_seconds": None,
                    "status": None,
                    "error": cache_err,
                    "failure_kind": "cache_validation_error",
                })
            else:
                age = self._age_seconds(meta.get("collected_at"))
                stale = self.max_cache_age is not None and (age is None or age > self.max_cache_age)
                errored = meta.get("error") is not None
                policy_err = self._validate_cached_security_policy(url, meta)
                if policy_err is not None:
                    self.cache_events.append({
                        "url": url,
                        "cache_key": active_meta_path.stem,
                        "cached": False,
                        "cache_rejected_reason": policy_err,
                        "age_seconds": age,
                        "status": None,
                        "error": policy_err,
                        "failure_kind": "cache_policy_rejected",
                    })
                elif (self.allow_cached_errors or not errored) and not stale:
                    self.cache_events.append({
                        "url": url,
                        "cache_key": active_meta_path.stem,
                        "cached": True,
                        "age_seconds": age,
                        "status": meta.get("http_status"),
                        "error": meta.get("error"),
                        "failure_kind": meta.get("failure_kind"),
                    })
                    return data, meta

        valid_initial, initial_pinned_ips, url_err = _validate_http_url_with_ips(
            url,
            require_https=self.require_https,
            allowed_hosts=self.allowed_hosts,
            check_dns=self.check_dns,
        )
        if valid_initial is None:
            meta = {
                "url": url,
                "final_url": url,
                "method": method,
                "source": (urlsplit(url).hostname or "").rstrip(".").lower() or None,
                "request": payload,
                "collected_at": now(),
                "http_status": None,
                "error": url_err,
                "failure_kind": "unsafe_url",
                "attempts": 0,
                "redirect_chain": [],
                "sha256": digest(b""),
                "response_file": data_path.name,
            }
            data_path.write_bytes(b"")
            write_json(meta_path, meta)
            self.cache_events.append({
                "url": url,
                "cache_key": key,
                "cached": False,
                "age_seconds": 0.0,
                "status": None,
                "error": url_err,
                "failure_kind": "unsafe_url",
            })
            return b"", meta

        data = b""
        status, error, failure_kind = None, None, None
        redirect_chain = []
        final_url = url
        attempts = 0
        for attempt in range(self.max_retries):
            attempts = attempt + 1
            current_url = url
            current_pinned_ips = initial_pinned_ips
            current_method = method
            current_body = body
            current_headers = dict(req_headers)
            redirect_chain = []
            retry_delay = 2 ** attempt
            should_retry = False
            try:
                for hop in range(self.max_redirects + 1):
                    req = Request(current_url, data=current_body, headers=current_headers, method=current_method)
                    try:
                        with self._open_once(req, pinned_ips=current_pinned_ips) as response:
                            resp_status = getattr(response, "status", 200)
                            if resp_status in _REDIRECT_STATUSES:
                                resp_headers = getattr(response, "headers", {})
                                target, target_pinned_ips, redir_err = _validate_redirect_with_ips(
                                    current_url,
                                    resp_headers.get("Location") if hasattr(resp_headers, "get") else None,
                                    require_https=self.require_https,
                                    allowed_hosts=self.allowed_redirect_hosts,
                                    check_dns=self.check_dns,
                                )
                                if redir_err is not None:
                                    status, error, failure_kind = resp_status, redir_err, "unsafe_redirect"
                                    final_url = current_url
                                    break
                                if hop >= self.max_redirects:
                                    status, error, failure_kind = resp_status, "Maximum redirect limit exceeded", "redirect_limit_exceeded"
                                    final_url = current_url
                                    break
                                redirect_chain.append({"from": current_url, "to": target, "status": resp_status})
                                if resp_status in (301, 302, 303):
                                    current_method = "GET"
                                    current_body = None
                                    current_headers.pop("Content-Type", None)
                                _strip_sensitive_cross_origin_headers(current_headers, current_url, target)
                                current_url = target
                                current_pinned_ips = target_pinned_ips
                                continue
                            status = resp_status
                            final_url = current_url
                            data = _read_bounded_stream(response, self.max_download)
                            error, failure_kind = None, None
                            break
                    except HTTPError as exc:
                        if exc.code in _REDIRECT_STATUSES:
                            target, target_pinned_ips, redir_err = _validate_redirect_with_ips(
                                current_url,
                                exc.headers.get("Location") if exc.headers is not None else None,
                                require_https=self.require_https,
                                allowed_hosts=self.allowed_redirect_hosts,
                                check_dns=self.check_dns,
                            )
                            if redir_err is not None:
                                status, error, failure_kind, data = exc.code, redir_err, "unsafe_redirect", b""
                                final_url = current_url
                                break
                            if hop >= self.max_redirects:
                                status, error, failure_kind, data = exc.code, "Maximum redirect limit exceeded", "redirect_limit_exceeded", b""
                                final_url = current_url
                                break
                            redirect_chain.append({"from": current_url, "to": target, "status": exc.code})
                            if exc.code in (301, 302, 303):
                                current_method = "GET"
                                current_body = None
                                current_headers.pop("Content-Type", None)
                            _strip_sensitive_cross_origin_headers(current_headers, current_url, target)
                            current_url = target
                            current_pinned_ips = target_pinned_ips
                            continue
                        status = exc.code
                        final_url = current_url
                        data = _read_bounded_stream(exc, self.max_download)
                        error = f"HTTP {status}"
                        if status == 429:
                            failure_kind = "rate_limited"
                            retry_delay = _retry_after_seconds(exc.headers, retry_delay, self.max_retry_delay)
                            should_retry = True
                        elif status >= 500:
                            failure_kind = "unavailable"
                            should_retry = True
                        elif status == 404:
                            failure_kind = "not_found"
                        elif status in (401, 403):
                            failure_kind = "auth_error"
                        else:
                            failure_kind = "client_error"
                        break
            except _UnsafeDestinationError as exc:
                status = None
                error = str(exc)
                failure_kind = "unsafe_redirect" if redirect_chain else "unsafe_url"
                data = b""
                final_url = current_url
                should_retry = False
            except ValueError as exc:
                status, error, failure_kind, data = None, str(exc), "oversized_response", b""
                final_url = current_url
                should_retry = False
            except TimeoutError as exc:
                status, error, failure_kind, data = None, str(exc) or "Request timed out", "timeout", b""
                final_url = current_url
                should_retry = True
            except (URLError, OSError) as exc:
                msg = str(exc)
                status, error, data = None, msg, b""
                final_url = current_url
                failure_kind = "timeout" if "timed out" in msg.lower() else "network_error"
                should_retry = True
            if not should_retry or attempt >= self.max_retries - 1:
                break
            time.sleep(min(retry_delay, self.max_retry_delay))

        meta = {
            "url": url,
            "final_url": final_url,
            "method": method,
            "source": (urlsplit(final_url).hostname or "").rstrip(".").lower() or None,
            "request": payload,
            "collected_at": now(),
            "http_status": status,
            "error": error,
            "failure_kind": failure_kind,
            "attempts": attempts,
            "redirect_chain": redirect_chain,
            "sha256": digest(data),
            "response_file": data_path.name,
        }
        data_path.write_bytes(data)
        write_json(meta_path, meta)
        self.cache_events.append({
            "url": url,
            "cache_key": key,
            "cached": False,
            "age_seconds": 0.0,
            "status": status,
            "error": error,
            "failure_kind": failure_kind,
        })
        return data, meta

    def json(self, url, payload=None, *, headers=None):
        if headers is None:
            data, meta = self.fetch(url, payload)
        else:
            data, meta = self.fetch(url, payload, headers=headers)
        if meta.get("error"):
            return {
                "status": "not_found" if meta.get("http_status") == 404 else "error",
                "failure_kind": meta.get("failure_kind") or ("not_found" if meta.get("http_status") == 404 else "error"),
                "evidence": meta,
                "data": None,
            }
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeError):
            return {"status": "invalid", "failure_kind": "malformed_json", "evidence": meta, "data": None}
        return {"status": "ok", "failure_kind": None, "evidence": meta, "data": parsed}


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


_VERIFIED_MAPPING_PROVENANCES = frozenset({
    "PYPI_PUBLISH_ATTESTATION",
    "SLSA_ATTESTATION",
    "COSIGN_ATTESTATION",
    "NPM_PROVENANCE",
    "VERIFIED",
})


def repository_mapping(metadata):
    """Model explicit package-to-source associations with confidence and ambiguity provenance."""
    if not isinstance(metadata, dict) or metadata.get("status") != "ok" or not isinstance(metadata.get("data"), dict):
        return {
            "status": "unknown",
            "confidence": "unknown",
            "repository": None,
            "reason": "metadata_unavailable",
            "candidates": [],
        }
    related_list = metadata["data"].get("relatedProjects", [])
    if not isinstance(related_list, list):
        return {
            "status": "invalid",
            "confidence": "invalid",
            "repository": None,
            "reason": "malformed_related_projects",
            "candidates": [],
        }

    candidates = []
    for related in related_list:
        if not isinstance(related, dict) or related.get("relationType") != "SOURCE_REPO":
            continue
        project_key = related.get("projectKey")
        raw_repo = project_key.get("id") if isinstance(project_key, dict) else None
        canon_repo = canonical_github_repo(raw_repo)
        raw_prov = related.get("relationProvenance", "UNKNOWN")
        provenance = raw_prov if isinstance(raw_prov, str) and raw_prov.strip() else "UNKNOWN"
        if canon_repo is None:
            cand_conf = "invalid"
        elif provenance in _VERIFIED_MAPPING_PROVENANCES:
            cand_conf = "verified"
        else:
            cand_conf = "inferred"
        candidates.append({
            "repository": canon_repo,
            "raw_repository": raw_repo,
            "provenance": provenance,
            "evidence_source": "deps.dev_SOURCE_REPO",
            "confidence": cand_conf,
        })

    if not candidates:
        return {
            "status": "missing",
            "confidence": "missing",
            "repository": None,
            "reason": "no_source_repo_relation",
            "candidates": [],
        }

    valid_repos = {c["repository"] for c in candidates if c["repository"] is not None}
    has_invalid = any(c["repository"] is None for c in candidates)
    has_verified = any(c["confidence"] == "verified" for c in candidates)
    if len(valid_repos) > 1:
        confidence = "conflicting" if has_verified else "ambiguous"
        return {
            "status": "ambiguous",
            "confidence": confidence,
            "repository": None,
            "reason": "multiple_source_repositories",
            "candidates": candidates,
        }
    if len(valid_repos) == 1:
        repo = next(iter(valid_repos))
        if has_invalid:
            return {
                "status": "ambiguous",
                "confidence": "conflicting",
                "repository": None,
                "reason": "conflicting_valid_and_invalid_candidates",
                "candidates": candidates,
            }
        if has_verified:
            return {
                "status": "verified",
                "confidence": "verified",
                "repository": repo,
                "reason": "verified_source_attestation",
                "candidates": candidates,
            }
        return {
            "status": "inferred",
            "confidence": "inferred",
            "repository": repo,
            "reason": "unverified_registry_metadata",
            "candidates": candidates,
        }
    return {
        "status": "invalid",
        "confidence": "invalid",
        "repository": None,
        "reason": "invalid_repository_identifier",
        "candidates": candidates,
    }


def usable_mapping_repository(mapping, *, allow_inferred=True):
    """Return (canonical_repo, None) when mapping is eligible, enforcing verified provenance if allow_inferred=False."""
    if not isinstance(mapping, dict):
        return None, "malformed_mapping"
    status = mapping.get("status")
    confidence = mapping.get("confidence")
    blocked_states = {"ambiguous", "conflicting", "invalid", "missing", "unknown"}
    if status in blocked_states:
        return None, f"non_usable_mapping_status_{status}"
    if confidence in blocked_states:
        return None, f"non_usable_mapping_confidence_{confidence}"
    if not allow_inferred and (status == "inferred" or confidence == "inferred"):
        return None, "unverified_inferred_mapping"
    repo = mapping.get("repository")
    if repo is None:
        return None, "missing_mapping_repository"
    canon_repo = canonical_github_repo(repo)
    if canon_repo is None:
        return None, "invalid_repository_identifier"

    candidates = mapping.get("candidates")
    has_verified_provenance = False
    if candidates is not None and not isinstance(candidates, list):
        return None, "malformed_mapping_candidate"
    if isinstance(candidates, list) and candidates:
        cand_repos = set()
        for item in candidates:
            if not isinstance(item, dict):
                return None, "malformed_mapping_candidate"
            cand_raw = item.get("repository")
            cand_canon = canonical_github_repo(cand_raw)
            if cand_canon is None:
                return None, "conflicting_invalid_mapping_candidate"
            cand_repos.add(cand_canon)
            prov = item.get("provenance")
            if isinstance(prov, str) and prov.strip() in _VERIFIED_MAPPING_PROVENANCES:
                has_verified_provenance = True
        if len(cand_repos) > 1 or cand_repos != {canon_repo}:
            return None, "conflicting_mapping_candidates"

    if not allow_inferred:
        if status not in ("verified", "mapped"):
            return None, f"non_usable_mapping_status_{status}"
        if confidence is not None and confidence != "verified":
            return None, f"non_usable_mapping_confidence_{confidence}"
        if not isinstance(candidates, list) or not candidates:
            return None, "missing_verified_mapping_candidates"
        if not has_verified_provenance:
            return None, "unverified_mapping_provenance"
    return canon_repo, None


def analysis_mapping_attribution(mapping):
    """Classify mapping provenance for analysis while preventing inferred mappings from producing verified Scorecard attribution.

    Returns a dict with:
      - tier: verified | inferred | legacy_unverified | legacy_no_provenance | ambiguous | conflicting | invalid | missing | unknown
      - analysis_repository: canonical GitHub repo eligible for analysis attribution (None for inferred/blocked/missing)
      - exploratory_repository: canonical GitHub repo for inferred exploratory tracking, else None
      - provenance_verified: True only for positively verified mappings
    """
    if not isinstance(mapping, dict):
        return {"tier": "unknown", "analysis_repository": None, "exploratory_repository": None, "provenance_verified": False}
    status = mapping.get("status") if isinstance(mapping.get("status"), str) else "unknown"
    confidence = mapping.get("confidence") if isinstance(mapping.get("confidence"), str) else None
    blocked_tier = None
    if confidence == "conflicting":
        blocked_tier = "conflicting"
    elif status in ("ambiguous", "conflicting") or confidence in ("ambiguous", "conflicting"):
        blocked_tier = status if status in ("ambiguous", "conflicting") else confidence
    elif status in ("invalid", "missing", "unknown") or confidence in ("invalid", "missing", "unknown"):
        blocked_tier = status if status in ("invalid", "missing", "unknown") else confidence

    canon_repo, _ = usable_mapping_repository(mapping, allow_inferred=True)
    if canon_repo is None:
        return {
            "tier": blocked_tier or "invalid",
            "analysis_repository": None,
            "exploratory_repository": None,
            "provenance_verified": False,
        }

    candidates = mapping.get("candidates")
    has_candidates = isinstance(candidates, list) and len(candidates) > 0
    has_verified_cand = any(
        isinstance(c, dict)
        and isinstance(c.get("provenance"), str)
        and c["provenance"].strip() in _VERIFIED_MAPPING_PROVENANCES
        for c in (candidates or [])
    )

    if status == "inferred" or confidence == "inferred":
        return {
            "tier": "inferred",
            "analysis_repository": None,
            "exploratory_repository": canon_repo,
            "provenance_verified": False,
        }
    if status == "verified":
        if has_candidates and not has_verified_cand:
            return {
                "tier": "inferred",
                "analysis_repository": None,
                "exploratory_repository": canon_repo,
                "provenance_verified": False,
            }
        return {
            "tier": "verified",
            "analysis_repository": canon_repo,
            "exploratory_repository": None,
            "provenance_verified": True,
        }
    if status == "mapped":
        if has_candidates and has_verified_cand:
            return {
                "tier": "verified",
                "analysis_repository": canon_repo,
                "exploratory_repository": None,
                "provenance_verified": True,
            }
        if has_candidates:
            return {
                "tier": "legacy_unverified",
                "analysis_repository": canon_repo,
                "exploratory_repository": None,
                "provenance_verified": False,
            }
        return {
            "tier": "legacy_no_provenance",
            "analysis_repository": canon_repo,
            "exploratory_repository": None,
            "provenance_verified": False,
        }
    return {
        "tier": "unknown",
        "analysis_repository": None,
        "exploratory_repository": None,
        "provenance_verified": False,
    }


def summarize_source_mappings(packages):
    """Summarize verified, inferred, legacy, ambiguous, conflicting, invalid, missing, and shared repository mappings."""
    status_counts = Counter()
    confidence_counts = Counter()
    verification_tier_counts = Counter()
    repo_to_packages = {}
    exploratory_repo_to_packages = {}
    ambiguous_packages = []
    for identifier, pkg in sorted(packages.items()):
        if not isinstance(pkg, dict):
            continue
        mapping = pkg.get("mapping")
        if not isinstance(mapping, dict):
            status_counts["unknown"] += 1
            confidence_counts["unknown"] += 1
            verification_tier_counts["unknown"] += 1
            continue
        status = mapping.get("status") if isinstance(mapping.get("status"), str) else "unknown"
        confidence = mapping.get("confidence") if isinstance(mapping.get("confidence"), str) else status
        status_counts[status] += 1
        confidence_counts[confidence] += 1
        attr = analysis_mapping_attribution(mapping)
        verification_tier_counts[attr["tier"]] += 1
        if attr["analysis_repository"] is not None:
            repo_to_packages.setdefault(attr["analysis_repository"], []).append(identifier)
        elif attr["exploratory_repository"] is not None:
            exploratory_repo_to_packages.setdefault(attr["exploratory_repository"], []).append(identifier)
        elif status in ("ambiguous", "conflicting") or confidence in ("ambiguous", "conflicting"):
            candidates = mapping.get("candidates") if isinstance(mapping.get("candidates"), list) else []
            ambiguous_packages.append({
                "package": identifier,
                "status": status,
                "confidence": confidence,
                "candidates": sorted({
                    c.get("repository") for c in candidates if isinstance(c, dict) and isinstance(c.get("repository"), str)
                }),
            })
    shared_repositories = [
        {"repository": repo, "package_count": len(pkgs), "packages": pkgs}
        for repo, pkgs in sorted(repo_to_packages.items())
        if len(pkgs) > 1
    ]
    exploratory_inferred_repositories = [
        {"repository": repo, "package_count": len(pkgs), "packages": pkgs}
        for repo, pkgs in sorted(exploratory_repo_to_packages.items())
    ]
    return {
        "status_counts": dict(sorted(status_counts.items())),
        "confidence_counts": dict(sorted(confidence_counts.items())),
        "verification_tier_counts": dict(sorted(verification_tier_counts.items())),
        "one_to_many_ambiguous_packages": ambiguous_packages,
        "many_to_one_shared_repositories": shared_repositories,
        "exploratory_inferred_repositories": exploratory_inferred_repositories,
    }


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
    """Normalize supported GitHub repository URL variants while preserving owner/repo casing."""
    if not isinstance(name, str):
        return None
    text = name.strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    lower = text.lower()
    for prefix in ("git+https://", "https://", "http://", "git://"):
        if lower.startswith(prefix):
            text = text[len(prefix):]
            break
    else:
        if "://" in text:
            return None
    if "?" in text or "#" in text or "@" in text:
        return None
    cleaned = text.rstrip("/")
    if cleaned.lower().endswith(".git"):
        cleaned = cleaned[:-4].rstrip("/")
    if not cleaned:
        return None
    parts = cleaned.split("/")
    if len(parts) != 3:
        return None
    host, owner, repo = parts
    if host.lower() != "github.com":
        return None
    if not owner or not repo or owner in (".", "..") or repo in (".", ".."):
        return None
    if ":" in host or any(part for part in (owner, repo) if any(ch.isspace() for ch in part)):
        return None
    return f"github.com/{owner}/{repo}"


def canonical_github_repo(name):
    """Return lowercase canonical github.com/owner/repo identity, or None when invalid."""
    cleaned = clean_github_repo(name)
    return cleaned.lower() if cleaned is not None else None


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
    """Look up Scorecard with canonical repository normalization, controlled retry, and identity checks."""
    initial_repo = clean_github_repo(repo)
    canonical_repo = canonical_github_repo(repo)
    if initial_repo is None or canonical_repo is None:
        return {
            "status": "invalid",
            "evidence": {"url": None, "http_status": None, "error": "Invalid GitHub repository identifier", "collected_at": now(), "sha256": None},
            "data": None,
            "casing_recovery": {
                "attempted": False,
                "retry_attempted": False,
                "selected": "initial",
                "selection_reason": "invalid_repository_identifier",
                "input_repository": repo,
                "initial_repository": None,
                "canonical_repository": None,
                "initial_result": None,
                "get_project_status": None,
                "get_project_evidence": None,
                "original_repository": None,
                "retry_result": None,
            },
        }

    initial = http.json(scorecard_url(initial_repo))
    initial_result = scorecard_result_summary(initial)
    if initial["status"] not in ("ok", "not_found"):
        return {
            **initial,
            "casing_recovery": {
                "attempted": False,
                "retry_attempted": False,
                "selected": "initial",
                "selection_reason": "initial_error_not_retried",
                "input_repository": repo,
                "initial_repository": initial_repo,
                "canonical_repository": canonical_repo,
                "initial_result": initial_result,
                "get_project_status": None,
                "get_project_evidence": None,
                "original_repository": None,
                "retry_result": None,
            },
        }

    initial_valid = True
    initial_validation_reason = None
    if initial["status"] == "ok":
        initial_valid, initial_validation_reason = valid_scorecard_candidate(initial, canonical_repo)

    project_response = http.json(project_url(canonical_repo))
    original_repo = original_repository_name(project_response)
    retry_repo = None
    if original_repo is not None:
        if original_repo.lower() == canonical_repo and original_repo != initial_repo:
            retry_repo = original_repo
    elif initial_repo != canonical_repo and (not initial_valid or initial["status"] == "not_found"):
        retry_repo = canonical_repo

    if retry_repo is None:
        if original_repo is not None and original_repo.lower() != canonical_repo:
            reason = "canonical_repository_mismatch"
        elif original_repo is None and (project_response["status"] != "ok" or original_repo is None):
            reason = "canonical_repository_unavailable"
        else:
            reason = "canonical_repository_identical"
        out_initial = initial
        if initial["status"] == "ok" and not initial_valid:
            out_initial = {**initial, "status": "invalid", "validation_error": initial_validation_reason}
            reason = f"initial_{initial_validation_reason}"
        return {
            **out_initial,
            "casing_recovery": {
                "attempted": True,
                "retry_attempted": False,
                "selected": "initial",
                "selection_reason": reason,
                "input_repository": repo,
                "initial_repository": initial_repo,
                "canonical_repository": canonical_repo,
                "initial_result": initial_result,
                "get_project_status": project_response["status"],
                "get_project_evidence": project_response["evidence"],
                "original_repository": original_repo,
                "retry_result": None,
            },
        }

    retry = http.json(scorecard_url(retry_repo))
    retry_result = scorecard_result_summary(retry)
    effective, selected, reason = select_scorecard_response(initial, retry, initial_repo, retry_repo)
    if selected == "initial" and initial["status"] == "ok" and not initial_valid:
        effective = {**effective, "status": "invalid", "validation_error": initial_validation_reason}
    return {
        **effective,
        "casing_recovery": {
            "attempted": True,
            "retry_attempted": True,
            "selected": selected,
            "selection_reason": reason,
            "input_repository": repo,
            "initial_repository": initial_repo,
            "canonical_repository": canonical_repo,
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


def parse_wheel_metadata_bytes(raw_bytes, *, max_bytes=MAX_WHEEL_METADATA_BYTES):
    """Parse PyPI METADATA bytes statically without executing package code."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) > max_bytes:
        raise ValueError("Wheel METADATA exceeds bounded size limit")
    try:
        raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Wheel METADATA must be valid UTF-8") from exc
    msg = BytesParser().parsebytes(raw_bytes)
    pkg_name = msg.get("Name")
    pkg_version = msg.get("Version")
    if not isinstance(pkg_name, str) or not pkg_name.strip() or not isinstance(pkg_version, str) or not pkg_version.strip():
        raise ValueError("Wheel METADATA is missing Name or Version")
    return {
        "name": pkg_name.strip(),
        "version": pkg_version.strip(),
        "requires_python": msg.get("Requires-Python"),
        "requires_dist": [str(item) for item in msg.get_all("Requires-Dist", [])],
        "metadata_sha256": digest(bytes(raw_bytes)),
        "size_bytes": len(raw_bytes),
    }


def _safe_zip_member_parts(filename):
    """Validate relative POSIX archive entry path and return path segments."""
    if not isinstance(filename, str) or not filename or "\\" in filename or filename.startswith("/") or ":" in filename:
        raise ValueError("Unsafe wheel archive member path")
    normalized = filename[:-1] if filename.endswith("/") else filename
    parts = normalized.split("/")
    if not normalized or any(part in ("", ".", "..") for part in parts):
        raise ValueError("Unsafe wheel archive member path")
    return parts


def inspect_pypi_wheel_metadata(
    blob,
    *,
    expected_name=None,
    expected_version=None,
    max_download=MAX_DOWNLOAD,
    max_entries=MAX_WHEEL_ENTRIES,
    max_metadata_bytes=MAX_WHEEL_METADATA_BYTES,
    max_uncompressed_bytes=MAX_WHEEL_UNCOMPRESSED_BYTES,
    max_compression_ratio=MAX_WHEEL_COMPRESSION_RATIO,
):
    """Safely validate a wheel ZIP and extract bounded METADATA bytes without execution or extraction."""
    if not isinstance(blob, (bytes, bytearray)):
        return {"status": "invalid_archive", "reason": "Wheel content must be bytes", "metadata": None, "folder": None, "raw_metadata": None}
    if len(blob) > max_download:
        return {"status": "oversized_archive", "reason": "Wheel exceeds bounded download size limit", "metadata": None, "folder": None, "raw_metadata": None}
    try:
        archive_ctx = zipfile.ZipFile(io.BytesIO(blob))
    except (zipfile.BadZipFile, ValueError, EOFError):
        return {"status": "invalid_archive", "reason": "Invalid or corrupted wheel ZIP archive", "metadata": None, "folder": None, "raw_metadata": None}

    with archive_ctx as archive:
        members = archive.infolist()
        if len(members) > max_entries:
            return {"status": "excessive_archive_entries", "reason": "Wheel archive exceeds maximum entry limit", "metadata": None, "folder": None, "raw_metadata": None}

        total_uncompressed = 0
        found = []
        for member in members:
            try:
                parts = _safe_zip_member_parts(member.filename)
            except ValueError as exc:
                return {"status": "unsafe_archive_path", "reason": str(exc), "metadata": None, "folder": None, "raw_metadata": None}
            mode = (member.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                return {"status": "unsafe_archive_path", "reason": "Symbolic links are not permitted in wheel archives", "metadata": None, "folder": None, "raw_metadata": None}
            if member.file_size < 0 or member.compress_size < 0:
                return {"status": "invalid_archive", "reason": "Invalid negative member size in wheel archive", "metadata": None, "folder": None, "raw_metadata": None}
            total_uncompressed += member.file_size
            if total_uncompressed > max_uncompressed_bytes:
                return {"status": "oversized_archive", "reason": "Wheel uncompressed size exceeds limit", "metadata": None, "folder": None, "raw_metadata": None}
            if member.file_size > 4096 and (member.compress_size == 0 or member.file_size / member.compress_size > max_compression_ratio):
                return {"status": "oversized_archive", "reason": "Wheel member compression ratio exceeds safety limit", "metadata": None, "folder": None, "raw_metadata": None}
            if not member.is_dir() and len(parts) == 2 and parts[0].endswith(".dist-info") and parts[1] == "METADATA":
                found.append((parts[0], member))

        if len(found) != 1:
            return {"status": "missing_metadata", "reason": "Expected one top-level .dist-info/METADATA file", "metadata": None, "folder": None, "raw_metadata": None}

        folder, meta_member = found[0]
        if meta_member.file_size > max_metadata_bytes:
            return {"status": "oversized_metadata", "reason": "Wheel METADATA exceeds bounded size limit", "metadata": None, "folder": None, "raw_metadata": None}

        chunks = []
        total_read = 0
        try:
            with archive.open(meta_member, "r") as handle:
                while True:
                    chunk = handle.read(min(65536, max_metadata_bytes + 1 - total_read))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total_read += len(chunk)
                    if total_read > max_metadata_bytes:
                        return {"status": "oversized_metadata", "reason": "Wheel METADATA decompressed bytes exceed bounded size limit", "metadata": None, "folder": None, "raw_metadata": None}
        except (zipfile.BadZipFile, ValueError, RuntimeError, EOFError) as exc:
            return {"status": "invalid_archive", "reason": f"Failed reading wheel METADATA: {exc}", "metadata": None, "folder": None, "raw_metadata": None}

    raw_metadata = b"".join(chunks)
    try:
        parsed = parse_wheel_metadata_bytes(raw_metadata, max_bytes=max_metadata_bytes)
    except ValueError as exc:
        reason = str(exc)
        status = "oversized_metadata" if "size limit" in reason else "missing_metadata"
        return {"status": status, "reason": reason, "metadata": None, "folder": None, "raw_metadata": None}

    if expected_name is not None and canonical_name("PYPI", parsed["name"]) != canonical_name("PYPI", expected_name):
        return {"status": "metadata_identity_mismatch", "reason": f"Wheel METADATA Name {parsed['name']!r} does not match expected {expected_name!r}", "metadata": parsed, "folder": folder, "raw_metadata": None}
    if expected_version is not None and parsed["version"].lower() != str(expected_version).strip().lower():
        return {"status": "metadata_identity_mismatch", "reason": f"Wheel METADATA Version {parsed['version']!r} does not match expected {expected_version!r}", "metadata": parsed, "folder": folder, "raw_metadata": None}
    dist_prefix = folder[:-len(".dist-info")]
    dist_name = dist_prefix.rsplit("-", 1)[0]
    if canonical_name("PYPI", dist_name) != canonical_name("PYPI", parsed["name"]):
        return {"status": "metadata_identity_mismatch", "reason": f"Wheel dist-info directory {folder!r} does not match METADATA Name {parsed['name']!r}", "metadata": parsed, "folder": folder, "raw_metadata": None}
    return {"status": "ok", "reason": None, "metadata": parsed, "folder": folder, "raw_metadata": raw_metadata}


def artifact_metadata(http, key, destination):
    """Scan authentic distribution metadata, without installing or running package code."""
    name, version, system = key["name"], key["version"], key["system"]
    wheel_meta = None
    if system == "PYPI":
        registry = http.json(f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json")
        if registry["status"] != "ok":
            return {"status": "error", "reason": "PyPI metadata unavailable"}
        wheels = [f for f in registry["data"].get("urls", []) if isinstance(f, dict) and f.get("packagetype") == "bdist_wheel"]
        wheels.sort(key=lambda f: (not str(f.get("filename", "")).endswith("-none-any.whl"), str(f.get("filename", ""))))
        if not wheels:
            return {"status": "unavailable", "reason": "No wheel; source builds are not executed"}
        selected = wheels[0]
        filename = selected.get("filename", "")
        if not isinstance(filename, str) or not filename.endswith(".whl"):
            return {"status": "unsupported_format", "reason": "Unsupported PyPI wheel filename"}
        url, wanted = selected.get("url", ""), selected.get("digests", {}).get("sha256")
        allowed = isinstance(url, str) and urlsplit(url).hostname == "files.pythonhosted.org"
    else:
        registry = http.json(f"https://registry.npmjs.org/{quote(name, safe='')}/{quote(version, safe='')}")
        if registry["status"] != "ok":
            return {"status": "error", "reason": "npm metadata unavailable"}
        selected = registry["data"].get("dist", {})
        url, wanted = selected.get("tarball", ""), selected.get("shasum")
        allowed = isinstance(url, str) and urlsplit(url).hostname == "registry.npmjs.org"
    if not allowed or urlsplit(url).scheme != "https" or not wanted:
        return {"status": "error", "reason": "Missing archive digest or unsupported registry URL"}
    try:
        blob, evidence = http.fetch(url)
    except ValueError as exc:
        return {"status": "error", "reason": str(exc)}
    if evidence["error"]:
        return {"status": "error", "reason": evidence["error"]}
    actual = digest(blob) if system == "PYPI" else hashlib.sha1(blob).hexdigest()
    if actual != wanted:
        return {"status": "error", "reason": "Distribution archive checksum mismatch"}
    destination.mkdir(parents=True, exist_ok=True)
    if system == "PYPI":
        declared_version = registry["data"].get("info", {}).get("version", version)
        inspected = inspect_pypi_wheel_metadata(
            blob,
            expected_name=name,
            expected_version=declared_version,
        )
        if inspected["status"] != "ok":
            raise ValueError(inspected["reason"])
        folder = inspected["folder"]
        target = destination / folder / "METADATA"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(inspected["raw_metadata"])
        wheel_meta = inspected["metadata"]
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
    out = {"status": "ok", "url": url, "archive_sha256": digest(blob),
           "registry_digest": wanted, "registry_version": declared_version,
           "registry_purl": purl({**key, "version": declared_version}),
           "scope": "distribution metadata only; not an installed runtime", "evidence": evidence}
    if wheel_meta is not None:
        out["wheel_metadata"] = wheel_meta
    return out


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
    """Validate Syft JSON inventory structure and return valid normalized observed pURLs."""
    if not isinstance(inventory, dict):
        raise ValueError("Syft inventory must be a JSON object")
    artifacts = inventory.get("artifacts", [])
    if not isinstance(artifacts, list) or any(not isinstance(item, dict) for item in artifacts):
        raise ValueError("Syft inventory 'artifacts' must be a JSON array of objects")
    observed = set()
    for artifact in artifacts:
        raw = artifact.get("purl")
        if not isinstance(raw, str) or not raw.strip():
            continue
        norm = normalize_purl(raw)["normalized_purl"]
        if norm is not None:
            observed.add(norm)
    return observed


def collect(args):
    root = Path(args.output).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root / "dataset.json").exists():
        raise ValueError("Run already collected; use analyze for replay or choose a new output directory")
    http = HTTP(root / "raw", allowed_hosts=_COLLECTION_ALLOWED_HOSTS, allow_cached_errors=False)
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
    # Only fetch Scorecards for mappings with verified provenance; exploratory inferred candidates stay in package["mapping"].
    repositories = sorted({
        verified_repo
        for p in packages.values()
        for verified_repo, _ in [usable_mapping_repository(p.get("mapping"), allow_inferred=False)]
        if verified_repo is not None
    })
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
    syft = resolve_executable(args.syft)
    version = subprocess.run(
        [syft, "version", "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    ).stdout
    subprocess.run(
        [
            syft,
            "scan",
            "dir:" + str(root / "distribution-metadata"),
            "--override-default-catalogers",
            "python-installed-package-cataloger,javascript-package-cataloger",
            "-o",
            "syft-json=" + str(root / "syft.json"),
            "-o",
            "cyclonedx-json=" + str(root / "syft.cdx.json"),
            "--quiet",
        ],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    inventory = read_json(root / "syft.json")
    observed = validate_syft_inventory(inventory)
    for identifier, package in packages.items():
        # Registry version aliases are supported by the saved registry response.
        # An unavailable artifact was never evaluated by Syft.
        if package["artifact"]["status"] == "ok":
            raw_reg = package["artifact"].get("registry_purl") or identifier
            norm_reg = normalize_purl(raw_reg)["normalized_purl"]
            package["syft_observed"] = norm_reg in observed if norm_reg is not None else False
        else:
            package["syft_observed"] = None
    dataset = {"schema_version": 1, "collector_version": VERSION, "collected_at": now(),
               "sample": sample, "projects": projects, "packages": packages, "scorecards": scorecards,
               "syft_version": json.loads(version), "syft_scope": "distribution metadata; dependencies from deps.dev, not inferred from a flat SBOM"}
    write_json(root / "dataset.json", dataset)
    print(f"Saved {len(projects)} graphs, {len(packages)} package versions, {len(scorecards)} repository lookups", flush=True)
    analyze_dataset(dataset, root, 7, 5)
    write_integrity_manifest(root)


def graph_signature(graph):
    """Compute a deterministic canonical signature for comparing duplicate root records."""
    nodes = tuple(sorted(
        [
            (
                analysis_purl(n["purl"]) if isinstance(n.get("purl"), str) else None,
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
                analysis_purl(e["from"]) if isinstance(e.get("from"), str) else None,
                analysis_purl(e["to"]) if isinstance(e.get("to"), str) else None,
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
        canonical_key = analysis_purl(raw_root)
        display_root = canonical_syft_purl(raw_root) if any(ord(ch) > 127 for ch in raw_root) else canonical_key
        sig = graph_signature(graph)
        if canonical_key not in by_root:
            normalized = graph if graph.get("root") == display_root else {**graph, "root": display_root}
            by_root[canonical_key] = normalized
            signatures[canonical_key] = sig
        elif signatures[canonical_key] != sig:
            conflicted.add(canonical_key)
    for canonical_key, graph in by_root.items():
        if canonical_key in conflicted:
            unique.append({
                "root": graph.get("root", canonical_key),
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
        canon = analysis_purl(node_purl)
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
        pkg = by_canonical.get(analysis_purl(identifier))
    return pkg if isinstance(pkg, dict) else {}


def analyze_dataset(data, output, good, low, max_depth=None):
    validate_dataset(data)
    packages, cards = data["packages"], data["scorecards"]
    canonical_counts = Counter(
        analysis_purl(pkg_id) for pkg_id in packages if isinstance(pkg_id, str)
    )
    by_canonical = {
        analysis_purl(pkg_id): pkg
        for pkg_id, pkg in packages.items()
        if isinstance(pkg_id, str) and canonical_counts[analysis_purl(pkg_id)] == 1
    }
    unique_projects = deduplicate_project_graphs(data["projects"])
    projects = []
    weak_shared = {}
    check_rows = {}
    usable_graphs = {}
    unreachable_nodes_excluded = 0
    beyond_max_depth_excluded = 0
    obs_dep_versions_by_depth = {}
    unique_dep_versions = {}
    unique_dep_packages = set()
    usable_mapped_repos = set()
    usable_mapped_all_repos = set()
    verified_mapped_repos = set()
    verified_mapped_all_repos = set()
    exploratory_inferred_repos = set()
    exploratory_inferred_all_repos = set()
    excluded_unverified_repo_obs = 0
    inferred_repo_obs = 0
    legacy_mapped_obs = 0
    verified_repo_obs = 0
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
                graph_status = "invalid"
                if not graph_errors:
                    graph_errors = ["Dependency graph has empty nodes list"]
            else:
                valid_graph, validation_errors = _validate_analysis_graph(graph)
                graph_available = valid_graph
                if not valid_graph:
                    graph_status = "invalid"
                    graph_errors = validation_errors
        else:
            graph_available = False

        root_package = _resolve_package(packages, by_canonical, identifier) if isinstance(identifier, str) else {}
        root_mapping = root_package.get("mapping")
        root_attr = analysis_mapping_attribution(root_mapping)
        root_repo = root_attr["analysis_repository"]
        if root_attr["exploratory_repository"] is not None:
            exploratory_inferred_all_repos.add(root_attr["exploratory_repository"])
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
        for node in nodes:
            if node["depth"] is None:
                unreachable_nodes_excluded += 1
            elif max_depth is not None and node["depth"] > max_depth:
                beyond_max_depth_excluded += 1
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
            pkg_attr = analysis_mapping_attribution(package.get("mapping"))
            repo = pkg_attr["analysis_repository"]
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
            if repo is not None:
                usable_mapped_repos.add(repo)
                if pkg_attr["provenance_verified"]:
                    verified_mapped_repos.add(repo)
                    verified_repo_obs += 1
                else:
                    legacy_mapped_obs += 1
            else:
                excluded_unverified_repo_obs += 1
                if pkg_attr["exploratory_repository"] is not None:
                    exploratory_inferred_repos.add(pkg_attr["exploratory_repository"])
                    exploratory_inferred_all_repos.add(pkg_attr["exploratory_repository"])
                    inferred_repo_obs += 1
            norm_info = normalize_purl(node["purl"])
            dep_ver_id = norm_info["normalized_purl"] or canonical_syft_purl(node["purl"])
            parsed_dep = norm_info["components"]
            if parsed_dep is not None:
                unique_dep_packages.add((parsed_dep["type"], parsed_dep["namespace"], canonical_name("PYPI", parsed_dep["name"]) if parsed_dep["type"] == "pypi" else (canonical_name("NPM", parsed_dep["name"]) if parsed_dep["type"] == "npm" else parsed_dep["name"])))
            ver_rec = unique_dep_versions.setdefault(dep_ver_id, {
                "purl": dep_ver_id,
                "roots": set(),
                "depths": set(),
                "osv_state": "ok" if (osv_valid and osv["status"] == "ok") else ("incomplete" if osv_valid else "unknown"),
                "osv_matched": matched,
                "score": score,
                "low_score": weak,
            })
            ver_rec["roots"].add(identifier)
            ver_rec["depths"].add(node["depth"])

            depth = str(node["depth"])
            obs_dep_versions_by_depth.setdefault(depth, set()).add(dep_ver_id)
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
                canonical_node_purl = analysis_purl(node["purl"])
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
            node_attr = analysis_mapping_attribution(node_pkg.get("mapping"))
            node_repo = node_attr["analysis_repository"]
            if node_repo is not None:
                repos.add(node_repo)
                usable_mapped_all_repos.add(node_repo)
                if node_attr["provenance_verified"]:
                    verified_mapped_all_repos.add(node_repo)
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
                    pkg_repo = analysis_mapping_attribution(package.get("mapping"))["analysis_repository"]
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
    graph_status_counts = Counter(p["graph_status"] for p in projects)
    eligible_complete_roots = sum(p["graph_status"] == "ok" and p["dependencies"] is not None for p in projects)
    usable_partial_roots = sum(p["graph_status"] == "partial" and p["dependencies"] is not None for p in projects)
    conflicting_roots_count = graph_status_counts.get("conflicting", 0)
    invalid_roots_count = graph_status_counts.get("invalid", 0)
    total_obs = sum(p["dependencies"] for p in projects if p["dependencies"] is not None)
    complete_graph_obs = sum(p["dependencies"] for p in projects if p["graph_status"] == "ok" and p["dependencies"] is not None)
    partial_graph_obs = sum(p["dependencies"] for p in projects if p["graph_status"] == "partial" and p["dependencies"] is not None)
    matched_complete_obs = sum(
        p["osv_matched_dependencies"] for p in projects
        if p["dependencies"] is not None
        for _ in [1]
    )
    unknown_or_incomplete_obs = sum(p["unknown_osv"] for p in projects if p["dependencies"] is not None)
    # Recompute exact complete vs incomplete OSV match counts at observation level cleanly from usable graphs.
    obs_complete_osv_ok = 0
    obs_complete_osv_matched = 0
    obs_incomplete_osv = 0
    obs_incomplete_osv_matched = 0
    obs_unknown_osv = 0
    depth_audit = {}
    for proj in projects:
        if proj["dependencies"] is None:
            continue
        graph = usable_graphs[proj["root"]]
        for node in graph["nodes"]:
            if node["depth"] is None or node["depth"] <= 0 or (max_depth is not None and node["depth"] > max_depth):
                continue
            pkg = _resolve_package(packages, by_canonical, node["purl"])
            osv = pkg.get("osv")
            osv_valid = valid_osv_record(osv)
            has_ids = osv_valid and bool(osv["ids"])
            d_key = str(node["depth"])
            d_entry = depth_audit.setdefault(d_key, {
                "dependency_observations": 0,
                "unique_dependency_versions": len(obs_dep_versions_by_depth.get(d_key, set())),
                "complete_osv_observations": 0,
                "complete_osv_matched_observations": 0,
                "incomplete_osv_observations": 0,
                "unknown_osv_observations": 0,
            })
            d_entry["dependency_observations"] += 1
            if osv_valid and osv["status"] == "ok":
                obs_complete_osv_ok += 1
                d_entry["complete_osv_observations"] += 1
                if has_ids:
                    obs_complete_osv_matched += 1
                    d_entry["complete_osv_matched_observations"] += 1
            elif osv_valid and osv["status"] == "incomplete":
                obs_incomplete_osv += 1
                d_entry["incomplete_osv_observations"] += 1
                if has_ids:
                    obs_incomplete_osv_matched += 1
            else:
                obs_unknown_osv += 1
                d_entry["unknown_osv_observations"] += 1
    depth_audit = dict(sorted(depth_audit.items(), key=lambda item: int(item[0])))

    unique_osv_ok = sum(1 for v in unique_dep_versions.values() if v["osv_state"] == "ok")
    unique_osv_ok_matched = sum(1 for v in unique_dep_versions.values() if v["osv_state"] == "ok" and v["osv_matched"])
    unique_osv_incomplete = sum(1 for v in unique_dep_versions.values() if v["osv_state"] == "incomplete")
    unique_osv_incomplete_matched = sum(1 for v in unique_dep_versions.values() if v["osv_state"] == "incomplete" and v["osv_matched"])
    unique_osv_unknown = sum(1 for v in unique_dep_versions.values() if v["osv_state"] == "unknown")
    shared_unique_versions = [
        {"purl": rec["purl"], "root_count": len(rec["roots"]), "roots": sorted(rec["roots"])}
        for rec in sorted(unique_dep_versions.values(), key=lambda item: (-len(item["roots"]), item["purl"]))
        if len(rec["roots"]) > 1
    ]
    legacy_only_repos = usable_mapped_repos - verified_mapped_repos
    repos_with_score = sum(1 for repo in usable_mapped_repos if scorecard_value(cards.get(repo)) is not None)
    all_repos_with_score = sum(1 for repo in usable_mapped_all_repos if scorecard_value(cards.get(repo)) is not None)
    verified_repos_with_score = sum(1 for repo in verified_mapped_repos if scorecard_value(cards.get(repo)) is not None)
    verified_all_repos_with_score = sum(1 for repo in verified_mapped_all_repos if scorecard_value(cards.get(repo)) is not None)
    legacy_repos_with_score = sum(1 for repo in legacy_only_repos if scorecard_value(cards.get(repo)) is not None)
    exploratory_repos_with_score = sum(1 for repo in exploratory_inferred_repos if scorecard_value(cards.get(repo)) is not None)
    methodology_audit = {
        "units": {
            "root_packages": len(projects),
            "dependency_observations": total_obs,
            "unique_dependency_versions": len(unique_dep_versions),
            "unique_dependency_packages": len(unique_dep_packages),
            "unique_usable_mapped_repositories": len(usable_mapped_repos),
            "unique_verified_mapped_repositories": len(verified_mapped_repos),
            "unique_legacy_mapped_repositories": len(legacy_only_repos),
            "unique_exploratory_inferred_repositories": len(exploratory_inferred_repos),
            "shared_dependency_versions": len(shared_unique_versions),
        },
        "exclusions": {
            "unavailable_or_failed_roots": unavailable_roots,
            "partial_graph_roots_excluded_from_sensitivity": partial_roots,
            "conflicting_roots": conflicting_roots_count,
            "invalid_graphs": invalid_roots_count,
            "unreachable_nodes_excluded": unreachable_nodes_excluded,
            "beyond_max_depth_nodes_excluded": beyond_max_depth_excluded,
            "dependency_observations_without_usable_repo_mapping": excluded_unverified_repo_obs,
            "dependency_observations_with_inferred_mapping_excluded_from_scorecard": inferred_repo_obs,
            "dependency_observations_with_legacy_mapped_status": legacy_mapped_obs,
            "dependency_observations_with_verified_repo_mapping": verified_repo_obs,
        },
        "denominators": {
            "graph_availability": {
                "unit": "unique_root_packages",
                "denominator": len(projects),
                "complete": eligible_complete_roots,
                "partial": usable_partial_roots,
                "unavailable_or_excluded": unavailable_roots,
            },
            "dependency_observations": {
                "unit": "eligible_dependency_observations",
                "denominator": total_obs,
                "complete_graph_observations": complete_graph_obs,
                "partial_graph_observations": partial_graph_obs,
            },
            "scorecard_coverage": {
                "unit": "unique_usable_mapped_dependency_repositories_depth_ge_1",
                "denominator": len(usable_mapped_repos),
                "with_valid_scorecard": repos_with_score,
                "unknown_or_missing_scorecard": len(usable_mapped_repos) - repos_with_score,
                "verified_only": {
                    "unit": "unique_verified_mapped_dependency_repositories_depth_ge_1",
                    "denominator": len(verified_mapped_repos),
                    "with_valid_scorecard": verified_repos_with_score,
                    "unknown_or_missing_scorecard": len(verified_mapped_repos) - verified_repos_with_score,
                },
                "legacy_unverified_only": {
                    "unit": "unique_legacy_mapped_dependency_repositories_depth_ge_1",
                    "denominator": len(legacy_only_repos),
                    "with_valid_scorecard": legacy_repos_with_score,
                    "unknown_or_missing_scorecard": len(legacy_only_repos) - legacy_repos_with_score,
                },
                "exploratory_inferred_excluded": {
                    "unit": "unique_inferred_mapped_dependency_repositories_excluded_from_verified_attribution",
                    "repositories": len(exploratory_inferred_repos),
                    "with_prepopulated_scorecard": exploratory_repos_with_score,
                },
                "including_root_depth_0": {
                    "unit": "unique_usable_mapped_repositories_depth_0_to_max_depth",
                    "denominator": len(usable_mapped_all_repos),
                    "with_valid_scorecard": all_repos_with_score,
                    "unknown_or_missing_scorecard": len(usable_mapped_all_repos) - all_repos_with_score,
                    "verified_denominator": len(verified_mapped_all_repos),
                    "verified_with_valid_scorecard": verified_all_repos_with_score,
                },
            },
            "vulnerability_evidence_coverage": {
                "unit": "unique_eligible_dependency_versions",
                "denominator": len(unique_dep_versions),
                "complete_ok": unique_osv_ok,
                "incomplete": unique_osv_incomplete,
                "unknown": unique_osv_unknown,
            },
            "vulnerability_prevalence": {
                "observation_level": {
                    "denominator_complete_osv_observations": obs_complete_osv_ok,
                    "matched_complete": obs_complete_osv_matched,
                    "incomplete_osv_observations": obs_incomplete_osv,
                    "matched_incomplete": obs_incomplete_osv_matched,
                    "unknown_osv_observations": obs_unknown_osv,
                    "total_eligible_observations": total_obs,
                },
                "unique_version_level": {
                    "denominator_complete_osv_unique_versions": unique_osv_ok,
                    "matched_complete": unique_osv_ok_matched,
                    "incomplete_unique_versions": unique_osv_incomplete,
                    "matched_incomplete": unique_osv_incomplete_matched,
                    "unknown_unique_versions": unique_osv_unknown,
                    "total_unique_dependency_versions": len(unique_dep_versions),
                },
            },
            "depth_distribution": depth_audit,
        },
        "shared_dependencies": shared_unique_versions,
        "rules": {
            "depth_definition": "Shortest observed directed path from SELF node in deps.dev graph (0=root, 1=direct, >=2=transitive, None=unreachable excluded)",
            "scorecard_coverage_scope": "Primary scorecard_coverage denominator includes verified and historical legacy 'mapped' dependency repositories (depth >= 1) while verified_only, legacy_unverified_only, and exploratory_inferred_excluded separate verified evidence from legacy unverified records and excluded inferred mappings; including_root_depth_0 includes depth=0 roots up to max_depth (matching checks_by_root_ecosystem).",
            "inferred_mapping_policy": "Explicit inferred mappings never produce verified Scorecard attribution in analysis, even if pre-populated Scorecards exist; legacy 'mapped' datasets replay historical observations with explicit legacy verification status.",
            "composite_security_score": False,
            "unknown_treated_as_clean": False,
            "version_identity_preserved": True,
            "max_depth": max_depth,
        },
    }
    result = {"collected_at": collected_at, "thresholds": {"good_at_least": good, "low_below": low}, "max_depth": max_depth,
              "projects": projects, "checks_by_root_ecosystem": checks_by_ecosystem,
              "shared_observed_signals": shared_signals,
              "source_mappings": summarize_source_mappings(packages),
              "methodology_audit": methodology_audit,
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
    if inferred_repo_obs or exploratory_inferred_all_repos:
        lines.append("Inferred repository mappings are excluded from Scorecard attribution and tracked separately as exploratory observations.")
    if legacy_mapped_obs:
        lines.append("Legacy 'mapped' repository records without verified attestation are preserved for historical compatibility and labeled separately in source_mappings and methodology_audit.")
    write_text_utf8(Path(output) / "report.txt", "\n".join(lines) + "\n")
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
    verifier = commands.add_parser("verify-artifacts")
    verifier.add_argument("--run", required=True)
    verifier.add_argument("--manifest")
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
        write_integrity_manifest(root)
    elif args.command == "verify-artifacts":
        report = verify_integrity_manifest(args.run, manifest_path=args.manifest)
        print(json.dumps(report, indent=2, sort_keys=True))
        if not report["verified"]:
            raise ValueError(f"Artifact integrity verification failed: {report['status']}")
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
        write_text_utf8(output / "dataset.json", "{\n" + ",\n".join(lines) + "\n}\n")
        analyze_dataset(data, output, 7, 5)
        write_integrity_manifest(output)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"pilot: {error}", file=sys.stderr)
        sys.exit(1)
