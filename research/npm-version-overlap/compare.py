"""Compare npm v3 lockfile inventories without installing packages."""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def inventory(lock):
    if lock.get("lockfileVersion") != 3:
        raise ValueError("Expected an npm v3 lockfile")
    versions = defaultdict(set)
    for path, entry in lock["packages"].items():
        if not path:
            continue
        if entry.get("link") or "node_modules/" not in path or not entry.get("version"):
            raise ValueError(f"Unsupported workspace, link or unversioned entry: {path}")
        # npm aliases use the installed alias in the path and the real name in the record.
        name = entry.get("name") or path.rsplit("node_modules/", 1)[1]
        versions[name].add(entry["version"])
    return versions


def compare(left, right):
    for name in sorted(left.keys() & right.keys()):
        a, b = left[name], right[name]
        if a == b:
            group = "identical"
        elif a.isdisjoint(b):
            group = "disjoint"
        else:
            group = "partial"
        yield name, group, sorted(a & b), sorted(a - b), sorted(b - a)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lockfiles", type=Path, nargs=2)
    parser.add_argument("--details", action="store_true")
    args = parser.parse_args()
    left, right = [inventory(json.loads(p.read_text(encoding="utf-8"))) for p in args.lockfiles]
    rows = list(compare(left, right))
    print(f"Unique names: {len(left)} left, {len(right)} right, {len(rows)} shared")
    counts = Counter(row[1] for row in rows)
    for group in ("identical", "partial", "disjoint"):
        print(f"{group}: {counts[group]}")
    if args.details:
        print("name\tgroup\tcommon\tleft only\tright only")
        for name, group, common, a, b in rows:
            print(name, group, ",".join(common), ",".join(a), ",".join(b), sep="\t")
