# Check an npm SBOM against one installation

A package can appear in a CycloneDX inventory without a path from the root.
Even when every package is reachable, a parent can be linked to the wrong
version. This independent experiment for [BEAR #94](https://github.com/ossf/wg-bear/issues/94#issuecomment-7798409795)
checks both cases **before ingestion**. It does not change the SBOM.

## Run offline

The checker needs only the Python standard library. Run the tests in this directory.

```sh
python3 -m unittest -v
python3 check.py --help
```

For an existing npm installation, capture [npm query](https://docs.npmjs.com/cli/v10/commands/npm-query/)
from the project directory with `npm query '*' --json > query.json`.
Keep this raw file local as it can contain paths and registry metadata.
Pass it and the matching SBOM to `check.py`. Use `--root node_modules/rollup`
to select an installed dependency, or omit it for the project root.

## Reproduce the Gulp example

Run from this directory in a POSIX shell with Python 3.11+, Node 22.22.3,
npm 10.9.8 and Syft 1.58.0. This downloads two pinned fixture files and
packages into a temporary directory. It scans the lock before installation
and disables package lifecycle scripts. The npm control should exit **0**
and the final Syft comparison should exit **1**.

```sh
check="$PWD/check.py"
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  mkdir "$work/input"
  cd "$work/input"
  rev=7cab84f8eb7a4715e191cbd54d86240c40253bb1
  src="https://raw.githubusercontent.com/sidharth-shangonda/wg-bear/$rev/research/platform-scope/native/locks/gulp"
  for f in package.json package-lock.json; do
    curl -fsSL --max-time 45 "$src/$f" -o "$f"
  done
  python3 - <<'PY'
import hashlib
from pathlib import Path
expected = {
    "package.json": "2d0887568fa319992137a86f29c87b6cea7d1141df14f2b5229d17e401e81ef2",
    "package-lock.json": "5f2975a9e405f482daf1f0670af7c1be17192b5c15290627621052a2cb9928c6",
}
for name, digest in expected.items():
    if hashlib.sha256(Path(name).read_bytes()).hexdigest() != digest:
        raise SystemExit("Unexpected fixture contents in " + name)
PY
  syft scan dir:. -q -o cyclonedx-json@1.6 > ../syft.json
  npm ci --omit=dev --include=optional --include=peer --ignore-scripts --no-audit --no-fund
  npm query '*' --json --ignore-scripts > ../query.json
  npm sbom --sbom-format=cyclonedx --omit=dev --include=optional --include=peer --ignore-scripts > ../npm.json
  python3 "$check" ../query.json ../npm.json --root node_modules/gulp
  python3 "$check" ../query.json ../syft.json --root node_modules/gulp
)
```

On macOS arm64 each graph has **190** links between installed packages.
Only **188** agree. The lock scan omits `chokidar → fsevents` and
`sver → semver`. It also links both parents below to both versions of
`glob-parent`. Each parent resolves just one version.

| Parent | npm resolves | Additional link in Syft |
| --- | --- | --- |
| chokidar 3.6.0 | glob-parent 5.1.2 | glob-parent 6.0.2 |
| glob-stream 8.0.4 | glob-parent 6.0.2 | glob-parent 5.1.2 |

On Linux and Windows the installed graph has 189 links. It excludes
`fsevents`, leaving one missing link and the same two extra links.
The separately [rebuilt graph](https://github.com/Anuragkumar-687/guac-inherited-risk/commit/067d6bda5092f8fd749177de86cd0aa2fc0c0470)
corrects those links. The reproduction above tests the raw scanner output.
See [Syft #5746](https://github.com/anchore/syft/issues/5746) and
[Syft #5706](https://github.com/anchore/syft/pull/5706) for related work.

## Read the result

The checker follows npm's resolved `location` and `to` fields from the chosen
root. It joins CycloneDX `dependsOn` entries by `bom-ref`, then compares
ordered parent and child pairs by npm name and version.

If npm installs `a@2` twice, one copy might resolve `c@5` and the other
`c@6`. When both copies are reachable, the checker expects both links from
the single `a@2` component in the SBOM. A link shared by both copies counts
once. Selecting just one copy with `--root` limits traversal to its subtree.
The resulting counts describe package versions and cannot identify which
physical copy supplied a link in the SBOM.

The report separates five cases.

- Packages absent from the inventory (`missing_components`).
- Absent links between two listed packages (`missing_links`).
- Additional links between installed packages (`extra_links`).
- Listed packages with no path from the root inside the target (`unreachable_components`).
- Links from an installed parent to a child outside the selected installation
  (`outside_target_links`). These may be valid in a cross-platform lockfile.

Exit **0** means the selected installation matches, **1** means a mismatch,
and **2** means unusable input. Use `--strict` for a target-specific SBOM
when outside-target links should also fail the check. The JSON field
`target_matches` always describes the graph restricted to installed packages.

Use complete npm query output and CycloneDX JSON with versioned npm package
URLs. The checker still rejects duplicate rows for one npm location and
distinct CycloneDX references for the same npm name and version.
It ignores non-npm components and does not validate the entire CycloneDX schema.
An installed package may never execute.

## Small validation sample

We compared five frozen npm locks against native installations with Node
22.22.3 and npm 10.9.8. The [Linux and Windows jobs](https://github.com/sidharth-shangonda/wg-bear/actions/runs/52459204530)
ran on x64. The macOS run used arm64. All 15 npm-generated controls matched.
Two lock-only scans on the Mac (Syft 1.57.2 and 1.58.0) produced identical
sets of npm package versions and links. This table restricts each scan to
the installed endpoints. Counts exclude the wrapper project.

| Root | npm links, macOS | npm links, Linux / Windows | Missing, macOS | Missing, Linux / Windows | Extra, each target |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rollup 4.70.2 | 3 | 3 | 2 | 2 | 0 |
| TypeScript 7.0.2 | 1 | 1 | 1 | 1 | 0 |
| react-dom 19.3.1 | 2 | 2 | 1 | 1 | 0 |
| Gulp 5.0.1 | 190 | 189 | 2 | 1 | 2 |
| Express 5.3.0 | 124 | 124 | 0 | 0 | 0 |

The Rollup lock lists 28 dependencies, but each installation selects just
three. The sets differ across platforms. For example, only macOS includes
`fsevents`. The raw lock scan lists those packages and omits two installed
links per target. A complete cross-platform dependency graph can instead
have correct links that point outside a particular installation. The checker
keeps the two cases separate.

These five roots were selected to exercise specific cases. The results
cannot estimate how often the discrepancies occur across npm.
