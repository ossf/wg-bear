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

Run from this directory with npm 10.9.8, Node 22.22.3 and Python 3.11 or newer.
This example downloads packages and a pinned public SBOM into a fresh directory.
It disables lifecycle scripts. The final command should exit **1** on this example.

```sh
check="$PWD/check.py"
work=$(mktemp -d)
(
  cd "$work" || exit 2
  set -e
  echo '{"name":"bear-fixture","version":"0.0.0","private":true,"dependencies":{"gulp":"5.0.1"}}' > package.json
  npm install --package-lock-only --ignore-scripts --no-audit --no-fund \
    --include=optional --lockfile-version=3 --before=2026-12-14T00:00:00Z
  npm ci --omit=dev --include=optional --ignore-scripts --no-audit --no-fund
  npm query '*' --json > query.json
  npm sbom --sbom-format=cyclonedx --omit=dev --include=optional > control.cdx.json
  python3 "$check" query.json control.cdx.json --root node_modules/gulp
  rev=daab31d7c19df7b9e03b2ff25a22a95068cc6f21
  repo=https://api.github.com/repos/Anuragkumar-687/guac-inherited-risk
  curl -fsSL --max-time 45 -H 'Accept: application/vnd.github.raw+json' \
    "$repo/contents/results-top50/sboms/npm-gulp.cdx.json?ref=$rev" -o recovered.cdx.json
  python3 "$check" query.json recovered.cdx.json --root node_modules/gulp
)
```

The npm-generated control should match. For the published Gulp graph, the
checker finds two additional links. Both versions of glob-parent exist on
disk, but each parent resolves only one.

| Parent | npm resolves | Additional link in SBOM |
| --- | --- | --- |
| chokidar 3.6.0 | glob-parent 5.1.2 | glob-parent 6.0.2 |
| glob-stream 8.0.4 | glob-parent 6.0.2 | glob-parent 5.1.2 |

These links are present in both the [original graph](https://github.com/Anuragkumar-687/guac-inherited-risk/blob/c66465b24160fbafeb798c456a71bda7813dc065/results-top50/sboms/npm-gulp.cdx.json)
and the [recovered graph](https://github.com/Anuragkumar-687/guac-inherited-risk/blob/daab31d7c19df7b9e03b2ff25a22a95068cc6f21/results-top50/sboms/npm-gulp.cdx.json).
See [Syft PR #5706](https://github.com/anchore/syft/pull/5706) for related work on
resolving package locations. Check for dependency drift if results differ.
The lockfile SHA-256 here was
`5f2975a9e405f482daf1f0670af7c1be17192b5c15290627621052a2cb9928c6`.

## Read the result

The checker follows npm's resolved `location` and `to` fields from the chosen
root. It joins CycloneDX `dependsOn` entries by `bom-ref`, then compares
ordered parent and child pairs by npm name and version. The report separates five cases.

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
URLs. The checker rejects multiple paths or distinct references for the same
package version because a name and version alone cannot distinguish them.
It ignores non-npm components and does not validate the entire CycloneDX schema.
An installed package may never execute.

## Small validation sample

Each row uses one root per directory and the same npm lock per target.
Versions in the original and recovered SBOM inventories matched the full
lock inventories in these cases. Counts exclude the fixture project.

| Root | macOS npm links | Missing before recovery | Missing after | Extra after |
| --- | ---: | ---: | ---: | ---: |
| Rollup 4.70.2 | 3 | 2 | 0 | 0 |
| TypeScript 7.0.2 | 1 | 1 | 0 | 0 |
| react-dom 19.3.1 | 2 | 1 | 0 | 0 |
| Gulp 5.0.1 | 190 | 2 | 0 | 2 |
| Express 5.3.0 | 124 | 0 | 0 | 0 |

The recovered Rollup graph has 28 links. Three match the Mac installation
and 25 go outside it. Conflating those 25 with incorrect version links would
hide the difference between a multi-platform inventory and a resolver error.

The same five roots were checked on macOS arm64 using npm 10.9.8 with Node
22.22.3 and npm 11.6.2 with Node 24.13.0. Additional layouts used npm
target overrides on that Mac (`--os=win32 --cpu=x64` and
`--os=linux --cpu=x64 --libc=glibc` passed to `npm ci`). These were not
native Windows or Linux runs. All 30 npm-generated controls matched. Both
extra Gulp links occurred in all six Gulp layouts. The sample was selected
to test these cases and cannot estimate their frequency across npm.
