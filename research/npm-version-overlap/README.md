# When an exact npm match hides other versions

For the shared-dependency question in [#45](https://github.com/ossf/wg-bear/issues/45),
two projects can share an exact package version and still have different version
sets. In the two website lockfiles below, **25 of the 190 names with an exact
match** also have at least one version unique to one side.

For example, both lockfiles contain `ansi-regex@5.0.1`. Zarf also lists
`6.5.0`, while OSS-CRS also lists `6.2.2`. Counting only the common version
would drop both of those records from a follow-up version-level check.

| Version sets for the same npm name | Names |
| --- | ---: |
| Identical | 165 |
| Partial overlap (including strict subsets) | 25 |
| No version in common | 52 |
| Total shared names | 242 |

Count each name once per lockfile, keeping all distinct version strings.
For a package-level summary, report all three groups. For a version-specific
finding, keep the project and exact version together. A finding on one of
the extra versions does not transfer to the other project.

## Reproduce

Run from this directory with Python 3.9+ and curl. The input files are
pinned to commits. No package installation or npm scripts are needed.

```sh
curl -fsSL https://raw.githubusercontent.com/zarf-dev/zarf/34733b394331cea91951ddde4e1a2380e9cb8d23/site/package-lock.json -o zarf.json
curl -fsSL https://raw.githubusercontent.com/ossf/oss-crs/7688af554d304ac435590817aa27c8d3b78e6fb6/site/package-lock.json -o oss-crs.json
python3 compare.py zarf.json oss-crs.json --details
python3 -m unittest -v test_compare
```

The first input has 654 unique names and the second has 1,068. The detailed
output shows common, left-only and right-only versions for each shared name.
The tests use small offline fixtures.

## Scope

These are npm v3 lockfile inventories for documentation sites. They include
development and optional packages, exclude the root, and collapse duplicate
install paths. Aliases use the recorded package name. The script assumes
registry packages and rejects workspace links. It does not resolve dependency
paths or establish what ships in either product. This two-site example measures
overlap only. It makes no claim about package quality or ecosystem prevalence.
