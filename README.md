# Signed on the registry, invisible to Scorecard?

A small, re-runnable check for the OpenSSF BEAR inherited supply chain risk study
([ossf/wg-bear](https://github.com/ossf/wg-bear)).

**Question.** Many npm and PyPI packages now publish a verified, Sigstore-backed
provenance attestation to the registry (npm provenance, PyPI PEP 740 attestations from
Trusted Publishing). OpenSSF Scorecard's `Signed-Releases` check only looks at files
attached to GitHub releases. So when a study of dependency trees counts how often
`Signed-Releases` "fails", how much of that is a real missing control, and how much is the
check looking in a place where npm and PyPI packages don't put their signatures?

This matters for two of the study's three questions:

- **Q1 (which checks fail most often):** `Signed-Releases` shows up as a top failing or
  inconclusive check in many pilots. If part of that is a measurement gap, the ranking
  should say so.
- **Q2 (do well-scored projects depend on weak packages):** a dependency marked weak on
  signing may in fact ship verified provenance for the exact version a project installs.

## Method

1. **Roots.** 24 popular npm and PyPI packages (a convenience sample, listed in
   `study.py`). For each, the default version according to deps.dev.
2. **Trees.** The resolved dependency graph of each root from the deps.dev v3
   `:dependencies` endpoint. Every unique `(ecosystem, package, version)` node is one row.
3. **Registry provenance.** deps.dev `GetVersion` for each node. A node "has registry
   provenance" if deps.dev lists at least one attestation with `verified: true`
   (npm: `https://slsa.dev/provenance/v1` or `v0.2`; PyPI:
   `https://docs.pypi.org/attestations/publish/v1`).
4. **Scorecard.** The source repo from deps.dev's `SOURCE_REPO` link, looked up in the
   public Scorecard API (`api.securityscorecards.dev`). The attestation's repository URL is
   used only to restore GitHub's casing (the API is case sensitive), or when deps.dev has
   no link.
5. **Compare.** `Signed-Releases` score per node, bucketed as `-1` (inconclusive), `0`,
   `1-7`, `8-10`. "Not credited" means a score of `-1` or `0`. A counterfactual recount
   treats verified registry provenance as a signed release.

No API keys, standard library only. Every HTTP response is cached in `data/raw/`, so the
published numbers replay offline.

## Run it

```
python study.py            # uses the cache, fetches anything missing (~1 minute cold)
python study.py --offline  # replay from data/raw only
```

Python 3.9+ (tested on 3.14, Windows 11). `study.py` runs an assert-based self-check on
the counting logic before it touches the network. Outputs:

- `results/nodes.csv`: one row per dependency version, with attestation, repo links and
  Scorecard fields.
- `results/summary.json`: every number quoted below.

## Findings (data fetched 2026-12-14 UTC)

21 of 24 roots resolved. deps.dev returned no graph for `vite@8.4.3`, `fastapi@0.168.1`
and `boto3@1.45.0` (all recent releases), so they are left out. The 21 trees contain
**648 unique dependency versions** (594 npm, 54 PyPI).

| | npm | PyPI | total |
|---|---|---|---|
| dependency versions | 594 | 54 | 648 |
| with verified registry provenance | 162 | 28 | **190 (29%)** |
| ... that Scorecard's `Signed-Releases` does not credit (`-1` or `0`) | 76 | 12 | **88** |

Of the 190 attested versions, 99 have a Scorecard result. **88 of those 99 get no credit
from `Signed-Releases`**: 82 are `-1` with the reason "no releases found" and 6 are `0`.
Only 11 get a positive score.

`Signed-Releases` across all 435 dependency versions that have a Scorecard result:

| `-1` inconclusive | `0` | `1-7` | `8-10` |
|---|---|---|---|
| 413 | 10 | 2 | 10 |

So in these trees the check is almost never conclusive (95% `-1`). If verified registry
provenance were counted as a signed release, "not credited" versions would drop from 423
to 335, and **unique repositories** from 291 to 249 (42 fewer, about 14%).

At repository level: 85 unique repos publish attested versions; 58 of them have a
Scorecard result; **47 of those 58 (81%) get no `Signed-Releases` credit.** Examples that
several roots inherit: `browserslist/caniuse-lite` (4 roots), `npm/node-semver`,
`nodejs/undici`, `pallets/click`, `pypa/packaging` (3 roots each). `pallets/click` gets a
`0` ("has not signed or included provenance with any releases") although the
`click@8.5.1` wheel on PyPI carries a verified PEP 740 attestation.

12 attested versions belong to repos with an overall Scorecard score below 5, the usual
"weak" cut-off in BEAR pilots.

**A side finding on repo links.** For `numpy`, `scipy` and `scikit-learn`, the verified
attestation names a separate release repository (`numpy/numpy-release`,
`scipy/scipy-release`, `scikit-learn/scikit-learn-release`), not the source repository
deps.dev links. Scorecard scores the source repo, so it cannot see release hardening done
in the release repo. `next@16.5.1` has no `SOURCE_REPO` link in deps.dev at all, but its
attestation names `vercel/next.js`, so attestations can also fill missing package-to-repo
links with a verified one.

## What this does and does not show

- It shows that, for npm and PyPI, a low or `-1` `Signed-Releases` result often does not
  mean "this version is unsigned". It does **not** show that registry provenance is
  equivalent to what Scorecard means by a signed release: provenance proves which repo,
  commit and workflow built the artifact, which is a related but different guarantee.
- `-1` is excluded from Scorecard's aggregate score, so the gap mostly affects studies
  that count `-1` as a failure, or that drop it and then report Signed-Releases as
  "unknown" for packages that do sign.

## Limitations

- **Small convenience sample.** 21 popular roots; dependency versions are counted once
  even when many roots share them. Not a random sample of either ecosystem.
- **Platform binaries inflate npm counts.** deps.dev resolves all optional dependencies,
  so per-platform packages (`@img/sharp-*`, `@unrs/resolver-binding-*`, `@next/swc-*` and
  similar, 37 rows) are counted separately. The repo-level numbers are less affected.
- **No Scorecard result for 213 of 648 versions** (74 of 393 repos queried returned 404 or
  were not on GitHub), including popular ones such as `jestjs/jest`. Those rows are left
  out of the Scorecard comparisons, not counted as failures.
- **Trust in deps.dev.** I use deps.dev's `verified` flag and did not verify the Sigstore
  bundles myself.
- **PyPI trees** come from deps.dev's resolver with no extras, platform markers or Python
  version chosen, so they are smaller than a real install.
- **Snapshot.** Scorecard results are each repo's latest weekly scan (dates in
  `nodes.csv`); registry data changes daily. A fresh run gives different numbers.
- `httpx`'s deps.dev default is a pre-release (`1.0.0.dev6`); kept as deps.dev reports it.

## Related

- Scorecard check docs: `Signed-Releases` looks only at GitHub release assets
  (`docs/checks/internal/checks.yaml` in ossf/scorecard).
- ossf/scorecard#3038 (closed): proposed using deps.dev to see npm provenance.
- ossf/scorecard#2684, #4080, #4667 and PR #5001: related rework and GitHub attestation
  support.

## License

Code: MIT. Data in `data/` and `results/` comes from deps.dev and the OpenSSF Scorecard
API; see their terms.
