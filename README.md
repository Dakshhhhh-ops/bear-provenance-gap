# Signed on the registry, invisible to Scorecard?

A small, re-runnable check for the OpenSSF BEAR inherited supply chain risk study
([ossf/wg-bear](https://github.com/ossf/wg-bear)).

**Question.** Many npm and PyPI packages now publish a verified, Sigstore-backed
provenance attestation to the registry (npm provenance, PyPI PEP 740 attestations from
Trusted Publishing). OpenSSF Scorecard's `Signed-Releases` check only looks at files
attached to GitHub releases. So when a study of dependency trees counts how often
`Signed-Releases` "fails", how much of that is a real missing control, and how much is the
check looking in a place where npm and PyPI packages don't put their signatures?

**Update, 15 Dec: a larger sample with a fixed rule.** The first run used 21 hand-picked
roots. `scale.py` reruns the same check on the **100 most downloaded npm packages and the
100 most downloaded PyPI packages** plus their trees, and adds 95% intervals. The gap holds:

| | pilot (21 roots) | top 100 + 100 |
|---|---|---|
| unique package versions | 648 | 311 |
| with verified registry provenance | 190 (29%, CI 20-46%) | 145 (47%, CI 38-55%) |
| attested, scored by Scorecard, but no `Signed-Releases` credit | **88 of 99 (89%, CI 75-96%)** | **97 of 126 (77%, CI 63-89%)** |
| attested repos with no credit | 47 of 58 (81%, CI 69-93%) | 59 of 74 (80%, CI 73-83%) |
| roots that are, or depend on, such a version | 16 of 21 | 82 of 200 (41%, CI 34-48%) |

Scorecard already makes the deps.dev call that would fix most of this, for an
experimental probe that is not scored and reads only npm's field. Reading the PyPI field
of the same response finds verified provenance for **54 of the 59** uncredited repos,
against 26 with the npm-only field. See
[Scaled sample](#scaled-sample-top-100-per-ecosystem). For your own SBOM, see
[enrich.py](#enrichpy-add-provenance-to-a-syft-sbom).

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
python scale.py --offline  # top-100 sample + intervals for both samples
python enrich.py examples/warehouse.syft.cdx.json out.csv --offline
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

## Scaled sample: top 100 per ecosystem

`scale.py` reuses every function in `study.py`; only the roots and two counting rules
change.

- **Roots.** The 100 most downloaded npm packages (ecosyste.ms, last month, fetched
  2026-12-15) and the 100 most downloaded PyPI packages (hugovk/top-pypi-packages, 30 days,
  list dated 2026-12-01). Both lists are frozen in `data/roots_top.json`, so the sample
  does not move when the lists do.
- **Roots are counted.** The most downloaded packages are mostly small libraries that
  everything else depends on (`semver`, `debug`, `urllib3`, `certifi`), so they are the
  inherited packages. Every unique version in the 200 trees counts, roots included. This is
  why the sample has fewer versions (311) than the pilot (648): the trees are small.
- **15 roots had no deps.dev graph** (fresh releases such as `boto3@1.45.0`,
  `glob@15.0.5`). They are kept as one-node trees instead of dropped.
- **Intervals.** Root-cluster bootstrap: resample the 200 (or 21) roots with replacement,
  take the union of their trees, recompute each ratio; 2,000 draws, 95% percentile
  interval, fixed seed. Versions shared by many trees are not independent, so this is
  more honest than a per-version binomial interval. It is a pilot method; I'd want to
  check it with the mentors before using it in a report.

Results (`results/top100/summary.json`, `results/intervals_pilot.json`):

- 145 of 311 versions (47%) carry verified registry provenance (npm 81 of 205, PyPI 64 of
  106).
- Of the 126 attested versions with a Scorecard result, **97 get no credit**: 85 are `-1`
  ("no releases found"), 12 are `0`. Examples among the top packages themselves:
  `requests`, `click`, `pandas` and `pytz` score `0`; `pip`, `packaging`, `cryptography`,
  `attrs`, `minimatch`, `lru-cache`, `postcss` and the `@babel/*` parser packages are `-1`.
- Across all 248 scored versions, `Signed-Releases` is `-1` for 200, `0` for 16, `1-7` for
  5 and `8-10` for 27. Counting verified registry provenance would cut "not credited"
  from 216 versions to 119, and from 163 repos to 109.
- 41 attested versions sit in repos with an overall Scorecard score below 5.
- The uncredited repos that the most roots inherit: `evanw/esbuild` (28 roots, mostly via
  its per-platform packages), `babel/babel` (16), `python/typing_extensions` (12),
  `python-attrs/attrs` (6).

**Would Scorecard find this from the repo side?** Scorecard starts from a repo, not a
package. It already calls deps.dev `GET /v3/projects/{repo}:packageversions` while
collecting `Signed-Releases` data, and has an experimental probe,
`releasesHaveVerifiedProvenance`, that reads it. But that probe is not part of the
`Signed-Releases` score (it is registered as uncategorized; the check scores only
`releasesAreSigned`, `releasesAreImmutable` and `releasesHaveProvenance`), and it reads only
the `slsaProvenances` field, which deps.dev fills for npm. PyPI PEP 740 attestations are in
the `attestations` field. I made the same call for the 59 uncredited repos (26 npm, 33
PyPI):

- reading `slsaProvenances[0].verified`, as the probe does: verified provenance for **26**
  (all the npm repos, none of the PyPI ones);
- reading `attestations[].verified`: **54**.

The 5 misses (`googleapis/google-cloud-python`, `openai/openai-python`,
`pandas-dev/pandas`, `pydantic/pydantic`, `python-pillow/Pillow`) all hit the endpoint's
1,500-version limit, which 28 of the 59 responses reached. For four of them the 1,500
entries are all Go module pseudo-versions (`GO_ORIGIN`), so the PyPI releases never appear;
`google-cloud-python` is a monorepo with more than 1,500 PyPI versions.

**Wrong repo links, fixed by attestations.** For `hatchling` and `rpds-py`, the first
deps.dev `SOURCE_REPO` link is a GitHub Sponsors page (`github.com/sponsors/ofek`,
`github.com/sponsors/julian`); the attestations name `pypa/hatch` and `crate-py/rpds`.
[ossf/wg-bear#101](https://github.com/ossf/wg-bear/issues/101) found the same pattern
(`virtualenv`) and the `-release` repos, and suggests preferring the attested repo. My
join still takes the metadata link, to stay comparable with the pilot, so these two
versions are counted as "no Scorecard result" (the conservative direction). `numpy` and
`scipy` show the separate-release-repo pattern again.

## enrich.py: add provenance to a Syft SBOM

Most BEAR pilots build SBOMs with Syft and load them into GUAC. `enrich.py` takes a
CycloneDX JSON SBOM (or a file of purls) and adds, for each npm and PyPI component: whether
that exact version has a verified registry attestation, the repo the attestation names,
the repo the metadata claims, and Scorecard's `Signed-Releases` for that repo. It writes a
CSV, and with `--sbom-out` the same SBOM with `bear-provenance-gap:*` component properties
added, so the signal travels with the SBOM into GUAC or anything else that keeps
properties. Same cache, standard library only.

```
syft scan dir:. -o cyclonedx-json=sbom.cdx.json
python enrich.py sbom.cdx.json enriched.csv --sbom-out sbom.enriched.cdx.json
```

Tested on two real lockfiles, scanned with Syft 1.57.2 on Windows without Docker
(`examples/`):

| SBOM (Syft, CycloneDX 1.7) | components | verified provenance | attested + scored | no `Signed-Releases` credit |
|---|---|---|---|---|
| `sigstore/sigstore-js` `package-lock.json` @ `399db8c` | 244 | 75 | 67 | **66** |
| `pypi/warehouse` `requirements/main.txt` @ `cdf1d77` | 183 | 90 | 67 | **58** |

The Sigstore JavaScript client's own dependency tree: 66 of 67 attested, scored
dependencies get no `Signed-Releases` credit. In PyPI's own (warehouse) tree, 90 of 182
dependencies carry verified PEP 740 attestations. Of the 20 sigstore-js components not
checked, 19 are the monorepo's own workspace packages (no pinned registry version) and one
is the scanned directory itself.

## What this does and does not show

- It shows that, for npm and PyPI, a low or `-1` `Signed-Releases` result often does not
  mean "this version is unsigned". It does **not** show that registry provenance is
  equivalent to what Scorecard means by a signed release: provenance proves which repo,
  commit and workflow built the artifact, which is a related but different guarantee.
- `-1` is excluded from Scorecard's aggregate score, so the gap mostly affects studies
  that count `-1` as a failure, or that drop it and then report Signed-Releases as
  "unknown" for packages that do sign.

## Limitations

- **Samples.** The pilot is 21 hand-picked roots. The scaled sample has a fixed rule (top
  100 by downloads per ecosystem) but is still the popular end of each registry, not a
  random sample. Less popular packages may adopt provenance at a different rate; I have
  not measured that. Versions are counted once even when many roots share them.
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

- Scorecard check docs: the `Signed-Releases` score looks only at GitHub release assets
  (`docs/checks/internal/checks.yaml` in ossf/scorecard). The experimental
  `releasesHaveVerifiedProvenance` probe (`probes/releasesHaveVerifiedProvenance`,
  `checks/raw/signed_releases.go`) reads npm provenance from deps.dev but is not scored.
- ossf/scorecard#3038 (closed): proposed using deps.dev to see npm provenance.
- ossf/scorecard#2684, #4080, #4667 and PR #5001: related rework and GitHub attestation
  support.

## License

Code: MIT. Data in `data/` and `results/` comes from deps.dev and the OpenSSF Scorecard
API; see their terms.
