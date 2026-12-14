"""Scaled sample with a repeatable root rule, plus root-cluster bootstrap intervals.

Sample "top": the 100 most downloaded npm packages and the 100 most downloaded PyPI
packages (frozen in data/roots_top.json with source and date), plus everything in their
resolved deps.dev trees. These are the packages almost every project inherits, so every
unique version counts, roots included.

Also recomputes the original 21-root pilot (study.py ROOTS, roots excluded as there)
with the same intervals, from the shared cache.

Usage:
    python scale.py            # fetch what is missing (cache in data/raw), write results/top100/
    python scale.py --offline  # replay from cache only
"""
import json
import os
import random
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import study
from study import analyze, default_version, graph, scorecard, version_info

ROOTS_FILE = os.path.join(study.HERE, "data", "roots_top.json")
OUT = os.path.join(study.OUT, "top100")
N = 100
PYPI_TOP = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
NPM_TOP = f"https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages?sort=downloads&order=desc&per_page={N}"


def fetch_roots():
    """Freeze the top-N lists once. The lists move monthly, so the frozen file is the sample."""
    def get(url):
        req = urllib.request.Request(url, headers={"User-Agent": "bear-provenance-study/1.0 (+https://github.com/ossf/wg-bear)"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    pypi, npm = get(PYPI_TOP), get(NPM_TOP)
    roots = {
        "npm": {"source": NPM_TOP, "period": "last-month", "fetched": study.time.strftime("%Y-%m-%d"),
                "packages": [[p["name"], p["downloads"]] for p in npm[:N]]},
        "pypi": {"source": PYPI_TOP, "period": "30 days", "list_updated": pypi["last_update"],
                 "packages": [[r["project"], r["download_count"]] for r in pypi["rows"][:N]]},
    }
    with open(ROOTS_FILE, "w", encoding="utf-8") as f:
        json.dump(roots, f, indent=1)


def collect(roots, include_roots):
    """roots: [(system, name)]. Returns (rows, membership {root label: set of node keys}, missing graphs)."""
    def tree(sn):
        system, name = sn
        ver = default_version(system, name)
        g = graph(system, name, ver)
        return system, name, ver, g
    with ThreadPoolExecutor(8) as ex:
        trees = list(ex.map(tree, roots))
    nodes, membership, missing = {}, {}, []
    for system, name, ver, g in trees:
        label = f"{system}:{name}@{ver}"
        if g is None:
            missing.append(label)
            if not include_roots:
                continue  # pilot rule: a root with no graph is dropped
            g = [(name, ver, "SELF")]  # top rule: the root itself is still a sampled package
        keys = {(system, dn, dv) for dn, dv, rel in g if include_roots or rel != "SELF"}
        membership[label] = keys
        for k in keys:
            nodes.setdefault(k, set()).add(label)
    if not include_roots:  # as study.py: a root version is never counted, even inside another root's tree
        root_keys = {(s, n, v) for s, n, v, g in trees if g is not None}
        nodes = {k: v for k, v in nodes.items() if k not in root_keys}
        membership = {l: m - root_keys for l, m in membership.items()}
    keys = sorted(nodes)
    with ThreadPoolExecutor(8) as ex:
        infos = list(ex.map(lambda k: version_info(*k), keys))
        repos = sorted({i["_scorecard_repo"] for i in infos})
        cards = dict(zip(repos, ex.map(scorecard, repos)))
    rows = []
    for k, info in zip(keys, infos):
        card = cards.get(info.pop("_scorecard_repo"))
        sr = next((c for c in card["checks"] if c["name"] == "Signed-Releases"), {}) if card else {}
        rows.append({"system": k[0], "name": k[1], "version": k[2], "is_root": False,
                     "inherited_by_roots": len(nodes[k]), **info,
                     "scorecard_repo": card["repo"]["name"] if card else "",
                     "scorecard_date": card["date"][:10] if card else "",
                     "overall_score": card["score"] if card else None,
                     "signed_releases": sr.get("score") if card else None,
                     "signed_releases_reason": sr.get("reason", "")})
    return rows, membership, missing, sum(c is None for c in cards.values()), len(repos)


def blind(r):
    return r["has_verified_attestation"] and r["signed_releases"] is not None and r["signed_releases"] <= 0


def metrics(rows):
    """The headline ratios, as (numerator, denominator)."""
    att = [r for r in rows if r["has_verified_attestation"]]
    att_sc = [r for r in att if r["signed_releases"] is not None]
    rep_sc = {r["scorecard_repo"] for r in att_sc}
    rep_blind = {r["scorecard_repo"] for r in att_sc if blind(r)}
    return {
        "attested_share_of_versions": (len(att), len(rows)),
        "attested_scored_not_credited": (sum(map(blind, att_sc)), len(att_sc)),
        "attested_repos_not_credited": (len(rep_blind), len(rep_sc)),
    }


def bootstrap(rows, membership, reps=2000, seed=1):
    """Root-cluster bootstrap: resample roots with replacement, take the union of their trees,
    recompute each ratio. 95% percentile interval.
    shortcut: union drops duplicate draws of a root (estimand is over unique versions), so the
    interval is a little wide-ish rather than tight; fine for a pilot, revisit with a statistician."""
    by_key = {(r["system"], r["name"], r["version"]): r for r in rows}
    labels = sorted(membership)
    rng = random.Random(seed)
    draws = {k: [] for k in metrics(rows)}
    roots_hit = []
    for _ in range(reps):
        pick = [rng.choice(labels) for _ in labels]
        keys = set().union(*(membership[l] for l in pick))
        for k, (num, den) in metrics([by_key[x] for x in keys]).items():
            draws[k].append(num / den if den else float("nan"))
        roots_hit.append(sum(any(blind(by_key[x]) for x in membership[l]) for l in pick) / len(pick))
    draws["roots_with_a_not_credited_attested_version"] = roots_hit

    def ci(v):
        v = sorted(x for x in v if x == x)
        return [round(v[int(0.025 * len(v))], 3), round(v[int(0.975 * len(v)) - 1], 3)]
    point = {k: [n, d, round(n / d, 3) if d else None] for k, (n, d) in metrics(rows).items()}
    hit = sum(any(blind(by_key[x]) for x in membership[l]) for l in labels)
    point["roots_with_a_not_credited_attested_version"] = [hit, len(labels), round(hit / len(labels), 3)]
    return {k: {"count": point[k][0], "of": point[k][1], "share": point[k][2], "ci95": ci(draws[k])} for k in point}


def repo_lookup(repos):
    """Would a Scorecard probe find the provenance from the repo side? One deps.dev
    GetProjectPackageVersions call per repo (the lookup ossf/scorecard#3038 was waiting for).
    Returns {repo: number of versions with a verified attestation naming the repo}, -1 on 404."""
    def one(repo):
        status, body = study.get_json(f"https://api.deps.dev/v3/projects/{study.q(repo.lower())}:packageversions")
        if status != 200:
            return repo, -1, 0, 0
        vs = body.get("versions", [])
        hit = sum(any(a.get("verified") for a in v.get("attestations") or []) for v in vs)
        # Scorecard's experimental releasesHaveVerifiedProvenance probe reads only slsaProvenances[0].verified
        slsa = sum(bool(v.get("slsaProvenances")) and v["slsaProvenances"][0].get("verified", False) for v in vs)
        return repo, hit, len(vs), slsa
    with ThreadPoolExecutor(8) as ex:
        return list(ex.map(one, sorted(repos)))


def self_check():
    r = lambda att, sr, repo: {"system": "npm", "name": repo, "version": "1", "has_verified_attestation": att,
                                "signed_releases": sr, "scorecard_repo": repo}
    rows = [r(True, -1, "a"), r(True, 10, "b"), r(False, 0, "c"), r(True, None, "d")]
    m = metrics(rows)
    assert m["attested_share_of_versions"] == (3, 4)
    assert m["attested_scored_not_credited"] == (1, 2)
    assert m["attested_repos_not_credited"] == (1, 2)
    mem = {"x": {("npm", "a", "1")}, "y": {("npm", "b", "1"), ("npm", "c", "1")}}
    b = bootstrap(rows[:3], mem, reps=200)
    assert b["roots_with_a_not_credited_attested_version"]["count"] == 1
    lo, hi = b["attested_scored_not_credited"]["ci95"]
    assert 0 <= lo <= 0.5 <= hi <= 1


def write(name, rows, membership, missing, sc_missing, repos_queried, include_roots):
    out = os.path.join(OUT if name == "top" else study.OUT, "")
    os.makedirs(out, exist_ok=True)
    s = analyze(rows)
    s["sample"] = name
    s["roots_counted_as_nodes"] = include_roots
    s["roots"] = len(membership)
    s["roots_without_depsdev_graph"] = missing
    s["unique_scorecard_repos_queried"] = repos_queried
    s["scorecard_404_or_non_github"] = sc_missing
    s["intervals"] = bootstrap(rows, membership)
    s["blind_spot_reasons"] = dict(Counter(r["signed_releases_reason"] for r in rows if blind(r)))
    shared = Counter()
    for r in rows:
        if blind(r):
            shared[r["scorecard_repo"]] += r["inherited_by_roots"]
    s["not_credited_repos_by_roots_inheriting"] = shared.most_common(15)
    if name == "top":
        found = repo_lookup({r["scorecard_repo"] for r in rows if blind(r)})
        s["repo_side_lookup_of_not_credited_repos"] = {
            "repos": len(found),
            "found_verified_attestation": sum(h > 0 for _, h, _, _ in found),
            "found_via_slsaProvenances_field": sum(sl > 0 for _, _, _, sl in found),
            "list_capped_at_1500_versions": sum(n >= 1500 for _, _, n, _ in found),
            "missed": [f"{r} (versions listed: {n})" for r, h, n, _ in found if h <= 0],
        }
    fname = "summary.json" if name == "top" else "intervals_pilot.json"
    with open(os.path.join(out, fname), "w", encoding="utf-8") as f:
        json.dump(s if name == "top" else {"sample": "pilot", "intervals": s["intervals"]}, f, indent=2)
    if name == "top":
        with open(os.path.join(out, "nodes.csv"), "w", newline="", encoding="utf-8") as f:
            w = study.csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    return s


def main():
    study.self_check()
    self_check()
    if not os.path.exists(ROOTS_FILE):
        if study.OFFLINE:
            raise SystemExit("no data/roots_top.json in --offline mode")
        fetch_roots()
    with open(ROOTS_FILE, encoding="utf-8") as f:
        top = json.load(f)
    pilot = collect([(s, n) for s, names in study.ROOTS.items() for n in names], include_roots=False)
    p = write("pilot", *pilot, include_roots=False)
    t = write("top", *collect([(s, n) for s in ("npm", "pypi") for n, _ in top[s]["packages"]], include_roots=True),
              include_roots=True)
    print(json.dumps({"pilot": p["intervals"], "top": {k: v for k, v in t.items() if k not in ("roots_table",)}}, indent=1))


if __name__ == "__main__":
    main()
