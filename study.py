"""Registry provenance vs Scorecard Signed-Releases in inherited dependency trees.

Question: when a dependency publishes a verified, Sigstore-backed provenance
attestation to its registry (npm provenance, PyPI PEP 740), does OpenSSF
Scorecard's Signed-Releases check give it credit? Signed-Releases only looks at
GitHub release assets, so registry-native signing may be invisible to it.

Data: deps.dev v3 (dependency graphs, versions, attestations) and
api.securityscorecards.dev (Scorecard results). No API keys. Standard library only.

Usage:
    python study.py           # fetch (uses cache in data/raw), analyze, write results/
    python study.py --offline # analyze from cache only, fail on a cache miss
"""
import csv
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "data", "raw")
OUT = os.path.join(HERE, "results")
OFFLINE = "--offline" in sys.argv
DEPSDEV = "https://api.deps.dev/v3/systems"
SCORECARD = "https://api.securityscorecards.dev/projects"

# Convenience sample: popular, actively maintained roots (the kind the study calls "well scored").
ROOTS = {
    "npm": ["express", "axios", "webpack", "eslint", "jest", "vite", "next", "mocha",
            "nodemon", "socket.io", "@babel/core", "@angular/core"],
    "pypi": ["requests", "flask", "django", "fastapi", "pandas", "scikit-learn", "httpx",
             "black", "pytest", "sphinx", "boto3", "celery"],
}


def get_json(url):
    """GET url as JSON, cached on disk. Returns (status, body). 404 is cached too."""
    path = os.path.join(RAW, hashlib.sha256(url.encode()).hexdigest()[:24] + ".json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            rec = json.load(f)
        return rec["status"], rec["body"]
    if OFFLINE:
        raise SystemExit(f"cache miss in --offline mode: {url}")
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "bear-provenance-study"})
            with urllib.request.urlopen(req, timeout=60) as r:
                status, body = r.status, json.load(r)
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                status, body = 404, None
                break
            if attempt == 3:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 3:
                raise
        time.sleep(2 ** attempt)  # transient error: retry, never cache it
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"url": url, "status": status, "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "body": body}, f)
    return status, body


def q(s):
    return urllib.parse.quote(s, safe="")


def default_version(system, name):
    _, body = get_json(f"{DEPSDEV}/{system}/packages/{q(name)}")
    return next(v["versionKey"]["version"] for v in body["versions"] if v.get("isDefault"))


def graph(system, name, version):
    _, body = get_json(f"{DEPSDEV}/{system}/packages/{q(name)}/versions/{q(version)}:dependencies")
    if body is None:  # deps.dev has no resolved graph for this version (seen for fresh releases)
        return None
    return [(n["versionKey"]["name"], n["versionKey"]["version"], n["relation"]) for n in body["nodes"]]


def norm_repo(url):
    """'git+https://github.com/Foo/bar.git' or 'github.com/foo/bar' -> 'github.com/foo/bar' (lowercase)."""
    if not url:
        return ""
    u = url.lower().split("://")[-1].removesuffix(".git").strip("/")
    parts = u.split("/")
    return "/".join(parts[:3]) if len(parts) >= 3 and parts[0] == "github.com" else ""


def scorecard_repo(att_repo, meta_repo):
    """Repo to look up in Scorecard: the source repo from metadata, as other BEAR pilots do.
    The attestation URL is used only to restore GitHub casing, or when metadata has no link."""
    att = att_repo.split("://")[-1].removesuffix(".git").strip("/")
    if att and (not meta_repo or norm_repo(att) == norm_repo(meta_repo)):
        return att
    return meta_repo


def version_info(system, name, version):
    _, v = get_json(f"{DEPSDEV}/{system}/packages/{q(name)}/versions/{q(version)}")
    atts = v.get("attestations") or []
    verified = [a for a in atts if a.get("verified")]
    meta_repo = next((p["projectKey"]["id"] for p in v.get("relatedProjects", [])
                      if p["relationType"] == "SOURCE_REPO" and p["relationProvenance"] == "UNVERIFIED_METADATA"), "")
    # Attestation repo keeps GitHub's real casing; the Scorecard API is case sensitive.
    att_repo = verified[0].get("sourceRepository", "") if verified else ""
    return {
        "has_verified_attestation": bool(verified),
        "attestation_types": ";".join(sorted({a.get("type", "") for a in verified})),
        "attestation_repo": norm_repo(att_repo),
        "metadata_repo": norm_repo(meta_repo),
        "_scorecard_repo": scorecard_repo(att_repo, meta_repo),
        "published": v.get("publishedAt", ""),
    }


def scorecard(repo):
    if not repo.startswith("github.com/"):
        return None
    status, body = get_json(f"{SCORECARD}/{repo}")
    return body if status == 200 else None


def sr_bucket(score):
    if score is None:
        return "no_scorecard"
    if score < 0:
        return "inconclusive(-1)"
    if score == 0:
        return "0"
    if score < 8:
        return "1-7"
    return "8-10"


def analyze(rows):
    """Summary numbers from per-node rows. Pure function so the self-check can test it."""
    deps = [r for r in rows if not r["is_root"]]
    prov = [r for r in deps if r["has_verified_attestation"]]
    with_sc = [r for r in deps if r["signed_releases"] is not None]
    blind = [r for r in prov if r["signed_releases"] is not None and r["signed_releases"] <= 0]
    sr_fail = [r for r in with_sc if r["signed_releases"] <= 0]
    # Counterfactual: credit verified registry provenance as a signed release.
    sr_fail_adj = [r for r in sr_fail if not r["has_verified_attestation"]]
    linked = [r for r in prov if r["metadata_repo"]]
    mismatch = [r for r in linked if r["metadata_repo"] != r["attestation_repo"]]
    return {
        "dependency_nodes": len(deps),
        "with_verified_attestation": len(prov),
        "with_scorecard": len(with_sc),
        "attested_with_scorecard": sum(r["signed_releases"] is not None for r in prov),
        "attested_but_signed_releases_le_0": len(blind),
        "signed_releases_le_0_of_scored": len(sr_fail),
        "signed_releases_le_0_if_registry_provenance_counted": len(sr_fail_adj),
        "attested_overall_score_lt_5": sum(r["overall_score"] is not None and r["overall_score"] < 5 for r in prov),
        "attested_with_metadata_repo": len(linked),
        "attestation_repo_ne_metadata_repo": len(mismatch),
        "attested_without_metadata_repo": len(prov) - len(linked),
        "unique_repos": {
            "dependency_repos_with_scorecard": len({r["scorecard_repo"] for r in with_sc}),
            "attested_repos": len({r["attestation_repo"] for r in prov}),
            "attested_repos_with_scorecard": len({r["scorecard_repo"] for r in prov if r["signed_releases"] is not None}),
            "attested_repos_signed_releases_le_0": len({r["scorecard_repo"] for r in blind}),
            "repos_signed_releases_le_0": len({r["scorecard_repo"] for r in sr_fail}),
            "repos_signed_releases_le_0_if_registry_provenance_counted": len({r["scorecard_repo"] for r in sr_fail_adj}),
        },
        "signed_releases_buckets_all_scored": dict(Counter(sr_bucket(r["signed_releases"]) for r in with_sc)),
        "signed_releases_buckets_attested": dict(Counter(sr_bucket(r["signed_releases"]) for r in prov)),
        "by_ecosystem": {
            eco: {"dependency_nodes": sum(r["system"] == eco for r in deps),
                  "with_verified_attestation": sum(r["system"] == eco for r in prov),
                  "attested_but_signed_releases_le_0": sum(r["system"] == eco for r in blind)}
            for eco in sorted({r["system"] for r in deps})
        },
    }


def self_check():
    base = {"system": "npm", "is_root": False, "scorecard_repo": "github.com/a/b", "metadata_repo": "github.com/a/b", "attestation_repo": "github.com/a/b", "overall_score": 6.0}
    rows = [
        {**base, "has_verified_attestation": True, "signed_releases": -1},   # blind spot
        {**base, "has_verified_attestation": True, "signed_releases": 10},   # credited
        {**base, "has_verified_attestation": False, "signed_releases": 0},   # real fail
        {**base, "has_verified_attestation": False, "signed_releases": None},  # no Scorecard
        {**base, "is_root": True, "has_verified_attestation": True, "signed_releases": -1},  # roots excluded
        {**base, "has_verified_attestation": True, "signed_releases": None, "attestation_repo": "github.com/x/y"},
    ]
    s = analyze(rows)
    assert s["dependency_nodes"] == 5 and s["with_verified_attestation"] == 3
    assert s["attested_but_signed_releases_le_0"] == 1
    assert s["signed_releases_le_0_of_scored"] == 2
    assert s["signed_releases_le_0_if_registry_provenance_counted"] == 1
    assert s["attestation_repo_ne_metadata_repo"] == 1
    assert s["unique_repos"]["attested_repos"] == 2
    assert scorecard_repo("https://github.com/Foo/Bar", "github.com/foo/bar") == "github.com/Foo/Bar"
    assert scorecard_repo("https://github.com/numpy/numpy-release", "github.com/numpy/numpy") == "github.com/numpy/numpy"
    assert norm_repo("git+https://github.com/Foo/Bar.git") == "github.com/foo/bar"
    assert norm_repo("https://gitlab.com/a/b") == ""
    assert sr_bucket(-1) == "inconclusive(-1)" and sr_bucket(9) == "8-10"


def main():
    self_check()
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)
    nodes = {}  # (system, name, version) -> set of roots that inherit it
    roots_used, roots_missing = [], []
    for system, names in ROOTS.items():
        for name in names:
            ver = default_version(system, name)
            g = graph(system, name, ver)
            if g is None:
                roots_missing.append(f"{system}:{name}@{ver}")
                continue
            roots_used.append((system, name, ver))
            for dn, dv, rel in g:
                nodes.setdefault((system, dn, dv), set()).add(f"{system}:{name}@{ver}")
    keys = sorted(nodes)
    with ThreadPoolExecutor(8) as ex:
        infos = list(ex.map(lambda k: version_info(*k), keys))
        repos = sorted({i["_scorecard_repo"] for i in infos})
        cards = dict(zip(repos, ex.map(scorecard, repos)))
    root_keys = set(roots_used)
    rows = []
    for k, info in zip(keys, infos):
        card = cards.get(info.pop("_scorecard_repo"))
        checks = {c["name"]: c for c in card["checks"]} if card else {}
        sr = checks.get("Signed-Releases", {})
        rows.append({
            "system": k[0], "name": k[1], "version": k[2], "is_root": k in root_keys,
            "inherited_by_roots": len(nodes[k]), **info,
            "scorecard_repo": card["repo"]["name"] if card else "",
            "scorecard_date": card["date"][:10] if card else "",
            "overall_score": card["score"] if card else None,
            "signed_releases": sr.get("score") if card else None,
            "signed_releases_reason": sr.get("reason", ""),
            "packaging": checks.get("Packaging", {}).get("score") if card else None,
        })
    with open(os.path.join(OUT, "nodes.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    summary = analyze(rows)
    summary["roots"] = [f"{s}:{n}@{v}" for s, n, v in roots_used]
    summary["roots_without_depsdev_graph"] = roots_missing
    summary["unique_scorecard_repos_queried"] = len(repos)
    summary["scorecard_404_or_non_github"] = sum(c is None for c in cards.values())
    blind = [r for r in rows if not r["is_root"] and r["has_verified_attestation"]
             and r["signed_releases"] is not None and r["signed_releases"] <= 0]
    summary["blind_spot_reasons"] = dict(Counter(r["signed_releases_reason"] for r in blind))
    summary["attestation_repo_mismatches"] = [f"{r['system']}:{r['name']}@{r['version']} metadata={r['metadata_repo'] or '(none)'} attestation={r['attestation_repo']}"
                                          for r in rows if r["has_verified_attestation"] and r["metadata_repo"] != r["attestation_repo"]]
    summary["roots_table"] = [{"root": f"{r['system']}:{r['name']}@{r['version']}",
                               "has_verified_attestation": r["has_verified_attestation"],
                               "signed_releases": r["signed_releases"], "overall_score": r["overall_score"]}
                              for r in rows if r["is_root"]]
    with open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps({k: v for k, v in summary.items() if k not in ("roots", "roots_table")}, indent=2))


if __name__ == "__main__":
    main()
