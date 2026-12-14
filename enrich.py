"""Add verified registry provenance to an SBOM or a purl list, for other BEAR pipelines.

For each npm or PyPI component it asks deps.dev whether that exact version carries a
verified attestation (npm provenance, PyPI PEP 740), which repository the attestation
names, which repository the package metadata claims, and what Scorecard's
Signed-Releases says about that repository. Other ecosystems are passed through.

Input:  a CycloneDX JSON SBOM (e.g. `syft scan dir:. -o cyclonedx-json`) or a text file
        with one purl per line.
Output: a CSV, one row per component; with --sbom-out, the same CycloneDX file with
        properties added to each enriched component (GUAC and other tools keep them).

Usage:
    python enrich.py sbom.cdx.json enriched.csv [--sbom-out sbom.enriched.cdx.json] [--offline]
    python enrich.py purls.txt enriched.csv
"""
import csv
import json
import re
import sys
import urllib.parse

import study
from study import DEPSDEV, get_json, q, scorecard, version_info

PROP = "bear-provenance-gap:"  # property namespace, ours, so it never collides with a CycloneDX taxonomy


def parse_purl(purl):
    """'pkg:npm/%40scope/name@1.0.0?x=y' -> ('npm', '@scope/name', '1.0.0'); None if not npm/pypi or no version."""
    m = re.match(r"pkg:(npm|pypi)/([^@?#]+)@([^?#]+)", purl or "")
    if not m:
        return None
    system, name, version = m.group(1), urllib.parse.unquote(m.group(2)), urllib.parse.unquote(m.group(3))
    if system == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()  # PEP 503 name, which deps.dev uses
    return system, name, version


def enrich(purl):
    row = {"purl": purl, "status": "unsupported", "has_verified_attestation": "", "attestation_types": "",
           "attestation_repo": "", "metadata_repo": "", "repo_mismatch": "", "scorecard_repo": "",
           "signed_releases": "", "signed_releases_reason": ""}
    key = parse_purl(purl)
    if not key:
        return row
    status, _ = get_json(f"{DEPSDEV}/{key[0]}/packages/{q(key[1])}/versions/{q(key[2])}")
    if status != 200:
        row["status"] = "not_in_depsdev"
        return row
    info = version_info(*key)
    card = scorecard(info.pop("_scorecard_repo"))
    sr = next((c for c in card["checks"] if c["name"] == "Signed-Releases"), {}) if card else {}
    row.update(info, status="ok",
               repo_mismatch=bool(info["attestation_repo"] and info["metadata_repo"]
                                  and info["attestation_repo"] != info["metadata_repo"]),
               scorecard_repo=card["repo"]["name"] if card else "",
               signed_releases=sr.get("score", "") if card else "",
               signed_releases_reason=sr.get("reason", ""))
    row.pop("published", None)
    return row


def read_input(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if text.lstrip().startswith("{"):
        sbom = json.loads(text)
        return sbom, [c.get("purl", "") for c in sbom.get("components", [])]
    return None, [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def add_properties(sbom, rows):
    by_purl = {r["purl"]: r for r in rows if r["status"] == "ok"}
    for c in sbom.get("components", []):
        r = by_purl.get(c.get("purl"))
        if not r:
            continue
        props = [p for p in c.get("properties", []) if not p.get("name", "").startswith(PROP)]
        props.append({"name": PROP + "verified-attestation", "value": str(r["has_verified_attestation"]).lower()})
        for field in ("attestation_types", "attestation_repo", "metadata_repo", "signed_releases"):
            if r[field] not in ("", None):
                props.append({"name": PROP + field.replace("_", "-"), "value": str(r[field])})
        c["properties"] = props
    return sbom


def self_check():
    assert parse_purl("pkg:npm/%40sigstore/core@3.0.0") == ("npm", "@sigstore/core", "3.0.0")
    assert parse_purl("pkg:pypi/Typing_Extensions@4.12.2") == ("pypi", "typing-extensions", "4.12.2")
    assert parse_purl("pkg:npm/semver@7.6.0?package-id=abc") == ("npm", "semver", "7.6.0")
    assert parse_purl("pkg:golang/github.com/a/b@v1.0.0") is None
    assert parse_purl("pkg:npm/semver") is None
    sbom = {"components": [{"purl": "pkg:npm/a@1", "properties": [{"name": PROP + "old", "value": "x"}]}, {"purl": "pkg:npm/b@1"}]}
    row = {"purl": "pkg:npm/a@1", "status": "ok", "has_verified_attestation": True, "attestation_types": "t",
           "attestation_repo": "github.com/a/a", "metadata_repo": "", "signed_releases": -1}
    out = add_properties(sbom, [row])["components"]
    names = [p["name"] for p in out[0]["properties"]]
    assert names == [PROP + "verified-attestation", PROP + "attestation-types", PROP + "attestation-repo", PROP + "signed-releases"]
    assert "properties" not in out[1]


def main():
    self_check()
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) < 2:
        raise SystemExit(__doc__)
    sbom, purls = read_input(args[0])
    with study.ThreadPoolExecutor(8) as ex:
        rows = list(ex.map(enrich, purls))
    with open(args[1], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    if "--sbom-out" in sys.argv:
        if sbom is None:
            raise SystemExit("--sbom-out needs a CycloneDX input")
        with open(sys.argv[sys.argv.index("--sbom-out") + 1], "w", encoding="utf-8") as f:
            json.dump(add_properties(sbom, rows), f, indent=1)
    ok = [r for r in rows if r["status"] == "ok"]
    att = [r for r in ok if r["has_verified_attestation"]]
    scored = [r for r in att if r["signed_releases"] != ""]
    print(json.dumps({
        "components": len(rows), "npm_or_pypi_found_in_depsdev": len(ok),
        "with_verified_attestation": len(att), "attested_with_scorecard": len(scored),
        "attested_but_signed_releases_le_0": sum(r["signed_releases"] <= 0 for r in scored),
        "attested_repo_differs_from_metadata_repo": sum(r["repo_mismatch"] is True for r in att),
        "attested_without_metadata_repo": sum(not r["metadata_repo"] for r in att),
    }, indent=1))


if __name__ == "__main__":
    main()
