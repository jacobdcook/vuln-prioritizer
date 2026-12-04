#!/usr/bin/env python3
"""Rank vulnerability findings by real-world risk, not CVSS alone.

Joins scanner findings with CISA KEV (exploited in the wild) and FIRST EPSS
(probability of exploitation in the next 30 days), then adds asset context
(criticality, internet exposure). Every ranking comes with plain reasons.
"""
import argparse
import csv
import json
import re
import sys
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
HEADERS = {"User-Agent": "vuln-prioritizer/0.1"}
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
EPSS_HIGH = 0.10  # commonly cited cut line; FIRST endorses no threshold, tune to remediation capacity
TIERS = ["Fix now", "Fix this week", "Fix this cycle", "Track"]
YES, NO = {"yes", "y", "true", "1", "x", "external"}, {"no", "n", "false", "0", "", "internal"}


def warn(msg):
    print(msg, file=sys.stderr)


def rows(f, path, needed):
    reader = csv.DictReader(f)
    missing = [c for c in needed if c not in (reader.fieldnames or [])]
    if missing:
        raise ValueError(f"{path} is missing column(s): {', '.join(missing)}")
    return enumerate(reader, start=2)


def number(v, lo, hi):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if lo <= x <= hi else None  # nan/inf fail the comparison too


def pct(e):
    # rounding must not show a 0.99999 EPSS as 100.0% (certain) or 0.0004 as 0.0% (impossible)
    return ">99.9%" if e >= 0.9995 else "<0.1%" if 0 < e < 0.0005 else f"{e:.1%}"


def fetch_json(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=HEADERS), timeout=30) as r:
        return json.load(r)


def read_json(path):
    with open(path) as f:
        return json.load(f)


def load_kev(path=None):
    data = read_json(path) if path else fetch_json(KEV_URL)
    return {v["cveID"]: v for v in data["vulnerabilities"]}


def load_epss(cves, path=None):
    if path:
        rows = read_json(path)["data"]
    else:
        rows, cves = [], sorted(cves)
        for i in range(0, len(cves), 50):
            rows += fetch_json(EPSS_URL + ",".join(cves[i:i + 50]))["data"]
    return {r["cve"]: float(r["epss"]) for r in rows}


def load_assets(path):
    assets = {}
    with open(path, newline="", encoding="utf-8-sig") as f:
        for n, row in rows(f, path, ["asset_id", "hostname", "criticality", "internet_facing"]):
            crit = number(row.get("criticality"), 1, 5)
            if crit is None:
                warn(f"assets line {n}: bad criticality {row.get('criticality')!r}, assuming 3")
                crit = 3
            face = (row.get("internet_facing") or "").strip().lower()
            if face not in YES | NO:
                warn(f"assets line {n}: unclear internet_facing {face!r}, treating as internet-facing to be safe")
            assets[row["asset_id"].strip()] = {
                "hostname": (row.get("hostname") or "").strip(),
                "criticality": int(crit),
                "internet_facing": face not in NO,
            }
    return assets


def load_findings(path):
    findings = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for n, row in rows(f, path, ["asset_id", "cve", "cvss"]):
            cve = (row.get("cve") or "").strip().upper()
            if not CVE_RE.match(cve):
                warn(f"skipping line {n}: bad CVE id {row.get('cve')!r}")
                continue
            cvss = number(row.get("cvss"), 0, 10)
            if cvss is None:
                warn(f"skipping line {n}: bad CVSS {row.get('cvss')!r}")
                continue
            findings.append({"asset_id": (row.get("asset_id") or "").strip(), "cve": cve, "cvss": cvss})
    return findings


def load_trivy(path):
    """Findings from a Trivy JSON report (trivy image -f json). The scanned image name is the asset_id."""
    report = read_json(path)
    if not isinstance(report, dict) or "SchemaVersion" not in report:  # every Trivy JSON report carries it
        raise ValueError(f"{path} is not a Trivy JSON report")
    worst, skipped = {}, 0
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            cve = str(v.get("VulnerabilityID") or "").upper()
            if not CVE_RE.match(cve):
                skipped += 1  # GHSA and distro advisory ids have no KEV or EPSS entry to join on
                continue
            scores = [number(src.get("V3Score"), 0, 10) for src in (v.get("CVSS") or {}).values()]
            cvss = max((x for x in scores if x is not None), default=None)
            # one CVE often hits several packages in an image: keep it once, with the highest score any source gives
            if cve not in worst or (cvss or 0) > (worst[cve] or 0):
                worst[cve] = cvss
    if skipped:
        warn(f"skipped {skipped} finding(s) with no CVE id")
    asset = str(report.get("ArtifactName") or "").strip()
    return [{"asset_id": asset, "cve": cve, "cvss": cvss} for cve, cvss in worst.items()]


def rank(findings, assets, kev, epss):
    ranked = []
    for f in findings:
        asset = assets.get(f["asset_id"])
        known = asset is not None
        asset = asset or {"hostname": "?", "criticality": 3, "internet_facing": False}
        k, scored, cvss = kev.get(f["cve"]), epss.get(f["cve"]), f["cvss"]
        e = scored or 0.0
        exposed, crit = asset["internet_facing"], asset["criticality"]
        important = exposed or crit >= 4

        if k and important:
            tier = 0
        elif k or (e >= EPSS_HIGH and important):
            tier = 1
        elif e >= EPSS_HIGH or (cvss or 0) >= 7.0:
            tier = 2
        else:
            tier = 3

        why = []
        if k:
            why.append(f"on CISA KEV since {k['dateAdded']} (exploited in the wild)")
            if k.get("knownRansomwareCampaignUse") == "Known":
                why.append("used in ransomware campaigns")
        why.append(f"EPSS {pct(e)} chance of exploitation in 30 days" if scored is not None else "no EPSS score yet")
        why.append(f"CVSS {cvss}" if cvss is not None else "no CVSS score in scan")  # Trivy rows can lack one; never drop them
        if exposed:
            why.append("internet-facing")
        why.append(f"asset criticality {crit}/5" if known else "asset NOT in inventory (assumed criticality 3, not internet-facing)")

        # KEV entries carry CISA's own remediation instruction and deadline; pass them through untouched
        action = ""
        if k and k.get("requiredAction"):
            due = f" (CISA due date {k['dueDate']})" if k.get("dueDate") else ""
            action = f"{k.get('vulnerabilityName') or f['cve']}: {k['requiredAction']}{due}"

        ranked.append({**f, "hostname": asset["hostname"], "tier": tier, "epss": e, "kev": bool(k),
                       "criticality": crit, "why": "; ".join(why), "action": action})
    return sorted(ranked, key=lambda r: (r["tier"], -r["epss"], -(r["cvss"] or 0), -r["criticality"]))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--assets", default="sample/assets.csv")
    p.add_argument("--findings", default="sample/findings.csv")
    p.add_argument("--trivy", help="Trivy JSON report (trivy image -f json) to use instead of --findings")
    p.add_argument("--kev-file", help="local KEV JSON instead of downloading")
    p.add_argument("--epss-file", help="local EPSS JSON instead of calling the API")
    p.add_argument("--csv", help="also write results to this CSV file")
    a = p.parse_args(argv)

    try:
        findings = load_trivy(a.trivy) if a.trivy else load_findings(a.findings)
        ranked = rank(findings, load_assets(a.assets), load_kev(a.kev_file),
                      load_epss({f["cve"] for f in findings}, a.epss_file))
    except (OSError, ValueError, KeyError, TypeError) as e:
        what = f"missing column {e}" if isinstance(e, KeyError) else f"{type(e).__name__}: {e}"
        sys.exit(f"error: {what}")

    for i, r in enumerate(ranked, 1):
        print(f"{i:>2}. [{TIERS[r['tier']]}] {r['cve']} on {r['hostname']} ({r['asset_id']})")
        print(f"    why: {r['why']}")
        if r["action"]:
            print(f"    do:  {r['action']}")
    if a.csv:
        with open(a.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["rank", "tier", "cve", "asset_id", "hostname", "cvss", "epss", "kev", "criticality", "why", "action"])
            w.writeheader()
            for i, r in enumerate(ranked, 1):
                w.writerow({"rank": i, **{k: r[k] for k in w.fieldnames if k != "rank"}, "tier": TIERS[r["tier"]]})


if __name__ == "__main__":
    main()
