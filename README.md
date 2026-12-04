# vuln-prioritizer

[![tests](https://github.com/jacobdcook/vuln-prioritizer/actions/workflows/tests.yml/badge.svg)](https://github.com/jacobdcook/vuln-prioritizer/actions/workflows/tests.yml)

Ranks vulnerability scan findings by real-world risk instead of CVSS alone.

CVSS tells you how bad a bug *could* be. It does not tell you whether anyone is
exploiting it, or whether the box it sits on matters. This tool joins scanner
findings with two free public feeds and your asset inventory:

| Signal | Source | Question it answers |
|---|---|---|
| KEV | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Is this being exploited in the wild right now? |
| EPSS | [FIRST EPSS API](https://www.first.org/epss/) | How likely is exploitation in the next 30 days? |
| CVSS | your scanner export | How severe is it in theory? |
| Asset context | your inventory CSV | Is the box internet-facing? How critical is it (1-5)? |

Every result comes with a plain-language "why", so the ranking can be checked by
a human instead of trusted blindly. Findings on the KEV list also get a "do" line:
CISA's own required action and due date for that CVE, passed through word for word.

## Tiers

| Tier | Rule |
|---|---|
| Fix now | On KEV **and** (internet-facing or criticality 4-5) |
| Fix this week | On KEV, or EPSS >= 10% on an internet-facing / critical asset |
| Fix this cycle | EPSS >= 10%, or CVSS >= 7.0 |
| Track | Everything else |

Within a tier: higher EPSS first, then CVSS, then asset criticality.

## Run

Python 3.9+, standard library only, no installs.

```
python3 prioritize.py                         # sample data, live KEV + EPSS
python3 prioritize.py --assets my_assets.csv --findings my_scan.csv --csv ranked.csv
python3 prioritize.py --trivy scan.json --assets my_assets.csv     # rank a Trivy scan directly
python3 prioritize.py --kev-file kev.json --epss-file epss.json   # offline
python3 -m unittest discover -s tests
```

Input formats: see `sample/assets.csv` (`asset_id,hostname,criticality,internet_facing`)
and `sample/findings.csv` (`asset_id,cve,cvss`). Invalid CVE ids are skipped with a
warning, and so are rows with a blank or out-of-range CVSS. Findings on assets
missing from the inventory are kept and flagged (assumed criticality 3, not
internet-facing). `internet_facing` accepts yes/y/true/1 and no/n/false/0; anything
else gets a warning and is treated as internet-facing, so a typo never hides
exposure. Excel CSVs (UTF-8 with BOM) work as-is.

Trivy: `trivy image -f json -o scan.json <image>` makes the report `--trivy` reads.
The image name is used as the `asset_id`, so add a row with that name to your assets
CSV to give the image a criticality and exposure. A CVE that Trivy lists under
several packages is ranked once, with the highest CVSS v3 score any source gives.
Findings with no CVSS score are kept (KEV and EPSS still rank them); advisory ids
that are not CVEs (GHSA and similar) are skipped and counted in a warning.

Offline files: `kev.json` is the [CISA KEV feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)
saved as-is; `epss.json` is a saved response from
`https://api.first.org/data/v1/epss?cve=CVE-...,CVE-...`.

## Sample output

The assets and findings are made up; the CVEs and feed data are real (live pull, 2026-11-30; EPSS moves daily).
Note the three CVSS 9.8 findings landing *below* an 8.8 and an 8.1: the 8.8 is
actively exploited, and the 8.1 has a 60% exploit probability on a critical
database server.

```
 1. [Fix now] CVE-2021-44228 on web-portal-01 (A2)
    why: on CISA KEV since 2021-12-10 (exploited in the wild); used in ransomware campaigns; EPSS >99.9% chance of exploitation in 30 days; CVSS 10.0; internet-facing; asset criticality 4/5
    do:  Apache Log4j2 Remote Code Execution Vulnerability: For all affected software assets for which updates exist, the only acceptable remediation actions are: 1) Apply updates; OR 2) remove affected assets from agency networks. Temporary mitigations using one of the measures provided at https://www.cisa.gov/uscert/ed-22-02-apache-log4j-recommended-mitigation-measures are only acceptable until updates are available. (CISA due date 2021-12-24)
 2. [Fix now] CVE-2024-3400 on vpn-gw-01 (A1)
    why: on CISA KEV since 2024-04-12 (exploited in the wild); used in ransomware campaigns; EPSS 93.0% chance of exploitation in 30 days; CVSS 10.0; internet-facing; asset criticality 5/5
    do:  Palo Alto Networks PAN-OS Command Injection Vulnerability: Apply mitigations per vendor instructions as they become available. Otherwise, users with vulnerable versions of affected devices should enable Threat Prevention IDs available from the vendor. See the vendor bulletin for more details and a patch release schedule. (CISA due date 2024-04-19)
 3. [Fix this week] CVE-2021-34527 on print-srv-02 (A4)
    why: on CISA KEV since 2021-11-03 (exploited in the wild); used in ransomware campaigns; EPSS 99.8% chance of exploitation in 30 days; CVSS 8.8; asset criticality 2/5
    do:  Microsoft Windows Print Spooler Remote Code Execution Vulnerability: Apply updates per vendor instructions. (CISA due date 2022-05-03)
 4. [Fix this week] CVE-2024-6387 on hr-db-01 (A3)
    why: EPSS 60.5% chance of exploitation in 30 days; CVSS 8.1; asset criticality 5/5
 5. [Fix this cycle] CVE-2022-42889 on dev-test-07 (A5)
    why: EPSS 95.2% chance of exploitation in 30 days; CVSS 9.8; asset criticality 1/5
 6. [Fix this cycle] CVE-2024-47092 on monitor-01 (A6)
    why: EPSS 0.6% chance of exploitation in 30 days; CVSS 9.8; asset criticality 4/5
 7. [Fix this cycle] CVE-2025-1889 on dev-test-07 (A5)
    why: EPSS 0.4% chance of exploitation in 30 days; CVSS 9.8; asset criticality 1/5
 8. [Track] CVE-2025-1906 on print-srv-02 (A4)
    why: EPSS 0.8% chance of exploitation in 30 days; CVSS 4.7; asset criticality 2/5
```

## Limits

- CVSS comes from the scanner export; the tool does not look it up.
- The 10% EPSS cut line and the tier rules are a starting point, not a standard.
  Tune them to your environment.
- Scanner input is a plain CSV or a Trivy JSON report. No Nessus/Qualys adapter and
  no ticketing integration yet; output is terminal text or CSV.
- Free public data only. No paid threat intel, no internal logs, and no AI: every
  line of output traces to a feed field or an input row. The "do" line exists only
  for KEV entries, because that is the only free source of remediation text.
