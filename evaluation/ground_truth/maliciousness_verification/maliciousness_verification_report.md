# E4 — Independent Maliciousness Evidence Verification Report

- Retrieval date: `2026-12-29`
- Scope: evidence research against `evaluation/ground_truth/unique_units.csv`; no final `maliciousness_truth` or `vulnerability_truth` labels assigned.
- Assessment-system OpenSSF malicious-package snapshot and OSV results were not used as ground truth.

## 1. Inventory units screened
- `5308` unique `(npm, package_name, package_version)` units; `2946` distinct package names.
- All 5,308 units checked for exact-name and exact-version overlap against documented malicious npm incidents.

## 2. Incident sources examined
- `26` distinct incident source URLs successfully retrieved (HTTP 200) and inspected; raw responses cached under `C:\Users\User\AppData\Local\Temp\opencode\mal_src`.
- Primary/original sources: ESLint 2018 postmortem, archived npm Security event-stream analysis, Mandiant, maintainer issues `dominictarr/rc#131` and `veged/coa#99`, maintainer-reviewed GHSAs, Sonatype, Semgrep, Aikido, Socket, Microsoft Threat Intelligence, Wiz Research, JFrog Security Research.
- `S26` (Cobenian aggregated list of 5,843 npm malicious versions from multiple 2025–2026 campaigns) was used only as a discovery index, not as independent evidence or ground truth.
- Three additional URLs were attempted but excluded from the examined-source count because retrieval failed: `https://cert.europa.eu/publications/security-advisories/2021-062` (URLError), `https://www.cisa.gov/news-events/alerts/2026/04/20/supply-chain-compromise-impacts-axios-node-package-manager` (HTTP 403), `https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem` (HTTP 403).

## 3. Candidate associations
- `118` candidate associations (`MALC0001`–`MALC0118`) across `118` exact package-version units and `7` documented incidents.
- Candidate association means an inventory unit whose exact package name appears in an authoritative incident's affected-package list; it does not mean the collected version is malicious.

## 4. Exact package-version matches
- `0` exact `(package_name, package_version)` matches to any independently documented malicious release.
- `0` associations with `exact_version_match=yes`; all candidate associations are `verified_not_applicable`.

## 5. Independently supported malicious versions
- `0` inventory units with `verified_supported` independent maliciousness evidence.
- Documented malicious versions in candidate packages were deliberately absent from the collected lockfiles (adjacent clean versions only, e.g. `chalk@5.6.2` vs malicious `chalk@5.6.1`, `debug@4.4.3` vs malicious `debug@4.4.2`, `axios@1.7.9` vs malicious `axios@1.14.1`/`0.30.4`, `rc@1.2.8` vs malicious `rc@1.2.9`/`1.3.9`/`2.3.9`, `colors@1.4.0` vs malicious `colors@1.4.1`/`1.4.2`/`1.4.44-liberty-2`).

## 6. Non-matching versions
- `118` candidate associations / `118` exact units verified as non-matching to documented malicious releases.
- Explicit clean/patched/downgrade targets present in inventory: `rc@1.2.8` (GHSA-g2q5-5433-rhrf), `colors@1.4.0` (GHSA-5rqg-jm4f-cqx7), `debug@4.4.3` (GHSA-4x49-vf9v-38px).

## 7. Source-overlap-only cases
- `0` `source_overlap_only` associations. Every candidate association traces to at least one original or authoritative incident source independent of the assessment system's OpenSSF snapshot and OSV results.
- Incidents from 2025–2026 also have `MAL-*`/`GHSA-malware` records that feed the assessment system's OpenSSF snapshot; those records were not used as evidence, and duplicate mirrors of the same incident were not counted as independent sources.

## 8. Unresolved cases
- `0` `insufficient_evidence` associations.
- `0` `pending` associations.
- `0` `reviewer_followup_needed=yes` associations.

## 9. Evidence limitations and research coverage
- Coverage is limited to publicly documented incidents located through the 26 retrieved sources plus the 5,843-version 2025–2026 campaign discovery index; absence of evidence is not evidence of non-maliciousness.
- Screened incidents with no inventory exact-version match include historical `eslint-scope` (3.7.2), `event-stream` (3.3.6)/`flatmap-stream` (0.1.1), `ua-parser-js` (0.7.29/0.8.0/1.0.0; package absent), `coa`/`rc` (2021), `colors`/`faker` (2022), `node-ipc` (package absent), and the September 2025, November 2025, May 2026, and August 2026 Shai-Hulud campaign waves.
- Exact-version verification used published malicious version lists only; no package tarballs were downloaded, installed, or executed.
- These are evidence-verification statuses, not final ground-truth labels; independent reviewer confirmation is still required.

## 10. Files created
- `evaluation/ground_truth/maliciousness_verification/maliciousness_candidates.csv`
- `evaluation/ground_truth/maliciousness_verification/maliciousness_sources.csv`
- `evaluation/ground_truth/maliciousness_verification/maliciousness_unit_summary.csv`
- `evaluation/ground_truth/maliciousness_verification/maliciousness_verification_report.md`
