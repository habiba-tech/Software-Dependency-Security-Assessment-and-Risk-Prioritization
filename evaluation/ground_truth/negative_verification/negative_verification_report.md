# E4 Independent Negative-Evidence Verification Report

Retrieval date: 2026-12-29  
Universe: `evaluation/ground_truth/unique_units.csv` (5,308 unique npm package-version units; 2,946 package names).  
Output directory: `evaluation/ground_truth/negative_verification/` (exactly five files).

## Objective and status definitions
- Objective: collect affirmative original/authoritative evidence that specific exact npm package-version units are patched, unaffected, or clean for a named CVE or maliciousness incident.
- Evidence statuses are verification-only, **not** final `vulnerability_truth` or `maliciousness_truth` labels:
  - `verified_supported`: an original or authoritative source affirmatively names the exact version as patched/fixed/unaffected/clean/downgrade target for the named scope.
  - `verified_not_applicable`: an authoritative complete affected range excludes the exact version, but no affirmative certification is given.
  - `insufficient_evidence`: no affirmative exact-version negative statement found.
  - `source_overlap_only`: evidence derives only from mirrors of the same upstream advisory.
  - `pending`: not yet verified.
- In this report, `verified_supported` always means **affirmative negative evidence supported for the named scope**, never that a vulnerability or maliciousness label is supported.
- Missing advisory results, clean adjacent versions, package popularity, and assessment-system OSV/OpenSSF outputs are never treated as negative evidence.

## Sampling strategy
- Reproducible selection from two transparent anchor classes, not restricted to units with no advisory hits:
  1. Exact `fixed_version` values appearing both in `evidence_candidates.csv` and `unique_units.csv`, confirmed by an original maintainer backport comment or authoritative patched-version statement.
  2. Exact clean/downgrade/patched replacement versions explicitly named in authoritative maliciousness incident advisories or maintainer releases/issues.
- Selection favored explicit exact-version claims over inferred range exclusions; `semver@7.5.3` was deliberately excluded because GHSA patched versions (`7.5.2`) and NVD CPE (`<7.5.3`) disagree, while `5.7.2` and `6.3.1` agree across both.
- Sample size: **17 exact units**, **15 distinct package names**, **91 inventory occurrences**, drawn from the 5,308-unit universe.
- Vulnerability and maliciousness evidence are strictly separated: 13 units researched only for vulnerability, 4 units researched only for maliciousness, 0 units mixed.

## Counts and provenance
- Sample rows: `17`; evidence records: `21` (`14` vulnerability primary, `4` maliciousness primary, `3` corroborating); sources: `20`; unit summaries: `17`.
- Scope coverage: `13` vulnerability units across `13` distinct CVEs (`CVE-2017-16137, CVE-2020-28500, CVE-2021-23337, CVE-2021-23369, CVE-2021-44906, CVE-2022-24999, CVE-2022-25883, CVE-2024-28849, CVE-2024-29041, CVE-2024-4068, CVE-2024-45590, CVE-2025-64756, CVE-2026-33532`); `4` maliciousness units across `3` incidents (`INC-2021-COA-RC, INC-2022-COLORS-SABOTAGE, INC-2025-QIX-CRYPTOSTEALER`), with `INC-2025-QIX-CRYPTOSTEALER` covering two distinct units.
- Negative evidence status counts across all 21 records: `verified_supported=21`, `verified_not_applicable=0`, `insufficient_evidence=0`, `source_overlap_only=0`, `pending=0`; `reviewer_followup_needed=yes=0`.
- Source retrieval: `20/20` HTTP 200; `0` failed retrievals; cached raw responses under `C:\Users\User\AppData\Local\Temp\opencode\neg_src` with SHA-256 recorded in `negative_sources.csv`.
- Source provenance classification: `original_primary=11`, `original_authoritative=9`, `corroborating_secondary=0`, `secondary_index=0`.
- Independence accounting: GHSA HTML pages used as authoritative for their own CVE/incident are not counted independent of NVD/OSV ingestion of that same GHSA; corroborating maintainer release/issue records (V14 for `yaml@2.8.3`, M04 for `debug@4.4.3`, M06 for `chalk@5.6.2`) are explicitly marked non-independent of their paired primary source.
- No assessment-system OSV/OpenSSF output was used as evidence; all exact-version claims were verified as literal substrings of the cached HTTP-200 source text.

## Per-unit affirmative negative evidence
| Sample | Unit | Dimension | Named scope | Claim | Source(s) | Status |
| --- | --- | --- | --- | --- | --- | --- |
| NEG0001 | `qs@6.9.7` | vulnerability | CVE-2022-24999 | V01:patched=6.9.7 | V01 | verified_supported |
| NEG0002 | `lodash@4.17.21` | vulnerability | CVE-2020-28500; CVE-2021-23337 | V02:patched=4.17.21; V03:patched=4.17.21 | V02; V03 | verified_supported |
| NEG0004 | `handlebars@4.7.7` | vulnerability | CVE-2021-23369 | V04:patched=4.7.7 | V04 | verified_supported |
| NEG0005 | `minimist@1.2.6` | vulnerability | CVE-2021-44906 | V05:patched=1.2.6 | V05 | verified_supported |
| NEG0006 | `semver@6.3.1` | vulnerability | CVE-2022-25883 | V06:patched=6.3.1 | V06 | verified_supported |
| NEG0007 | `semver@5.7.2` | vulnerability | CVE-2022-25883 | V06:patched=5.7.2 | V06 | verified_supported |
| NEG0008 | `body-parser@1.20.3` | vulnerability | CVE-2024-45590 | V07:patched=1.20.3 | V07 | verified_supported |
| NEG0009 | `follow-redirects@1.15.6` | vulnerability | CVE-2024-28849 | V08:patched=1.15.6 | V08 | verified_supported |
| NEG0010 | `express@4.19.2` | vulnerability | CVE-2024-29041 | V09:patched=4.19.2 | V09 | verified_supported |
| NEG0011 | `glob@10.5.0` | vulnerability | CVE-2025-64756 | V10:patched=10.5.0 | V10 | verified_supported |
| NEG0012 | `braces@3.0.3` | vulnerability | CVE-2024-4068 | V11:patched=3.0.3 | V11 | verified_supported |
| NEG0013 | `yaml@2.8.3` | vulnerability | CVE-2026-33532 | V12:patched=2.8.3; V14:release=v2.8.3 | V12; V14 | verified_supported |
| NEG0015 | `debug@2.6.9` | vulnerability | CVE-2017-16137 | V13:patched=2.6.9 | V13 | verified_supported |
| NEG0016 | `rc@1.2.8` | maliciousness | GHSA-g2q5-5433-rhrf;INC-2021-COA-RC | M01:clean_downgrade_target=1.2.8 | M01 | verified_supported |
| NEG0017 | `colors@1.4.0` | maliciousness | GHSA-5rqg-jm4f-cqx7;INC-2022-COLORS-SABOTAGE | M02:clean_downgrade_target=1.4.0 | M02 | verified_supported |
| NEG0018 | `debug@4.4.3` | maliciousness | CVE-2025-59144;GHSA-4x49-vf9v-38px;INC-2025-QIX-CRYPTOSTEALER; INC-2025-QIX-CRYPTOSTEALER | M03:patched=4.4.3; M04:clean_replacement=4.4.3 | M03; M04 | verified_supported |
| NEG0020 | `chalk@5.6.2` | maliciousness | INC-2025-QIX-CRYPTOSTEALER | M05:clean_replacement=5.6.2; M06:clean_replacement=5.6.2 | M05; M06 | verified_supported |

## Scope limitations and non-conclusions
- Every negative statement is scoped strictly to the named CVE or maliciousness incident; it is **not** a package-wide or version-wide cleanliness claim.
- `6` of the 17 units have other current candidate associations in `evidence_candidates.csv` (later CVEs). Details are recorded per sample in `scope_limitation_note`:
  - `qs@6.9.7`: `EVC0316:CVE-2025-15284;EVC0317:CVE-2026-2391`
  - `lodash@4.17.21`: `EVC0218:CVE-2025-13465;EVC0219:CVE-2026-4800`
  - `handlebars@4.7.7`: `EVC0169:CVE-2026-33916;EVC0170:CVE-2026-33937;EVC0171:CVE-2026-33938;EVC0172:CVE-2026-33939;EVC0173:CVE-2026-33940;EVC0174:CVE-2026-33941`
  - `body-parser@1.20.3`: `EVC0114:CVE-2026-12590`
  - `follow-redirects@1.15.6`: `EVC0155:CVE-2026-40895`
  - `express@4.19.2`: `EVC0151:CVE-2024-43796`
- `glob@10.5.0` negative evidence is for CLI-only `CVE-2025-64756` (`-c/--cmd`); the advisory explicitly limits scope to the CLI.
- These evidence statuses do not authorize filling rater truth columns, distributing reviewer materials, adjudicating RQ1/RQ3, or changing S0–S5 implementation, scoring, or sensitivity.

## Validation
- 17 unique exact units verified against `unique_units.csv`; `project_ids` exact match for all 21 records and 17 summaries; `occurrence_count` positive for all samples.
- All 20 source URLs fetched once with HTTP 200; final URL, byte count, and SHA-256 recorded; all 21 quoted strings verified verbatim against cached source text.
- CSV reconciliation: 17 sample rows = 17 unit summary rows = 17 distinct exact units; 21 evidence records reconcile to summary counts with 0 mismatches; 20 source rows cover all 21 record `source_id` references.
- Protected files (20 files: S0–S5/E3 dataset logs, E4 inventory, `evidence_candidates.csv`, rater sheets, `sample_design.json`, `REVIEWER_INSTRUCTIONS.md`, vulnerability verification outputs, maliciousness verification outputs) SHA-256 unchanged before and after writing.
- No npm package installation/execution, no git commit/push, no protected-file edits.

### Output file SHA-256
- `negative_sample.csv`: `beb89457070a8316aff98ceae1e48e5c00558c6197c7e3ba502af4655a0e74f9` (prefix `beb89457070a`)
- `negative_evidence_records.csv`: `4a1a1762f3443a1500181e6e0b696e84080bd81ee5a8c0d83d99899af3d35c1a` (prefix `4a1a1762f344`)
- `negative_sources.csv`: `721053a0356a8f595c3918c3c546ed2bb0a2481e27aac951a430f625b63b4e0f` (prefix `721053a0356a`)
- `negative_unit_summary.csv`: `7ccc1e84faf70ab2f7e35b7911f40a43847d958d42f0fd4e89891ac1818091bf` (prefix `7ccc1e84faf7`)
