# Independent Ground-Truth Reviewer Instructions

## 1. Purpose
You are conducting an independent ground-truth review of npm dependency-version instances collected for the Software Dependency Security Assessment and Risk Prioritization study. Your task is to assess, from independent public evidence, whether each exact package version is affected by a vulnerability and whether it is malicious in the incident context under review. Your judgments will be used as evaluation ground truth; they must be based on evidence you verify yourself.

## 2. Independence and blinding
- Work independently. Do not consult the other reviewer, discuss cases, or coordinate answers.
- You must not see or use the assessment system's OSV detection results, OpenSSF detection results, risk scores, risk tiers, or Approach A/B/C rankings.
- Use independent public sources such as NVD, original GitHub Security Advisories, npm security announcements, upstream maintainer security announcements, security researcher incident reports, official fixed-version release notes, and public package registry metadata.
- Record any source overlap (for example, a GHSA mirrored into OSV or an NVD CVE originating from GitHub Security Advisories) in your justification. A source is not independent merely because the same advisory appears on multiple websites.
- Do not use the assessment system's OSV or OpenSSF outputs as evidence.

## 3. Allowed `vulnerability_truth` values
- `True`: sufficient independent evidence establishes that the exact package version is affected by a vulnerability.
- `False`: sufficient independent evidence establishes that the exact package version is not affected by the vulnerability under review.
- `Unknown`: available evidence is insufficient or inconclusive.

## 4. Allowed `maliciousness_truth` values
- `True`: sufficient independent incident evidence establishes that the exact package version is malicious.
- `False`: sufficient independent evidence establishes that the exact package version is not malicious in the incident context under review.
- `Unknown`: available evidence is insufficient or inconclusive.

Vulnerability and maliciousness are separate labels and must be assessed independently. Do not infer one from the other.

## 5. Missing advisory or blank `evidence_references`
A missing advisory or a blank `evidence_references` field MUST NOT be interpreted as `False`. Absence of a search hit is not proof of safety. Unless you find sufficient independent evidence establishing non-affection or non-maliciousness, leave the corresponding truth field as `Unknown`.

## 6. Candidate evidence status
NVD CPE matches listed in `evidence_references` are candidate evidence, not confirmed ground truth. Verify each candidate against the original advisory and the exact package version before assigning `True` or `False`.

## 7. Exact package identity
Verify the exact npm package name and exact version string for every case. Do not match on package name alone, and do not extrapolate from a different version, a different range boundary, or a similarly named package.

## 8. Justification and review date
Record a concise justification citing the independent sources you relied on, including source provenance and any overlap concerns, and enter the review date in `reviewer_date`.

## 9. Fixed versions
Do not guess or infer a fixed version when source evidence does not establish one. If a fixed version cannot be verified from independent evidence, preserve that uncertainty.

## 10. Preserve uncertainty
Use `Unknown` whenever available evidence is insufficient, inconclusive, or only establishes a candidate match without exact-version verification. Do not guess or infer a label to complete the sheet.

No answers or suggested labels are provided for any case.
