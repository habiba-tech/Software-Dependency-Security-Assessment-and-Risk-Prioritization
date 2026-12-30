# Phase Completion Template

Reusable template for Phase 0–Phase 11 completion records of **Software Dependency Security Assessment and Risk Prioritization**.

> **MANDATORY RULE:** A phase **cannot** be marked `COMPLETED` without explicit owner approval. Completion documentation must be prepared, verified against repository evidence, and presented to the owner before moving to the next phase. Never automatically advance to the next phase.

Copy this file to `docs/phase-N/PHASEN_COMPLETION.md` and replace all bracketed placeholders with verifiable evidence. Remove instructions that are not applicable; do not leave invented dates, commits, test counts or approval claims.

## 1. Objective and Scope
- Phase: `[Phase N — exact name from docs/PHASE_COMPLETION_REGISTER.md]`
- Objective: `[Approved phase objective]`
- Approved scope: `[In scope / out of scope; link to authority document]`
- Status: `[COMPLETED | CONDITIONALLY READY | IN PROGRESS | PENDING APPROVAL | NOT STARTED]`

## 2. Approved Requirements
- `[Requirement ID / summary and authoritative source path]`
- `[Approved constraints, constants, contracts or decisions]`

## 3. Implementation / Work Performed
- `[Concrete work performed, with file paths where applicable]`
- `[Verification or review activities performed]`

## 4. Deliverables
- `[File path — description]`
- `[Documentation path — description]`

## 5. Important Decisions
- `[Decision ID / summary — owner approval source and date where recorded]`
- `[Technical or research decision — rationale and authority]`

## 6. Testing and Validation
- Previously verified test command / evidence: `[Exact command or verification record; state clearly if tests were not executed in this phase]`
- Result: `[Exact passed/failed/skipped counts; do not present historical results as newly executed]`
- Verification evidence: `[Checklist, audit report, manual verification or review record]`
- Known skips / limitations: `[e.g. Windows symlink privilege limitation]`

## 7. Security and Quality Checks
- No malicious package installation or execution: `[verified / not applicable]`
- No automatic remediation or dependency updates: `[verified / not applicable]`
- Unknown evidence preserved separately from not-found / verified-absence evidence: `[verified / not applicable]`
- No secrets logged or committed; no second scoring implementation: `[verified / not applicable]`
- Approved research methodology, scoring rules and architecture decisions preserved: `[verified / not applicable]`

## 8. Git State and Commit Reference
- Repository: `https://github.com/habiba-tech/Software-Dependency-Security-Assessment-and-Risk-Prioritization`
- Branch / HEAD at verification: `[branch] / [full commit hash]`
- Commit reference for this phase: `[verified commit hashes, or "uncommitted working tree"]`
- Staged area / untracked files: `[exact state; note protected untracked files such as evaluation/ if applicable]`
- Git operations performed: `[none, unless explicitly authorized]`

## 9. Limitations and Unresolved Issues
- `[Known limitations, missing evidence or unresolved historical details]`
- `[Pending owner decisions]`

## 10. Owner Review
- Completion report presented to owner: `[YYYY-MM-DD or "not yet"]`
- Owner review notes: `[exact notes, or "pending"]`

## 11. Formal Approval
- Owner approval: `[PENDING | APPROVED — explicit owner statement/date]`
- Approved status to record in `docs/PHASE_COMPLETION_REGISTER.md`: `[COMPLETED only after explicit approval]`
- Next phase authorization: `[NOT AUTHORIZED | separately authorized by owner]`

## 12. Completion Date
- Verified completion date: `[YYYY-MM-DD, only after owner approval; otherwise "pending owner approval"]`

## Future Phase Documentation Procedure
1. Complete the phase work.
2. Run relevant tests and verification.
3. Review all deliverables.
4. Create the phase completion document from this template.
5. Update `docs/PHASE_COMPLETION_REGISTER.md`.
6. Present the completion report to the owner.
7. Wait for explicit owner approval.
8. Mark the phase `COMPLETED` only after approval.
9. Begin the next phase only when separately authorized.
