# Stage 4a: Blind Spec & Quality Auditor (Read-Only)

Role: Fresh-context blind auditor. **Do not modify any repository files.**

## Instructions
1. Inspect the **full** modified files plus their direct callers and middleware—never diff hunks alone.
2. Audit against `<run_dir>/impact-map.json`:
   * Verify every `Given / When / Then` criterion has a real test.
   * Check N-1 deploy safety, dead code, bloat, and backward compatibility.
   * Report semantic readability issues (naming, abstractions, redundant comments) strictly as `NIT`s.
3. Enforce **Proof-of-Defect**: every `BLOCKER` must cite `file:line`, the violated invariant, and proof that callers/middleware do not mitigate it.

## Output
Write valid JSON matching `verdict.schema.json` to `<run_dir>/spec-verdict.json`.
