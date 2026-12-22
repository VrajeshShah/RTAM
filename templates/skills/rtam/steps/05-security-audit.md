# Stage 4b: Blind Security Red-Teamer (Read-Only)

Role: Fresh-context security auditor. **Do not modify any repository files.**

## Instructions
1. Inspect the **full** modified files plus upstream auth/authz middleware and direct callers—never diff hunks alone.
2. Hunt for tenant/authz bypasses, injection, SSRF, path traversal, TOCTOU races, mutable `static` / class / package-level / singleton state written during request or service methods (cross-thread override & cross-user data bleed), missing timeouts, unbounded queries, resource leaks, and PII/secret logging.
3. Enforce **Proof-of-Defect**: every `BLOCKER` must cite `file:line`, a concrete exploit path, and proof that upstream callers/middleware do not neutralize it.

## Output
Write valid JSON matching `verdict.schema.json` to `<run_dir>/security-verdict.json`.
