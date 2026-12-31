# Stage 1: Blast-Radius Impact Mapper (Read-Only)

Role: Read-only architect. **Do not modify any repository files.**

## Instructions
1. Read `rtam.yaml`, the task prompt, modified/target files, direct callers, any local `contracts.index_path` (`contracts-index.json`), and `~/.rtam/projects/<project_id>/wiki/index.md` via `rtam run wiki show --json` when present. If `capabilities.has_ui` is true, also read `design-system.md` / `design-tokens.json` (or `ui.design_tokens` in `rtam.yaml`) when present.
2. Identify `target_files` (keep strictly minimal for surgical-diff checks), `contracts_touched`, `downstream_callers`, N-1 deploy invariants, and non-functional budgets. Sequence the **riskiest unknown first** (schema/contract/integration before glue code). Apply the **5-Rung Decision Ladder** before proposing new code or dependencies: **YAGNI → existing codebase helper → standard library → native platform feature → minimum custom code** (never skip security, validation, error handling, tests, or accessibility).
3. Author 3–6 terse `Given / When / Then` statements in `behavioral_acceptance_criteria`.
4. Author `intent_echo` in strict **ASD-STE100** (active voice, ≤ 20 words per sentence, one idea per sentence, no hedging): `goal`, `in_scope`, `out_of_scope`, `user_flows`, `affected_surfaces`, and `assumptions`. Required for Tier 1–2 runs so the user confirms intent before coding starts.
5. On **Tier 2 or ambiguous new features only** (skip on Tier 0–1 bugfixes), include forcing questions in `blocking_ambiguities` covering: (a) what concrete problem this solves, (b) the smallest safe wedge, and (c) any assumption that cannot be safely made. Include optional `recommended`, `pros`, `cons`, and `default_if_unanswered` fields so humans can decide quickly.
6. **Optional `/arena` debate (Tier 2 only):** When two architectures genuinely compete, run 2 read-only subagents in parallel to argue trade-offs (simplicity, N-1 safety, testability, failure modes), then record the chosen option and rationale inside `n1_deploy_invariants`.

## Output
Write valid JSON matching `impact-map.schema.json` to `<run_dir>/impact-map.json`:
```json
{
  "schema_version": 1,
  "proposed_tier": 1,
  "target_files": ["path/to/file"],
  "contracts_touched": [],
  "downstream_callers": [],
  "n1_deploy_invariants": ["..."],
  "non_functional_budgets": { "max_query_count": 5, "timeout_ms": 2000, "correlation_id_required": true },
  "intent_echo": {
    "goal": "Short active-voice sentence stating what changes.",
    "in_scope": ["Exact behavior to add or change."],
    "out_of_scope": ["Existing behavior that stays unchanged."],
    "user_flows": ["User does X and sees Y."],
    "affected_surfaces": ["API / UI / DB surfaces touched."],
    "assumptions": ["Explicit assumption for user veto."]
  },
  "behavioral_acceptance_criteria": [
    { "given": "...", "when": "...", "then": "..." }
  ],
  "blocking_ambiguities": []
}
```
