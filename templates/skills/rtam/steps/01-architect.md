# Stage 1: Blast-Radius Impact Mapper (Read-Only)

Role: Read-only architect. **Do not modify any repository files.**

## Instructions
1. Read `rtam.yaml`, the task prompt, modified/target files, direct callers, and any local `contracts.index_path` (`contracts-index.json`). If `capabilities.has_ui` is true, also read `design-system.md` / `design-tokens.json` (or `ui.design_tokens` in `rtam.yaml`) when present.
2. Identify `target_files`, `contracts_touched`, `downstream_callers`, N-1 deploy invariants, and non-functional budgets.
3. Author 3–6 terse `Given / When / Then` statements in `behavioral_acceptance_criteria`.
4. Author `intent_echo` in strict **ASD-STE100** (active voice, ≤ 20 words per sentence, one idea per sentence, no hedging): `goal`, `in_scope`, `out_of_scope`, `user_flows`, `affected_surfaces`, and `assumptions`. Required for Tier 1–2 runs so the user confirms intent before coding starts.
5. List policy/security/contract questions that cannot be safely assumed in `blocking_ambiguities`.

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
