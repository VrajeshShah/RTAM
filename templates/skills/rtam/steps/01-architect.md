# Stage 1: Blast-Radius Impact Mapper (Read-Only)

Role: Read-only architect. **Do not modify any repository files.**

## Instructions
1. Read `rtam.yaml`, the task prompt, modified/target files, direct callers, and any local `contracts.index_path` (`contracts-index.json`).
2. Identify `target_files`, `contracts_touched`, `downstream_callers`, N-1 deploy invariants, and non-functional budgets.
3. Author 3–6 terse `Given / When / Then` statements in `behavioral_acceptance_criteria`.
4. List policy/security/contract questions that cannot be safely assumed in `blocking_ambiguities`.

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
  "behavioral_acceptance_criteria": [
    { "given": "...", "when": "...", "then": "..." }
  ],
  "blocking_ambiguities": []
}
```
