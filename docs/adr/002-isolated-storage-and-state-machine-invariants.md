# ADR-002: Isolated `~/.rtam/` Storage & Canonical Manifest Invariants

* **Status:** Accepted
* **Project:** RTAM (`ऋतम् · R̥tam`)

## Decision
1. All per-project state lives exclusively under `~/.rtam/projects/<project_id>/{config,wiki,runs,telemetry}/` (`0700`/`0600` permissions) protected by `run.lock` (`flock`).
2. State transitions append to a hash-chained, `fsync`ed `events.jsonl` ledger with truncated-tail crash recovery and atomic `state.json` projection.
3. Gate integrity binds every `GREEN` result to a canonical Go SHA-256 source manifest ($M_{\text{start}} = M_{\text{before},i} = M_{\text{after},i} = M_{\text{audit}} = M_{\text{commit}}$) and `protected_inputs_manifest`.
4. `rtam run commit` validates the committed net diff against `green_manifest` idempotently before emitting local evidence (`pr-evidence.md` / `evidence.json`) and deduplicated telemetry.
