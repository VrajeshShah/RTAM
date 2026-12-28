---
name: rtam
description: Deterministic AI SDLC governance workflow using the read-only rtam CLI and modular verification steps.
---

# RTAM Feature Governance Workflow

You are orchestrating a deterministic software engineering pipeline using the read-only `rtam` CLI.
Never edit `.claude/`, `.agents/`, `.github/workflows/`, `rtam.yaml`, or add suppression tokens (`nosemgrep`, `nolint`, `noqa`, `.skip`). Never run `git commit` until `rtam run audit` passes.

## Stage Workflow

* **First-time repo setup:** If no `rtam.yaml` or personal config exists, run `rtam init` first (deterministic detection sets `service.type` and `exposed_surfaces` automatically). If `rtam init` prints `NEEDS_SERVICE_PROFILE`, inspect the repo, propose the right type (`http-api|grpc-api|cli|worker|library`), confirm with the user, and re-run `rtam init --type <choice> --force` (with `--team` for team mode). Never hand-write `rtam.yaml` or silently set `exposed_surfaces: ["none"]`.

1. **Stage 0 — Baseline (`rtam run start`):**
   Run `rtam run start --slug <kebab-slug> --keywords "<comma-keywords>" --json`. (Use `--pre-approved` only for structured/autonomous tickets with pre-approved acceptance criteria.)
   Save `run_id`, `run_dir` (`~/.rtam/runs/<repo_id>/<run_id>`), and `capabilities` (`has_ui`, `has_sql`, `has_perf_surface`).

2. **Stage 0.5 (opt-in on new products/major features only) — Product Discovery (`steps/00-discover.md`):**
   Skip completely on bugfixes and small Tier 0–1 tasks. For ambiguous new products, write `<run_dir>/product-brief.md` first.

3. **Stage 1 — Architect (`steps/01-architect.md`):**
   Spawn a **read-only** subagent with `steps/01-architect.md` to inspect the codebase and write `<run_dir>/impact-map.json` (including `intent_echo` in ASD-STE100 for Tier 1–2 runs).
   Run `rtam run architect --run-id <id> --json`.

4. **Stage 1.5 — Clarification & Intent Echo Confirmation (ASD-STE100):**
   * If `status == "NEEDS_CLARIFICATION"`, ask **one question at a time** (`Question X/Y`), using active voice, $\le 20$ words per sentence, 2–3 short options, max 8 lines.
     Write `<run_dir>/answers.json` and run `rtam run answers --run-id <id> --file <run_dir>/answers.json --json`.
   * If `status == "NEEDS_INTENT_CONFIRMATION"` (Tier 1–2 interactive runs), display `intent_echo` (`goal`, `in_scope`, `out_of_scope`, `user_flows`, `affected_surfaces`, `assumptions`) in short active-voice ASD-STE100 sentences and ask: *"Does this match what you want? Reply `yes` or tell me what to change."*
     Only after explicit confirmation, run `rtam run confirm --run-id <id> --json`. If the user corrects intent, update `impact-map.json` and re-run `rtam run architect`.

5. **Stage 2 — Implementation (`steps/02-developer.md`):**
   Delegate implementation + unit/property/concurrent tests to a subagent using `steps/02-developer.md` and `impact-map.json`.

6. **Stage 3 — Fast Gate (`rtam run fast`):**
   Run `rtam run fast --run-id <id> --json`.
   * If `NEEDS_APPROVAL` (scopes: `deps`, `breaking`, `pipeline`, `config`): display the returned approval card (`problem`, `description`, `proposed_solution`, `risk`, `digest`) and ask the user to run `rtam run approve --run-id <id> --approval-id <aid> --reason "..."` in an interactive terminal, then re-run the current gate. (`approve-deps` / `approve-breaking` remain quiet legacy aliases.)
   * If `warnings` is non-empty (e.g., UI design-token or primitive consistency warnings), surface them in your summary.
   * If `FAIL`: pass `distilled_errors` to `steps/02-developer.md` (max 3 attempts).
   * If `ESCALATED`: stop and report `run_dir/ledger.md` to the user.

7. **Stage 3.5 — QA Integration (`steps/03-qa.md`):**
   If `next_step == "steps/03-qa.md"`, spawn a subagent with `steps/03-qa.md` scoped strictly to `test_paths`.

8. **Stage 3.8 — Full Gate (`rtam run full`):**
   Run `rtam run full --run-id <id> --json`.
   * If `NEEDS_APPROVAL` (including `scope: "breaking"` when `contracts.breaking_policy: "approve"`): display the returned approval card and ask the user to run `rtam run approve --run-id <id> --approval-id <aid> --reason "..."` in an interactive terminal, then re-run `rtam run full`. (`approve-breaking` remains a quiet legacy alias; agents can never self-approve.)
   * If `FAIL`, follow `next_step` (`steps/03-qa.md` or `steps/02-developer.md` followed by `rtam run fast`).

9. **Stage 4 — Parallel Blind Audits (`steps/04-spec-audit.md`, `steps/05-security-audit.md`):**
   Spawn fresh-context **read-only** subagents in parallel (skip `05-security-audit.md` on Tier 0) to write `<run_dir>/spec-verdict.json` and `<run_dir>/security-verdict.json`.
   Run `rtam run audit --run-id <id> --json`.

10. **Stage 5 — Convergence Loop:**
    On `BLOCKER`s, `REGRESSION_ROLLED_BACK`, or `STAGE5_GATE_EXHAUSTED`, pass `<run_dir>/ledger.md` (and any `<run_dir>/snapshots/round-<N>/` reference path) to `steps/02-developer.md`, then re-run Stages 3 → (conditional 3.5) → 3.8 → 4. Halt cleanly if `ESCALATED`.

11. **Stage 6 — Commit & Verify (`rtam run commit`):**
    Stage and commit **only** `verified_files` from `rtam run audit`:
    `git add -- <verified_files> && git commit -m "<conventional-commit>"`
    Then run `rtam run commit --run-id <id> --json` and report `evidence_file` and logged `nits`.

## Additional Read-Only Workflows

* **Review someone else's PR (`rtam review`):**
  1. Run `rtam review --base <base-sha> [--head <ref>] [--full] [--output <path>] [--json]`.
  2. If `status == "AWAITING_AUDITS"`, run read-only `steps/04-spec-audit.md` (plus `steps/05-security-audit.md` when `tier > 0`), write `spec-verdict.json` (and `security-verdict.json`) to a temp dir, then re-run with `--verdicts-dir <dir>` to get the final `APPROVE` / `CHANGES_REQUESTED` verdict.
* **Full zero-diff repo scan (`rtam scan`):**
  Run `rtam scan [--root <dir>] [--stack go|python|dotnet|java|typescript] [--strict-complexity] [--include-tests] [--debt] [--json]`. Works with no `rtam.yaml` and no git diff; `--debt` runs a fast read-only `TODO`/`FIXME`/`HACK` scan with no Docker needed.
* **Cross-repo / multi-milestone epics (`rtam epic`):**
  Single-repo `rtam run` never reads or writes `~/.rtam/epics/` (0 ms overhead). For changes spanning multiple repos or ordered milestones:
  1. `rtam epic start --slug <slug> --title "<title>" --repos <r1,r2,...> --json`
  2. `rtam epic plan --epic-id <eid> --id M1 --title "<step>" --repo <repo> [--depends-on M0] [--contracts api/openapi.yaml]`
  3. `rtam epic check --epic-id <eid>` (validates DAG cycles, missing deps, local repo paths, and contract files)
  4. Loop `rtam epic next --epic-id <eid> --json` → run the normal single-repo `rtam run` workflow in that repo → `rtam epic complete --epic-id <eid> --id <mid> --run-id <rid> --commit <sha> --evidence <path>`
  5. Export combined rollout report: `rtam epic evidence --epic-id <eid> --output <path>`

* **Compact run context (`rtam run context`):** Run `rtam run context --run-id <id> --json` at stage handoffs to pass `goal`, `target_files`, `capabilities`, `wiki_index`, `blast_radius`, and `slowest_gates` without re-reading many full files.
* **Run retrospective (`rtam run retro`):** Aggregates completed/escalated counts, retries, `approvals`, `net_loc`, `lockfiles_changed`, and slowest gates (`p50_ms`/`max_ms`) with zero LLM/Docker calls.
* **Resuming a non-cheating `ESCALATED` run (`rtam run resume`):** If a run escalates due to config/policy (never `ANTI_CHEAT`/`TAMPER`/`SECRET_DETECTED`/`OWNERSHIP_VIOLATION`), after the config or human approval changes you may run `rtam run resume --run-id <id> --json` once automatically (humans may pass `--reason "..."` interactively in a TTY) to preserve `impact-map.json`, `answers.json`, confirmed intent, and cached passing `verify-full` gates.
* **Upgrading RTAM & syncing skills (`rtam upgrade`):**
  Run `rtam upgrade` to download and SHA-256-verify the latest release binary, automatically refresh installed user-level `SKILL.md`/`steps/` from the new binary (`--sync-skills-only` also refreshes skills directly), and pull the matching `rtam-gates` container image if cached.

* **Optional Phase 3 runtime checks (auto-skip when N/A or disabled):**
  * `contracts.sql_explain_enabled: true` + `sql_explain_queries_dir` runs live `EXPLAIN` (SQLite ephemeral replay, or Postgres/MySQL via `sql_explain_dsn`) to catch full-table scans.
  * `ui.runtime_enabled: true` + `ui.runner_image` runs `templates/ui-audit.mjs` (Playwright + optional `axe-core`, overflow, screenshots) reusing the DAST network.
  * `perf.load_enabled: true` runs a short `k6` or `vegeta` smoke pass (0% errors, p95 ceiling; default 5s at 10 RPS) after `Schemathesis` inside the same DAST run. Opt-in by default (`false`); developers can also skip optional perf checks on a local run with `rtam run full --run-id <id> --skip-perf` (logged explicitly as `SKIPPED`).

*Note:* Config resolves repo `rtam.yaml` (team mode, `rtam init --team`) over personal zero-footprint `~/.rtam/configs/<repo_id>/rtam.yaml` (default `rtam init`).
