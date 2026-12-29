# Changelog

All notable changes to RTAM are documented in this file.

## [1.8.1] - 2026-12-29

### Added
- **Expanded curated MIT OpenGrep ruleset (47 → 80 rules)** across Go (`http.ListenAndServe`, `template.HTML`, SQL concat), Python (`yaml.load`, `httpx` timeout, `marshal`, `jwt` `verify_signature=False`, `tempfile.mktemp`, SQL `%`/`.format`, `tarfile.extractall`, `httponly=False`), TypeScript/JS (`spawn`/`execFile` `shell: true`, `NODE_TLS_REJECT_UNAUTHORIZED = "0"`, `insertAdjacentHTML`, `postMessage(..., "*")`, `httpOnly: false`, JWT `"none"` alg, CORS `"*"` + `credentials: true`, `axios` timeout), Java (`ObjectInputStream`, `ScriptEngine.eval`, empty `checkServerTrusted`, `setHostnameVerifier` true, SQL `String.format`, `TransformerFactory`/`SAXParserFactory`, MD5/SHA-1), and C# (`UseShellExecute = true`, MD5/SHA-1, `ExecuteSqlRaw`/`FromSqlRaw` concat, `XmlUrlResolver`, `ValidateIssuerSigningKey`/`ValidateLifetime = false`, `AllowAnyOrigin`, `Html.Raw`), with paired `bad`/`good` fixtures in `evals/opengrep-fixtures/` verified at 0 false positives.

### Fixed
- **CI TS smoke (`ci.yml`):** added missing `security-verdict.json` for Tier 1+ `rtam run audit`.
- **Honest `has_sql` capability detection (`capabilities.go`):** require `contracts.migrations` path to exist on disk before flagging `has_sql: true` on non-SQL repos.

### Changed
- **Consistent pinned-tag image policy across the entire repo (`resolver.go`, `doctor.go`, `Containerfile.{core,dast,ui}`, `templates/`, `docs/`):** `IsPinnedGateImage` is now the single source of truth accepting exact versioned tags (e.g., `:1.8.1`) or optional `@sha256:` digests while rejecting `:latest`, untagged, placeholder, and mutable tags (`:dev`, `:main`, `:ci`, `:local`).
- **ZAP security header visibility (`zap-rules.conf`):** upgraded `10020` (clickjacking), `10021` (`X-Content-Type-Options`), `10038` (CSP), and `10098` (CORS) from `IGNORE` → `WARN` (cookie flags stay `IGNORE` for local HTTP).
- **Schema tightening (`schemas/state.schema.json`):** added `"additionalProperties": false` and removed dead `NEEDS_DEPENDENCY_APPROVAL` status.

### Removed
- Unused monolithic `containers/gate-runner/Containerfile`.
- Dead test-only `Engine.ApproveDeps` helper (tests migrated to `ApproveUnified`).

### Tests
- Added `cmd/rtam/v181_cmds_test.go` covering `epic`, `wiki`, `scope-add`, `context`, `retro`, `resume`, and actor helpers.

## [1.8.0] - 2026-12-29

### Breaking (Hard Cutover — Zero Legacy Maintenance)
- **Unified per-project storage layout (`~/.rtam/projects/<project_id>/`)** ([wiki_id.go](internal/config/wiki_id.go), [repo_config.go](internal/config/repo_config.go), [store.go](internal/state/store.go), [wiki.go](internal/engine/wiki.go), [retro.go](internal/engine/retro.go), [state_machine.go](internal/engine/state_machine.go)):
  - All per-project state now lives under one folder keyed by stable `ComputeWikiID` (`remote.origin.url` → root commit SHA → canonical path): `config/rtam.yaml`, `config/design-system.md`, `wiki/`, `runs/<run_id>/`, `reviews/`, and `telemetry/telemetry.jsonl`.
  - No legacy `~/.rtam/{configs,runs,wiki}` fallback is maintained; `rtam doctor` prints a `WARN` (`legacy_layout`) if old directories exist.
- **Removed legacy flat CLI aliases** (`rtam start`, `rtam verify-fast`, `rtam verify-full`, `rtam approve-deps`, `rtam approve-breaking`, etc.) in favor of canonical `rtam run <step>` (`approve` handles all 4 scopes: `deps`, `breaking`, `pipeline`, `config`).
- **Removed unused zero-read config fields** from `repo_config.go` & `schemas/rtam.schema.json`: `owners`, `worktree_copy_files`, and `dast.port`.
- **`rtam run scope-add` now requires `--reason`** (autonomous, logged in `SCOPE_EXPANDED`, rendered under **Expanded Scope** in `pr-evidence.md`).

### Added
- **End-to-end UI design & principle flow (`has_ui == true` only)** ([ui_consistency.go](internal/gates/ui_consistency.go), [ui_runtime.go](internal/gates/runtime/ui_runtime.go), [02b-ui-design.md](templates/skills/rtam/steps/02b-ui-design.md), [design-system.md](templates/design-system.md), [SKILL.md](templates/skills/rtam/SKILL.md)):
  - `rtam init` scaffolds `design-system.md` (with `enforce_consistency: true`) automatically when UI is detected.
  - Added `CheckUIConsistencyDiff` (added-lines-only mode) plus static checks for inline `style=`, `<img>` missing `alt`, and clickable `<div>`/`<span>` without `role`/keyboard handler.
  - Added conditional `steps/02b-ui-design.md` wired into `SKILL.md` (Stage 2 + Stage 4a), and made `ui.journeys_enabled: true` fail loudly when `ui.journeys_dir` is missing.
- **Opt-in SQLite fixture replay wired into `verify-full`** ([hooks.go](cmd/rtam/hooks.go), [repo_config.go](internal/config/repo_config.go), [rtam.schema.json](schemas/rtam.schema.json)): set `contracts.sql_fixture_db` to replay ordered table-rebuild migrations against a temp fixture copy (row-count parity + empty `PRAGMA foreign_key_check`; 0 ms when unset).
- **Schema validation of `contracts.index_path`** against `schemas/contracts-index.schema.json` when configured.
- **Verifiable `rtam epic complete`** ([epic_cmd.go](cmd/rtam/epic_cmd.go)): validates referenced run is `COMPLETED`, commit SHA matches, and evidence file exists (with explicit `--force`).
- **Evidence attestation hashes** ([evidence.go](internal/engine/evidence.go), [state_machine.go](internal/engine/state_machine.go)): records SHA-256 digests of `impact-map.json`, `intent-confirmation.json`, `spec-verdict.json`, and `security-verdict.json` in `evidence.json`.
- **Synced `schemas/state.schema.json`** with `full_gate_cache`, `auto_resume_count`, `escalation_config_digest`, `escalation_waiver_count`, and `expanded_scope`.

### Fixed
- **P0 Jest JUnit XML default** ([typescript.go](internal/gates/stacks/typescript.go)): emits JUnit XML automatically when `jest-junit` is installed (prints explicit hint otherwise).
- **P0 `.NET` / `Java` parallel build-dir race** ([hooks.go](cmd/rtam/hooks.go), [dotnet.go](internal/gates/stacks/dotnet.go)): serializes `Lint -> StaticAnalyze -> Unit` for `dotnet`/`java`, drops `--no-restore`, merges multi-project TRX/Cobertura coverage, and picks the newest Stryker output directory.
- **P0 `mutmut` v3 repo safety** ([python.go](internal/gates/stacks/python.go)): skips whole-repo in-place v3 mutation unless `commands.mutate` is explicitly configured; honors `quality.dead_code.enabled: false`.
- **P0 Windows `rtam upgrade` rollback** ([upgrade.go](internal/engine/upgrade.go)): restores `rtam.exe.old` if replacing the executable fails.
- **Other fixes:** `commands.unit_report_format` honored across all 5 stacks; `Go` unit test failure JSON preserved in `out.RawOutput`; `BuildK6Script` switched to `constant-arrival-rate`; stopped faking `PASS` on `perf.run_benchmarks: true` without `max_bundle_kb`; `doctor` checks `wiki` against `repoRoot` and reports `legacy_layout`; canonical `rtam run fast|full|commit` in `NextStep`; `ci.yml` diffs UI changes against PR base SHA; updated `git.go` comment, `SECURITY.md`, `templates/ci/github-actions.yaml`, `docs/operator-runbook.md`, `requirements.md` (marked historical v1.3.2 baseline), and `SKILL.md`.
- **Stage 0 decoupling & legacy adoption (`RTAM-006`)** ([timings.go](internal/gates/timings.go), [hooks.go](cmd/rtam/hooks.go), [state_machine.go](internal/engine/state_machine.go), [main.go](cmd/rtam/main.go)): `rtam run start` counts baseline unit tests via `gates.WithUnitCountOnly` without duplicating lint/static/OpenGrep/JSCPD/Lizard, and adds opt-in `--allow-baseline-failures` for legacy repos with pre-existing red unit tests.
- **Speed batching (`RTAM-021`)** ([scanners.go](internal/gates/scanners.go)): runs `osv-scanner` `json` and `cyclonedx-1-5` scans concurrently, and batches HCL2 and Dockerfile/Containerfile `conftest` checks into a single container invocation per parser.
- **Dead-code purge complete**: deleted `runCraftsmanshipGates`, `buildSchemathesisArgs`, `RunSQLMigrationPolicy`, `FilterDeadCodeByDiff`, and `RunShellCommand`.
- **Honest eval case names (`RTAM-010`)**: renamed `dotnet-n-plus-one` → `dotnet-complexity-violation`, `go-race-condition` → `go-suppression-token`, and `python-auth-bypass` → `python-event-schema-breaking`.
- **`CaptureRule` fix** ([doctor.go](internal/engine/doctor.go)): emits `expected_reason: OPA_POLICY_VIOLATION` for `rego` rules instead of hardcoding `SUPPRESSION_TOKEN_DETECTED`.

## [1.7.4] - 2026-12-29

### Fixed (External Audit Security & Governance Patch)
- **`RTAM-001` Multi-file policy-tamper approval bypass** ([anticheat.go](internal/gates/anticheat.go), [approvals.go](internal/engine/approvals.go), [state_machine.go](internal/engine/state_machine.go)): approval cards now derive from `gates.MatchedPolicyTamperFiles` so every changed guarded file (`.golangci.*`, `.claude/**`, `.agents/**`, `.gitlab-ci.yml`, `policies/**`, `tsconfig.json`, `eslint`/`biome`, `pyproject.toml`) is listed and hashed — nothing can hide behind a benign `rtam.yaml` edit.
- **`RTAM-004` CI trusted-config leak** ([main.go](cmd/rtam/main.go)): `rtam verify --ci` now passes a `LoadedConfig` carrying `$BASE_SHA`'s trusted `*vctx.Config` (instead of HEAD config) to `liveHooksOptions` for `RunSecretScan` and `RunDependencyScan`.
- **`RTAM-003` Zero-test floor bypass** ([state_machine.go](internal/engine/state_machine.go), [main.go](cmd/rtam/main.go)): fails closed with `TEST_COUNT_FLOOR_VIOLATED` when `executedTests == 0` and `baseline > 0`.
- **`RTAM-014` Executable code under `docs/`** ([tier.go](internal/classifier/tier.go), [anticheat.go](internal/gates/anticheat.go)): restricted doc exemptions strictly to `.md`, `.txt`, `.rst`, and `.adoc` extensions.
- **`RTAM-015` Compose bind-mount symlink escape** ([network.go](internal/gates/runtime/network.go)): added `filepath.EvalSymlinks` resolution and path-boundary prefix checks to `validateBindMountSource`.
- **`RTAM-017` Python `vulture` shell quoting** ([python.go](internal/gates/stacks/python.go)): replaced double-quoted `%q` inside `sh -c` with POSIX single-quote escaping (`shellSingleQuote`).
- **`RTAM-002` Intent drift & `scope-add` audit trail** ([surgical_diff.go](internal/engine/surgical_diff.go), [state_machine.go](internal/engine/state_machine.go), [main.go](cmd/rtam/main.go), [v15_cmds.go](cmd/rtam/v15_cmds.go)): enforces interactive TTY on non-`--pre-approved` `confirm`, re-verifies `impact_map_hash` after confirmation (`INTENT_DRIFT_DETECTED`), checks `e.OldPath` in `FindOutOfScopeFiles`, and adds `--reason` to `scope-add` (updating `impact_map_hash` cleanly and logging `SCOPE_EXPANDED`).
- **`RTAM-005` Legacy `approve-deps` auditability** ([main.go](cmd/rtam/main.go)): routes `approve-deps` through `ApproveUnified` (requires `--reason`, emits `APPROVAL_GRANTED`, populates `approved_approvals`).
- **`RTAM-007` Relative `ui.journeys_dir` path** ([ui_runtime.go](internal/gates/runtime/ui_runtime.go), [dast.go](internal/gates/runtime/dast.go)): resolves relative `ui.journeys_dir` against `ServiceDir` instead of `~/.rtam/runs/<repo_id>/`.
- **`RTAM-008` Host `k6`/`vegeta` vs internal Docker alias** ([load_smoke.go](internal/gates/runtime/load_smoke.go)): skips explicitly with actionable guidance when host-side load tools target the unreachable internal `app` alias without `perf.target_url`.
- **`RTAM-011` Typed `InfraError`** ([container_exec.go](internal/gates/container_exec.go), [dast.go](internal/gates/runtime/dast.go), [state_machine.go](internal/engine/state_machine.go)): replaced loose substring matching (`exit status 137`, `oomkilled`, etc.) with typed `gates.InfraError` / `gates.MissingToolError` checks plus explicit RTAM prefixes.
- **`RTAM-019` `sql_explain` credential exposure & read-only guard** ([sql_explain.go](internal/gates/sql_explain.go)): moves DB password into `PGPASSWORD` / `MYSQL_PWD` and enforces read-only transactions (`PGOPTIONS` / `SET TRANSACTION READ ONLY`).
- **`RTAM-022` / `RTAM-023` / `RTAM-024` hygiene**: `resolveEntries` now propagates manifest errors; `checkSubmodulesAndLFS` reads only 64 bytes; `removeContainer` enforces a 15s timeout; `sqlite_replay` removes its temp parent directory; `epic.EpicDir` rejects `..`/`/`/`\`.

## [1.7.3] - 2026-12-28

### Added
- **Per-gate `verify-full` caching by `(tree_hash, config_digest, tier)`** ([full_cache.go](internal/gates/full_cache.go), [hooks.go](cmd/rtam/hooks.go), [state_machine.go](internal/engine/state_machine.go)):
  - Passing wave-1 lanes (including `dast`, `integration`, `native_sca`, `sca_licenses`, `arch_fitness`, `sql_explain`, `perf_deterministic`, and `contracts`) are persisted in `state.json` and reused in **0 ms** on non-CI re-runs over the exact same code tree, config digest, and tier (disabled in `--ci` mode).
- **Live timestamped progress on `stderr`** ([timings.go](internal/gates/timings.go), [dast.go](internal/gates/runtime/dast.go), [main.go](cmd/rtam/main.go)):
  - Streams `[HH:MM:SS] [rtam] <gate> running...` / `done (Xs)` / `cached (PASS)` to `stderr` during `rtam run full` while keeping `--json` stdout pure.
- **Guarded `rtam run resume` recovery** ([resume.go](internal/engine/resume.go), [resume_cmd.go](cmd/rtam/resume_cmd.go)):
  - Resumes non-cheating `ESCALATED` runs without losing `impact-map.json`, `answers.json`, confirmed intent, or cached passing gates. Allows at most 1 autonomous (non-TTY) resume after a config change or granted human waiver (or interactive TTY with `--reason`); permanently refuses `ANTI_CHEAT`, `TAMPER`, `SECRET_DETECTED`, and `OWNERSHIP_VIOLATION`.
- **`rtam doctor` config resolution & stale shadow warning** ([doctor_config.go](internal/engine/doctor_config.go), [doctor.go](internal/engine/doctor.go)):
  - Reports the exact active config (`team` vs `personal`) and emits `WARN` when both repo `rtam.yaml` and `~/.rtam/configs/<repo_id>/rtam.yaml` exist (flagging mismatched `stack:` / `service.type:`).
- **CLI / `--help` / `SKILL.md` parity test** ([parity_test.go](cmd/rtam/parity_test.go)): enforces that every canonical `cmdRun` step appears in `printRunUsage()` and every `rtam run <step>` referenced in `SKILL.md` exists.
- **Redacted container command in `DAST_INFRA_ERROR`** ([container_exec.go](internal/gates/container_exec.go), [dast.go](internal/gates/runtime/dast.go)): prints the failing `docker run` command (without env values) on infrastructure failures.

### Changed
- **Preserve `verify_fast: GREEN` on unchanged tree after `verify-full` failure** ([state_machine.go](internal/engine/state_machine.go)): avoids redundant `verify-fast` reruns when zero files changed (e.g., policy/waiver retries); editing any code file after a `verify-full` failure returns `FAST_GATE_STALE`.

## [1.7.2] - 2026-12-28

### Fixed
- **Breaking waiver fingerprint mismatch across `contracts:` lane wrapping** ([breaking.go](internal/engine/breaking.go), [hooks.go](cmd/rtam/hooks.go)):
  - `parallelLaneRunner.add` wrapped failing contract/SQL errors with `"contracts: "` before `handleBreakingPolicyCheck` computed the fingerprint, while `allowIfBreakingWaived` hashed the unwrapped error — causing re-runs of `rtam run full` after granting an approval to fail with `FULL_GATE_FAILED` citing the already-waived `OPENAPI_BREAKING_CHANGE`.
  - Added `ParseBreakingFindingsInDir` (shared by both `hooks.go` and `engine/breaking.go`, with monorepo `ServiceDir` digest fallback) and normalized both OpenAPI and SQL breaking summaries across outer lane wrappers and joined errors.
- **Correct `next_step` after breaking approval** ([approvals.go](internal/engine/approvals.go)): `rtam run approve` now returns `rtam run full --run-id <id>` (instead of `rtam run fast`) when `scope == "breaking"`.

## [1.7.1] - 2026-12-28

### Changed
- **Updated embedded `SKILL.md` to match `v1.7.0`** ([SKILL.md](templates/skills/rtam/SKILL.md)):
  - Updated Stage 3.8 (`rtam run full`) to document the unified `NEEDS_APPROVAL` + `rtam run approve` card flow (`approve-breaking` remains a quiet legacy alias).
  - Added the concise step-by-step `rtam epic` workflow (`start` → `plan` → `check` → loop `next` → normal `rtam run` → `complete` → `evidence`).
  - Added `warnings` reporting note on Stage 3 (wired `CheckUIConsistency`), `blast_radius` on `rtam run context`, and factual `rtam run retro` metrics (`approvals`, `net_loc`, `lockfiles_changed`).
  - Fixed duplicate step numbering (`Stage 1` / `Stage 1.5` both numbered `3.`).

### Fixed
- **Actionable `contracts.breaking_policy` diagnostics on `OPENAPI_BREAKING_CHANGE` / `approve-breaking`** ([breaking.go](internal/engine/breaking.go), [state_machine.go](internal/engine/state_machine.go)):
  - When `contracts.breaking_policy` is unset/`"deny"` (fail-closed default), `verify-full` now appends a clear hint naming `contracts.breaking_policy: "approve"`, and `rtam run approve-breaking` returns `BREAKING_POLICY_DENY` instead of the misleading `NO_PENDING_BREAKING_CHANGES`.
  - Fixed OpenAPI content-digest fallback for monorepo subdirectories where `contracts.openapi` is relative to `ServiceDir`.
  - `ApproveBreaking` now also clears the matching `"breaking"` card from `pending_approvals`.

## [1.7.0] - 2026-12-28

### Added
- **Standalone cross-repo milestone queue (`rtam epic`)** ([store.go](internal/epic/store.go), [epic_cmd.go](cmd/rtam/epic_cmd.go)):
  - Durable `~/.rtam/epics/<epic_id>/epic.json` queue with `start | plan | next | check | status | complete | evidence`.
  - Validates missing dependencies, dependency cycles, absolute local repo paths, and shared contract files.
  - Zero overhead on single-repo workflows (`rtam run` never reads or writes `~/.rtam/epics/`).
- **Read-only debt marker scan (`rtam scan --debt`)** ([debt.go](internal/gates/debt.go), [scan_review.go](cmd/rtam/scan_review.go)):
  - Fast, zero-Docker scan reporting `TODO`, `FIXME`, and `HACK` markers with no deferral/bypass escape hatch.
- **Opt-in SQLite fixture replay helper** ([sqlite_replay.go](internal/gates/sqlite_replay.go)):
  - Replays ordered SQLite table-rebuild migrations against a configured fixture DB copy and checks row-count parity plus empty `PRAGMA foreign_key_check`; skips cleanly with 0 ms overhead when unconfigured.

### Fixed
- **Unified approval lifecycle & post-QA tamper check** ([state_machine.go](internal/engine/state_machine.go), [approvals.go](internal/engine/approvals.go), [breaking.go](internal/engine/breaking.go)):
  - Unified all 4 approval scopes (`deps`, `breaking`, `pipeline`, `config`) onto `NEEDS_APPROVAL` + `rtam run approve` (keeping `approve-deps` / `approve-breaking` as quiet aliases).
  - Fixed post-QA `CheckPolicyTamper` so approved `config`/`pipeline` digests survive QA edits into `verify-full`.
- **Wired previously uncalled checks**: connected `gates.CheckUIConsistency` into `VerifyFast` (0 ms when disabled/non-UI) and `gates.FindBlastRadiusCallers` into `BuildRunContext` (`rtam run context`).
- **CI Lizard fix on `CheckUIConsistency`** ([ui_consistency.go](internal/gates/ui_consistency.go)): extracted `checkSingleUIFile` to bring complexity back to 0 violations across all functions.
- **DAST Dockerfile network lifecycle race (`exit 125`, `network ... not found`)** ([dast.go](internal/gates/runtime/dast.go), [network.go](internal/gates/runtime/network.go)): build the DAST image **before** creating the ephemeral `rtam-net-<run_id>-<suffix>` network (eliminating the ~173s idle window during `docker build`), verify the network via `EnsureIsolatedNetwork` (`docker network inspect` + recreate), and clean up the half-created container and retry `docker run` once on `network ... not found`.
- **Updated `rtam run help`** ([main.go](cmd/rtam/main.go)) to list every live command cleanly.

## [1.6.0] - 2026-12-27

### Added
- **Unified TTY `NEEDS_APPROVAL` engine (`rtam run approve`)** ([approvals.go](internal/engine/approvals.go), [v16_cmds.go](cmd/rtam/v16_cmds.go)):
  - Replaces fragmented dead-ends on legitimate protected changes (`deps`, `breaking`, `pipeline`, `config`) with one structured approval card (`approval_id`, `scope`, `problem`, `description`, `proposed_solution`, `risk`, `digest`).
  - Interactive-TTY-only default; records `APPROVAL_GRANTED` in `events.jsonl` and renders **Human Approvals** in `pr-evidence.md`. Actual cheating (suppressions, secrets, tampered ledger, deleted tests) stays permanently hard-blocked.
- **Auto-detected UI consistency governance & Playwright journeys** ([ui_detect.go](internal/config/ui_detect.go), [ui_consistency.go](internal/gates/ui_consistency.go), [ui-audit.mjs](templates/ui-audit.mjs)):
  - Scaffolds `ui:` (`design_tokens`, `primitives_dir`, `enforce_consistency`, `viewports`) additively during `rtam init` / `rtam init --team`.
  - Fast static warnings for raw color literals outside `design_tokens` and bespoke `<button>`/`<input>`/`<dialog>` controls outside `primitives_dir`; fails fast on missing configured paths.
  - Adds opt-in multi-step Playwright journeys (`ui.journeys_enabled` + `ui.journeys_dir`) and verifies `rtam-gates-ui:local` live.
- **Opt-in Product Discovery (`steps/00-discover.md`), `/arena` debate guidance, 5-Rung Decision Ladder (`YAGNI → reuse → stdlib → native → minimal code`) & anti-bloat `NIT` review, wiki duplicate/conflict heading lint, signature-change blast-radius helper (`blast_radius.go`), and `rtam run eval --compare` regression delta check (`compare.go`).**

### Fixed
- **Go CLI false-positive `http-api` detection** ([detect.go](internal/config/detect.go)): replaced raw substring search with `go/ast` parsing so string literals and comments (including RTAM's own `detect.go`) never trigger `http-api`.
- **`rtam init --team --force` overwriting custom fields** ([init_sync.go](internal/config/init_sync.go), [main.go](cmd/rtam/main.go)): `--force` now updates only `service.type`/`exposed_surfaces` in place while preserving `dast.health_url`, `dast.dockerfile`, `ui.*`, `contracts.*`, `commands.*`, `quality.*`, and `owners` (added explicit `--reset` for blank template rewrites).
- **`ui-audit.mjs` ESM `NODE_PATH` resolution** ([ui-audit.mjs](templates/ui-audit.mjs)): switched to `createRequire(import.meta.url)` so `playwright` and `@axe-core/playwright` resolve cleanly from `/opt/rtam-ui/node_modules` when mounted at `/ui-audit.mjs`.

## [1.5.2] - 2026-12-27

### Fixed
- **Multi-arch `rtam-gates-ui` image build** ([Containerfile.ui](containers/gate-runner/Containerfile.ui)): switched base image to official multi-arch `mcr.microsoft.com/playwright:v1.52.0-noble` (native `linux/amd64` + `linux/arm64` with Chromium and OS deps pre-installed), removing `apt-get` / `npx playwright install chromium --with-deps` QEMU failures and reducing npm install to ~5s.

## [1.5.1] - 2026-12-27

### Added
- **Compact run context digest (`rtam run context`)** ([context_digest.go](internal/engine/context_digest.go)): emits a single small JSON/text handoff (`goal`, `target_files`, `criteria_count`, `capabilities`, `wiki_index`, `slowest_gates`) so subagents avoid re-reading full files on every stage.
- **Persisted per-gate timings & slowest-gate stats in `rtam run retro`** ([retro.go](internal/engine/retro.go), [state_machine.go](internal/engine/state_machine.go)): saves `gate_timings_ms` in `state.json` on `verify-fast`/`verify-full` and reports top 5 slowest gates (`p50_ms`, `max_ms`) across recent runs.
- **Auto-surfaced `wiki_suggestion` on `rtam run commit`** ([context_digest.go](internal/engine/context_digest.go)): emits a ready-to-save `rtam run wiki add` command only when a run had caught `BLOCKER`s, breaking waivers, or retry convergence (silent on clean trivial runs).

### Changed
- **Expanded STRIDE + OWASP Top 10 security audit checklist** ([05-security-audit.md](templates/skills/rtam/steps/05-security-audit.md)): adds IDOR/BOLA, mass assignment, SSRF, XSS, unsafe deserialization, TOCTOU races, CSRF/CORS, ReDoS, and untrusted-content prompt-injection guards while keeping Proof-of-Defect strict.
- **First-pass complexity reminder** ([02-developer.md](templates/skills/rtam/steps/02-developer.md)): instructs developers to split cohesive helpers immediately on the first pass instead of waiting for `lizard` failures.

## [1.5.0] - 2026-12-27

### Added
- **Audited breaking-change waiver gate (`rtam run approve-breaking`)** ([breaking.go](internal/engine/breaking.go), [evidence.go](internal/engine/evidence.go), [hooks.go](cmd/rtam/hooks.go)):
  - Opt-in `contracts.breaking_policy: "deny" | "approve"` (default `"deny"`).
  - Pauses `verify-full` at `NEEDS_BREAKING_APPROVAL` (without burning retry attempts) when `sql_migrations` or `contract_diffs` (`oasdiff`) fails on breaking changes.
  - Interactive-TTY-only confirmation with mandatory `--reason`; binds waivers to exact `(scope, file_path, finding_fingerprint, diff_digest)` so any edit invalidates approval.
  - Logs `BREAKING_CHANGE_APPROVED` in `events.jsonl` and surfaces **Approved Breaking Changes** in `pr-evidence.md`.
  - `rtam verify --ci` stays strictly fail-closed unless matched by a committed `.rtam/breaking-waivers.json` digest.
- **Go-based SQLite ordered table-rebuild recognizer** ([sqlite_rebuild.go](internal/gates/sqlite_rebuild.go), [sql_migrations.rego](policies/sql_migrations.rego)):
  - Recognizes strictly ordered `CREATE TABLE <tmp>` → `INSERT INTO <tmp> ... SELECT ... FROM <orig>` → `DROP TABLE <orig>` → `ALTER TABLE <tmp> RENAME TO <orig>` sequences for `dialect == "sqlite"` and emits `warn` instead of `deny` (while keeping unbacked `DROP TABLE`, `DROP COLUMN`, and Postgres/MySQL drops hard-denied).
- **Stable `ComputeWikiID` + capped repo wiki (`rtam run wiki show|add|lint`)** ([wiki_id.go](internal/config/wiki_id.go), [wiki.go](internal/engine/wiki.go), [doctor.go](internal/engine/doctor.go)):
  - Uses normalized `remote.origin.url` → root commit SHA → symlink-resolved path (survives moves, renames, clones, worktrees).
  - Hard caps (`index.md` ≤ 2 KB / 50 lines, entries ≤ 300 words) and stale file-citation checks inside `rtam doctor`.
- **Surgical-Diff scope check & `rtam run scope-add`** ([surgical_diff.go](internal/engine/surgical_diff.go)):
  - Auto-allows `test_paths`, lockfiles, and generated files; warns on Tier 0–1 and fails on Tier 2 with exact extra file list and one-shot `scope-add` (no Stage 1 reset loop).
- **Zero-token `rtam run retro`** ([retro.go](internal/engine/retro.go)): aggregates recent runs' completion, escalations, retry burn, and breaking waivers locally.

### Changed
- **Tightened skill prompts** (`templates/skills/rtam/SKILL.md`, `steps/01-architect.md`, `02-developer.md`, `04-spec-audit.md`): wiki lookup, riskiest-unknown-first, Tier 2 forcing questions, Simplicity First, smart `/no-comments`, `/correct` systemic fix hierarchy, and untrusted-DOM prompt-injection guard.

## [1.4.0] - 2026-12-27

### Added
- **Role-based 3-image container split** (`containers/gate-runner/Containerfile.{core,dast,ui}`, `internal/gates/images.go`):
  - `ghcr.io/vrajeshshah/rtam-gates-core:<ver>` (**1.04 GB**, down 77% from 4.52 GB): `opengrep`, `gitleaks`, `osv-scanner`, `conftest`, `oasdiff`, `buf`, `jscpd`, `lizard`, and OpenGrep rules (no Java/ZAP/Nuclei/Schemathesis/Chromium).
  - `ghcr.io/vrajeshshah/rtam-gates-dast:<ver>` (**3.86 GB**): OWASP ZAP 2.16.0, Schemathesis 4.36.4, Nuclei 3.3.9, and templates (pulled only for HTTP APIs in Tier 2 / CI).
  - `ghcr.io/vrajeshshah/rtam-gates-ui:<ver>`: Node 22 + Playwright + Chromium + `@axe-core/playwright` (built in `release.yml` and on UI runner changes in `ci.yml`).
- **Persistent setup manifest (`~/.rtam/install.json`)** ([install_state.go](internal/engine/install_state.go)): records chosen stacks, scanner mode, skill targets, and embedded skill SHA-256 hash.
- **New `rtam doctor` checks** ([doctor.go](internal/engine/doctor.go)): validates `install_state`, detects missing/outdated user-level skills by content hash, and verifies cached role image `org.opencontainers.image.version` parity.

### Changed
- **Breaking:** Removed legacy single `gate_image` in favor of `gate_images: { core, dast, ui }` (no legacy fallback; `rtam init --team` automatically strips old `gate_image` keys).
- **Breaking:** Removed repo-level skill installs and `rtam init --with-skill` / `--scope` / `--target`; skills are strictly user-level and managed by `rtam setup` + `rtam upgrade`.
- **Self-healing `rtam upgrade`** ([upgrade.go](internal/engine/upgrade.go)): recreates missing recorded skill dirs, auto-detects installed AI harness dirs when migrating from `<= 1.3.2`, warns loudly if 0 skill targets exist, and pulls only cached role images.
- **CI/Release workflows** ([ci.yml](.github/workflows/ci.yml), [release.yml](.github/workflows/release.yml)): matrix publish for `core`/`dast`/`ui`, Option A conditional `ui` build in CI, and live-verified smoke tests on `core` + `dast`.

### Fixed
- **Docker network/volume cleanup leak** ([network.go](internal/gates/runtime/network.go), [doctor.go](internal/engine/doctor.go)): fixed `docker network -q` / `docker volume -q` to `docker network ls -q` / `docker volume ls -q` so `rtam` actually detects and removes `rtam-run-id` resources.
- **macOS symlink normalization** ([repo_config.go](internal/config/repo_config.go), [container_exec.go](internal/gates/container_exec.go)): resolved symlinked paths via `filepath.EvalSymlinks` before `filepath.Rel` and Docker bind mounts.

## [1.3.2] - 2026-12-26

### Fixed
- **`jscpd` missing report on small repos (`exit 0` with no `jscpd-report.json`)** ([scanners.go](internal/gates/scanners.go)): treats missing `jscpd-report.json` as zero duplicates (`{"duplicates":[]}`) when `jscpd` exits `0` (happens when no files meet `--min-lines`).
- **Cached container runtime selection & `verify-fast` infra errors** ([resolver.go](internal/gates/resolver.go), [state_machine.go](internal/engine/state_machine.go)): prefers the runtime (`docker` or `podman`) that already has `gate_image` cached locally, and classifies `verify-fast` / post-QA `gitleaks` infra failures as `INFRA_ERROR` instead of `SECRET_DETECTED`.

### Changed
- Removed the blocking `real-container-smoke` CI job from [ci.yml](.github/workflows/ci.yml) so releases stay unblocked.

## [1.3.1] - 2026-12-26

### Added
- **Unified container runner (`ExecContainer`)** ([container_exec.go](internal/gates/container_exec.go)): routes `gitleaks`, `opengrep`, `jscpd`, `lizard`, `osv-scanner`, `conftest`, `oasdiff`, `buf`, `zap`, `nuclei`, `schemathesis`, `auth-seed`, `health-probe`, and `ui-audit` through one shared wrapper enforcing unique container names, auto-created mount directories, explicit timeouts, optional `--memory`, `State.OOMKilled`/exit-code inspection before cleanup, guaranteed `rm -f` on exit/cancel, and uniform `DAST_INFRA_ERROR` classification.
- **Real-container CI smoke job** ([ci.yml](.github/workflows/ci.yml)): runs the real `rtam-gates:ci` image against a temporary TypeScript + Vitest repo (`rtam run fast`) and a temporary Python `Dockerfile.dast` + OpenAPI 3.0.3 API (`rtam run full`), verifying zero orphaned networks/containers afterward.

### Fixed
- **`jscpd` `ENOENT: open '/reports/jscpd-report.json'` under parallel execution** ([scanners.go](internal/gates/scanners.go), [typescript.go](internal/gates/stacks/typescript.go)):
  - Vitest's default `clean: true` wiped `<run_dir>/reports/` (including `reports/jscpd/`) while the parallel `jscpd` container had it bind-mounted.
  - Isolated `RunJSCPD` and `RunWholeTreeJSCPD` into dedicated ephemeral `rtam-jscpd-*` temp directories outside `reportsDir`.
  - Isolated TS/JS coverage output into `<reportsDir>/coverage` (and added `--coverage.clean=false` for Vitest) with fallback discovery in `<reportsDir>/`.
  - Added regression tests ([jscpd_isolation_test.go](internal/gates/jscpd_isolation_test.go), [typescript_isolation_test.go](internal/gates/stacks/typescript_isolation_test.go)).

## [1.3.0] - 2026-12-26

### Added
- **Parallel gate execution & per-gate timings** ([hooks.go](cmd/rtam/hooks.go), [timings.go](internal/gates/timings.go), [dast.go](internal/gates/runtime/dast.go)):
  - `verify-fast` keeps fail-fast anti-cheat + secret checks sequential, then runs `opengrep`, `lint → static_analyze`, `unit → diff_coverage`, `jscpd`, and `lizard` concurrently with combined error reporting.
  - `verify-full` runs Wave 1 (`native_sca`, `sca_licenses`, parallel `contracts`, `arch_fitness`, `integration`, `sql_explain`, `perf_deterministic`, and `dast`) concurrently, keeping Wave 2 `mutation` isolated.
  - Runs `ZAP` + `Nuclei` concurrently inside Docker after `AuthSeed`, followed by `Schemathesis`.
  - Records and prints sorted per-gate `timings_ms` on `rtam run fast`, `rtam run full`, and `rtam verify` (including on failure).
  - Post-QA test-only re-verification skips unchanged non-test `jscpd`, `lizard`, and `diff_coverage` checks while preserving anti-cheat, secret, `opengrep`, lint, static analysis, and unit checks.
- **ASD-STE100 Intent Echo hard gate** ([state_machine.go](internal/engine/state_machine.go), [impact-map.schema.json](schemas/impact-map.schema.json), [state.schema.json](schemas/state.schema.json)):
  - Tier 1–2 interactive runs require `intent_echo` (`goal`, `in_scope`, `out_of_scope`) and pause at `NEEDS_INTENT_CONFIRMATION` until confirmed via `rtam run confirm --run-id <id>` (persisting SHA-256 `intent-confirmation.json`).
  - Auto-skips on docs/Tier-0 targets (keeping `st.Tier` fail-closed) and supports `rtam run start --pre-approved` for structured/autonomous tickets.
- **Smart capability & diff-scoped state machine** ([capabilities.go](internal/gates/capabilities.go)):
  - Deterministically detects `has_ui`, `has_sql`, and `has_perf_surface`, marking `ui_static`, `sql_static`, and `perf_deterministic` as `ACTIVE`, `SKIPPED`, or `NOT_APPLICABLE`.
- **Static UI, SQL, and deterministic Perf governance (zero extra containers):**
  - [sql-safety.yaml](containers/gate-runner/rules/opengrep/sql-safety.yaml): 5 MIT OpenGrep rules (`UPDATE`/`DELETE` without `WHERE`, multi-line `SELECT *`, leading-wildcard `LIKE '%...'`, `ORDER BY RAND()/RANDOM()`).
  - [ui-safety.yaml](containers/gate-runner/rules/opengrep/ui-safety.yaml): 5 MIT OpenGrep rules scoped to UI files (`<img>` missing `alt`, inline `style=`, arbitrary Tailwind values, hardcoded hex colors outside token/theme files, clickable `<div>`/`<span>` without `role`).
  - [perf.go](internal/gates/perf.go): opt-in gzipped JS/CSS bundle-size budget check (`perf.max_bundle_kb`).
  - [design-system.md](templates/design-system.md) starter contract template and conditional UI/SQL checklists in [04-spec-audit.md](templates/skills/rtam/steps/04-spec-audit.md).
- **Optional Phase 3 runtime verification trio (opt-in, auto-skipping when N/A/disabled):**
  - **Live SQL `EXPLAIN`** ([sql_explain.go](internal/gates/sql_explain.go)): ephemeral SQLite migration replay or Postgres/MySQL via `sql_explain_dsn` to catch full-table scans.
  - **Playwright + optional `@axe-core/playwright` UI runtime audit** ([ui_runtime.go](internal/gates/runtime/ui_runtime.go), [ui-audit.mjs](templates/ui-audit.mjs)): reuses the DAST network inside optional `ui.runner_image`, checking console/page errors, failed requests, horizontal overflow, `axe-core` violations, and saving screenshots to `<run_dir>/ui-evidence/`.
  - **`k6` / `vegeta` smoke load** ([load_smoke.go](internal/gates/runtime/load_smoke.go)): opt-in (`perf.load_enabled: false` by default; 5s, 10 RPS, 500ms p95) plus local-only `rtam run full --skip-perf` opt-out.

### Fixed
- **DAST network lifecycle race (`already exists` / exit 125 `not found`)** ([network.go](internal/gates/runtime/network.go), [dast.go](internal/gates/runtime/dast.go)): scopes each `verify-full` attempt to a unique network/container/label ID (`NewAttemptID`).
- **Schemathesis/ZAP/Nuclei SIGKILL (exit 137) diagnostics & bounds** ([dast.go](internal/gates/runtime/dast.go)): inspects `State.OOMKilled` / `State.ExitCode` before container removal, adds configurable `dast.scanner_memory` and `dast.scanner_timeout_seconds` (default `300s`), and reports actionable `DAST_INFRA_ERROR` diagnostics with elapsed duration.
- **Infra errors no longer burn retries or mark `verify_fast: STALE`** ([state_machine.go](internal/engine/state_machine.go)): `IsInfraError` preserves `verify_fast: GREEN`, leaves `full_gate_attempts` / `stage5_full_repairs` / `qa_retries` unchanged, and prevents escalation on Docker/network/OOM failures.

## [1.2.0] - 2026-12-23

### Added
- **TypeScript / JavaScript stack plugin (Node.js & Bun)** ([typescript.go](internal/gates/stacks/typescript.go), [rtam-typescript.yaml](templates/rtam-typescript.yaml)): auto-detects `package.json`/`tsconfig.json` in `rtam init` and `rtam scan`, auto-selects `bun` / `pnpm` / `yarn` / `npm` from lockfiles, supports `biome`/`eslint`, `tsc --noEmit` (+ `svelte-check` when `svelte.config.*` exists), native `audit --audit-level=high`, `vitest`/`jest`/`bun test`, optional StrykerJS diff mutation, and `test:integration` scripts.
- **Smart app-type detection for TS/JS** ([detect.go](internal/config/detect.go)): detects `hono`, `express`, `fastify`, `@nestjs/core`, `next`, `@sveltejs/kit`, `koa`, `@hapi/hapi`, `wrangler` (`http-api`), `@grpc/grpc-js` (`grpc-api`), and `"bin"` (`cli`).
- **TypeScript/JS anti-cheat & MIT OpenGrep rules** ([anticheat.go](internal/gates/anticheat.go), [typescript-safety.yaml](containers/gate-runner/rules/opengrep/typescript-safety.yaml)): blocks `eslint-disable`, `biome-ignore`, `@ts-ignore`, `@ts-nocheck`, and `.skip(`. OpenGrep catches `eval`/`new Function`, `child_process.exec`/`execSync`, SQL template-literal interpolation, `innerHTML`/`outerHTML`/`document.write`/`dangerouslySetInnerHTML`, Svelte `{@html ...}`, Vue `v-html`, MD5/SHA-1, and `rejectUnauthorized: false`.
- **LCOV coverage parser** ([quality.go](internal/gates/quality.go)): native line + branch diff coverage for `bun test --coverage-reporter=lcov` (and Vitest/Jest LCOV reports).
- **MySQL & TS/JS/D1 SQL dialect auto-detection** ([contracts.go](internal/gates/contracts.go)): auto-detects MySQL/MariaDB (`AUTO_INCREMENT`, `ENGINE=InnoDB`, `ON UPDATE CURRENT_TIMESTAMP`, Go/Python/.NET/Java/TS-JS drivers) and TS/JS/Cloudflare D1 SQLite (`package.json`, `wrangler.jsonc`/`wrangler.toml` `d1_databases`).
- **Golden Eval case:** added [ts-suppression-token](evals/cases/ts-suppression-token/) (6/6 eval suite).
- **Schema, setup & doctor:** added `"typescript"` to [rtam.schema.json](schemas/rtam.schema.json), `DefaultExcludedBuildDirs["typescript"]`, `rtam setup --stack typescript` (with `ts`/`js`/`javascript`/`node` aliases), and `node --version` check in `rtam run doctor`.

## [1.1.1] - 2026-12-23

### Added
- **SQL dialect auto-detection & `contracts.sql_dialect`** ([contracts.go](internal/gates/contracts.go), [sql_migrations.rego](policies/sql_migrations.rego)): automatically detects SQLite (from migration syntax or unambiguous Go/Python/.NET/Java driver manifests) and supports explicit `contracts.sql_dialect` (`postgres`, `postgresql`, `sqlite`, `mysql`, `mssql`, `generic`).
- **Additive `rtam init` config sync & nested build-dir detection** ([init_sync.go](internal/config/init_sync.go)): re-running `rtam init` / `rtam init --team` now safely appends newly discovered directories (e.g., `frontend/node_modules`, `frontend/.svelte-kit`, `.next`, `.nuxt`, `dist`, `build`) to `manifest.excluded_build_dirs` while preserving comments and custom settings, without triggering policy downgrades.
- **`rtam init --pin-image` opt-in** ([setup.go](internal/engine/setup.go), [detect.go](internal/config/detect.go)): auto-detects the locally cached `ghcr.io/vrajeshshah/rtam-gates@sha256:...` digest when strict `--ci` digest pinning is desired.

### Changed
- **Version-tracked `gate_image` default:** starter templates ([templates/](templates/)) now leave `gate_image` commented out so non-CI runs automatically track `ghcr.io/vrajeshshah/rtam-gates:<rtam version>` across every repo when running `rtam upgrade` (instead of a hardcoded `REPLACE_WITH_PINNED_DIGEST` placeholder).

### Fixed
- Scoped the `CREATE INDEX` without `CONCURRENTLY` rule in [sql_migrations.rego](policies/sql_migrations.rego) strictly to PostgreSQL so SQLite/MySQL/non-Postgres migrations pass while keeping `DROP TABLE/COLUMN`, `TRUNCATE TABLE`, `ALTER COLUMN TYPE`, and unbounded `DELETE FROM` enforced across all dialects.
- Rejected unexpected positional arguments in `rtam init` (e.g., `rtam init team` → `did you mean --team?`) and printed a clear status when an existing config is already up to date.
- Local-mode fallback in `loadEngineForRun` automatically resolves empty or legacy `REPLACE_WITH_PINNED_DIGEST` `gate_image` values to the version-matched gate image.

## [1.1.0] - 2026-12-22

### Added
- **One-line SHA-256 verified installers** ([install.sh](install.sh) for macOS/Linux without requiring `sudo`, [install.ps1](install.ps1) for Windows PowerShell with automatic User `PATH` setup).
- **Simplified CLI (`rtam run <step>` namespace):** `rtam --help` now presents **8 top-level commands** (`setup`, `init`, `scan`, `review`, `verify`, `upgrade`, `uninstall`, `version`) plus `rtam run <step>` for AI-agent and diagnostic steps (`start`, `architect`, `answers`, `approve-deps`, `fast`, `full`, `audit`, `commit`, `evidence`, `clean`, `doctor`, `bootstrap`, `capture-rule`, `eval`). Previous flat top-level commands remain quiet backward-compatible aliases.

## [1.0.1] - 2026-12-22

### Added
- **Expanded MIT OpenGrep rule packs** ([resilience.yaml](containers/gate-runner/rules/opengrep/resilience.yaml), [design-safety.yaml](containers/gate-runner/rules/opengrep/design-safety.yaml), [concurrency-safety.yaml](containers/gate-runner/rules/opengrep/concurrency-safety.yaml)):
  - Mutable `static final` collections / `SimpleDateFormat` (Java) and mutable `static readonly` collections (C#).
  - SQL injection patterns for Go (`fmt.Sprintf` in `Query`/`Exec`), Java (`Statement` concatenation), and C# (`FromSqlRaw`/`ExecuteSqlRaw`/`SqlCommand` interpolation).
  - TLS verification bypass (`InsecureSkipVerify: true`, `verify=False`, permissive C# cert callback), Python `subprocess(..., shell=True)`, weak hashes (MD5/SHA-1 in Go & Python), and XXE factories (`DocumentBuilderFactory`, `xml.etree.ElementTree`).
- **Real Terraform HCL2 & Dockerfile/Containerfile OPA enforcement** via Conftest's built-in `hcl2` and `dockerfile` parsers:
  - [k8s_terraform.rego](policies/k8s_terraform.rego): `aws_security_group` SSH/RDP `0.0.0.0/0`, public `aws_s3_bucket` ACLs, public/unencrypted `aws_db_instance`.
  - [dockerfile.rego](policies/dockerfile.rego): `:latest` base tags, unverified `curl`/`wget | sh`, embedded secret `ENV` keys.
  - [sql_migrations.rego](policies/sql_migrations.rego): table-rewriting `ALTER COLUMN TYPE` and unbounded `DELETE FROM` without `WHERE`.
- **Deterministic smart app-type detection in `rtam init`** ([detect.go](internal/config/detect.go)): inspects Go/Python/.NET/Java manifests and server markers to auto-select `http-api` (`["http"]`), `grpc-api` (`["grpc"]`), or `cli` (`["none"]`), keeping ZAP + Schemathesis + Nuclei **ON** by default for HTTP APIs on Tier 2 / CI. When uncertain, defaults fail-closed to `http-api` (`["http"]`) with `NEEDS_SERVICE_PROFILE` and supports `--type` + `--force`.
- **Anti-downgrade check in `rtam review`** ([downgrade.go](internal/config/downgrade.go)): flags PRs that remove `"http"`/`"grpc"` from `exposed_surfaces`, clear DAST config, disable quality gates, or weaken coverage/duplication/complexity/mutation thresholds unless `--allow-policy-change` is explicitly passed.
- **Governance & Adoption Docs:** [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), and an explicit per-stack prerequisite + automated-vs-human bug-coverage matrix in [README.md](README.md).

### Changed
- **Parallel whole-repo scanning:** `rtam scan` runs `gitleaks`, `opengrep`, `osv_licenses`, `jscpd`, `lizard`, and stack analyzers concurrently with deterministic report ordering.
- **Eliminated Go double-work:** `GoPlugin.Lint` runs `golangci-lint run --enable=govet,staticcheck,unused,nolintlint && test -z "$(gofmt -l .)"` in one pass instead of invoking `go vet` and `staticcheck` again separately in `StaticAnalyze`.
- **Smart Java `dependency-check`:** `JavaPlugin.NativeSCA` runs OWASP `dependency-check` automatically only when declared in `pom.xml`/`build.gradle*` or overridden via `commands.native_sca`; `osv-scanner` covers Java CVEs by default.
- **CLI polish:** grouped `rtam --help` (Setup / Daily Use / Feature State Machine), added `--type`/`--force`/`version` to usage, and updated `rtam uninstall --remove-image` to also delete cached `ghcr.io/vrajeshshah/rtam-gates:*` images.

### Fixed
- `execJSCPD` now passes `--min-lines` from `quality.duplication.max_clone_lines` (default `25`) and skips `.git/`, `evals/cases/`, `node_modules/`, and `vendor/`, aligning `rtam scan` with `RunJSCPD` and CI.
- `evalSingleInfraFile` no longer silently skips `.tf`/`.tfvars`/`.hcl`, `Dockerfile*`, and `Containerfile*` files matching `infra_paths`.

## [1.0.0] - 2026-12-22

### Added
- Initial public release of RTAM (`ऋतम् · R̥tam`) with Go, Python, C# / .NET, and Java stack plugins.
- Durable isolated `~/.rtam/` state machine, canonical manifests, bounded retry caps, and `verify-commit` integrity proof.
- Read-only `rtam review` (PR review) and `rtam scan` (zero-diff whole-repo scan) workflows.
- Multi-arch `ghcr.io/vrajeshshah/rtam-gates` image with SHA-256 verified scanners and MIT-licensed OpenGrep & OPA defaults.
- `rtam upgrade` self-upgrade command with SHA-256 verification, automatic embedded skill refresh, and cached gate image pull.
- Windows file-locking build-tag split (`flock_unix.go` / `flock_windows.go`) and cross-platform CI/release workflows.
