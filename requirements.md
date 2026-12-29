# RTAM (ऋतम् · R̥tam) — Unified Requirements & Architecture Specification (v1.3.2 Historical Baseline)

> [!NOTE]
> **Historical baseline:** This document captures the frozen `v1.3.2` Milestone 1 specification. Current `v1.8.0` behavior (5 stacks including TypeScript/JS, 3 role images `rtam-gates-{core,dast,ui}`, unified `~/.rtam/projects/<project_id>/`, canonical `rtam run <step>`, unified `approve` cards, UI design flow, `rtam epic`, and `rtam scan --debt`) is documented in `README.md`, `CHANGELOG.md`, and `templates/skills/rtam/SKILL.md`.

> **Deterministic Governance for AI-Generated Software.**
>
> **Generate freely. Enforce rigorously.**

* **Version:** `1.3.2` (Frozen Milestone 1 Baseline — Read-Only Workflow & Verification Core)

* **Module:** `github.com/rtam-dev/rtam` (Minimum tested Go `1.26+`; Primary CI Go `1.27`)

* **Supported Stacks:** Go, C# / .NET, Python, Java

* **Supported Platforms:** macOS, Linux, and Windows via WSL2

* **Architecture Baseline:** Non-Invasive Read-Only Workflow & Verification Core + Linked Skill Architecture (ADR-001) & Isolated `~/.rtam/` Storage + Canonical Source-Manifest State Machine Invariants (ADR-002)

## 1. Executive Summary, Core Principles & Threat Model

**RTAM (`rtam`)** is a vendor-agnostic, non-invasive AI SDLC governance CLI written in **Go**. It turns AI-assisted coding into a repeatable, deterministic engineering pipeline across **Go, C# / .NET, Python, and Java**—catching security flaws, contract breaks, architectural violations, and code/test quality defects locally before a pull request leaves the developer's machine, and enforcing organizational policy authoritatively in CI.

> **Core Design Rule:** Make RTAM the authority over **deterministic facts**, not over **AI judgments**. An AI harness proposes designs, code, tests, and audit findings; RTAM enforces path boundaries, gate execution, verified results, state transitions, and post-commit integrity.
>
> **Central Verification Invariant:** A `GREEN` result must be bound to one exact canonical source manifest, its protected inputs, the tool and policy versions used to evaluate it, and the commit that ultimately contains that tree. No `SKIPPED` or `UNVERIFIED` gate may ever be reported as `PASS`.

### Non-Negotiable Separation of Concerns

1. **Read-Only Workflow & Verification Core (Zero Repo/Git Mutation During Runs):**

   * `rtam` operates strictly as a passive, read-only observer on your repository and Git during all workflow and verification commands (`start`, `check-architect`, `save-answers`, `approve-deps`, `verify-fast`, `verify-full`, `check-audit`, `verify-commit`, `verify`, `doctor`, `eval`).

   * `rtam` writes **zero** application code, calls **zero** LLM APIs, spawns **zero** AI subprocesses (`claude`, `agy`, `opencode`, etc.), creates **zero** branches/worktrees/commits, never runs `git reset` or `git clean`, installs **zero** `.git/hooks/`, writes **zero** files inside `.git/`, and **never** modifies `~/.claude/`, `~/.gemini/antigravity/`, or `~/.config/opencode/`.

   * All Git branching, worktree usage (if desired), staging, and committing stay with the developer or their AI harness—even if working directly on `main`.

   * RTAM writes runtime state exclusively under `~/.rtam/` (with `0700` directory / `0600` file permissions). Explicit opt-in scaffolding and export commands (`rtam init`, `rtam evidence export --output <path>`, and `rtam capture-rule`) are the only RTAM commands that write outside `~/.rtam/`. External host compilers and test runners (`go test`, `dotnet test`, `pytest`, `mvn`) may still write their normal gitignored build caches when invoked.

2. **Harness-Driven AI Execution via Linked Skill:**

   * Engineers work directly inside their preferred AI coding agent (`claude`, `agy`, `opencode`, `codex`, `copilot`, etc.) using a portable master `SKILL.md` that links modular step files (`steps/01-architect.md` through `steps/05-security-audit.md`).

3. **Deterministic Gatekeeper & Fail-Closed Control Plane:**

   * All state transitions, retry limits, risk tiers, path boundaries, canonical SHA-256 source-manifest checks, anti-cheat rules, code craftsmanship gates (diff coverage, duplication, complexity), SAST/SCA/OPA policies, architectural fitness checks, containerized DAST, and regression tracking live in compiled Go code.

   * Language-agnostic scanners (`opengrep`, `gitleaks`, `osv-scanner`, `oasdiff`, `buf`, `conftest`, `jscpd`, `lizard`, `schemathesis`, `zap`, `nuclei`) run from `~/.rtam/cache/tools/` or version-verified system `PATH`, automatically fall back to a pinned container image (`podman` preferred, `docker` automatic fallback), and **always fail closed** if missing.

### Explicit 3-Tier Threat Model

RTAM separates three distinct security guarantees rather than conflating them:

1. **Accidental Corruption & Sloppy Agent Shortcuts (Best-Effort Local Trust Mode):** Append-only, **tamper-evident** hash-chained `events.jsonl` (with `state.json` derived from it), exclusive per-run `flock` locking, durable `fsync` persistence, full-repo `allowed_paths`/`protected_paths` enforcement, `protected_inputs_manifest` hashing, and canonical Go SHA-256 source-manifest checks prevent accidental corruption, between-gate drift, and casual stage skipping. *(Local host execution is explicitly classified as **best-effort local trust mode**: it detects accidental drift and tool/agent mutations between gate groups, but cannot stop a hostile same-UID process from mutating and reverting a file mid-millisecond during a host test run, nor prevent a deliberate rewrite of the local ledger.)*

2. **Host-Command Trust Boundary (Explicit Developer Trust):** Repository-configured `commands.*` and host `auth_seed_cmd` execute with the developer's OS privileges. `rtam doctor` explicitly labels every operation `[HOST]` vs `[CONTAINER]`, and RTAM scrubs auth tokens/cookies from all logs and retained evidence.

3. **Malicious Local User / Bypassing Local CLI (Authoritative CI + Branch Protection):** A local CLI running as the developer's OS user cannot physically stop its owner from running `git commit && git push`. **Organization-enforced CI (`rtam verify --ci`) + protected branches + trusted required workflow (or reusable workflow bound to a protected status check) + trusted pinned RTAM binary + trusted base-branch policy are the final organizational authority**, independently re-verifying the pushed commit on a clean checkout and emitting authoritative, commit-bound CI evidence.

## 2. Five-Plane Platform Architecture

| Plane | Scope | Deterministic Anchor | AI Worker Role (`SKILL.md` + `steps/`) |
| :--- | :--- | :--- | :--- |
| **1. Upstream & Spec** | Cross-repo contracts, Tier 2 ADRs, N-1 deploy constraints | Local `contracts-index.json`, `impact-map.schema.json` | `01-architect.md` maps blast radius, flags downstream breaks, writes `Given/When/Then` criteria |
| **2. Golden-Path Inner Loop** | Single-feature build, code craftsmanship & local verification | Compiled read-only `rtam` Go binary + repo `rtam.yaml` + `~/.rtam/` (canonical SHA-256 manifests, diff coverage, CPD, complexity, local Tier 1/2 gates) | `02-developer.md` & `03-qa.md` implement clean code, property/stress tests, and integration tests |
| **3. Policy & CI Parity** | Org compliance, architecture boundaries, supply chain, heavy CI gates | OPA/Conftest `.rego` rules, `arch_fitness`, async event contract checks, branch-protected required CI workflow running pinned RTAM binary & trusted base policy | Fixes policy & architecture violations; never granted override authority |
| **4. Delivery & Feedback** | N-1 rolling deploy safety, portable PR proof & postmortem feedback | Expand-contract SQL policies, authoritative CI evidence + local `rtam evidence export`, `rtam capture-rule` flywheel | Generates permanent deterministic rules/tests from postmortems & PR rejections |
| **5. Governance & Economics** | Measured evals, break-glass auditing, telemetry | `rtam eval` (recall + false-positive benchmark), CI-checked `Rtam-Break-Glass` trailers, `~/.rtam/telemetry.jsonl` | Audited blindly by `04-spec-audit.md` & `05-security-audit.md` (recorded as AI Attestations) |

## 3. Target Repository Layout

```text
rtam/
├── cmd/
│   └── rtam/
│       └── main.go                      # CLI entrypoint (init, doctor, bootstrap, start, check-architect,
│                                        # save-answers, approve-deps, verify-fast, verify-full, check-audit,
│                                        # verify-commit, evidence, verify, clean, capture-rule, eval)
├── internal/
│   ├── config/
│   │   └── repo_config.go               # Nearest-parent rtam.yaml discovery (--root override) & JSON-schema validation
│   ├── state/
│   │   ├── store.go                     # ~/.rtam/runs/<repo_id>/<run_id>/ (0700/0600, flock, fsynced events.jsonl, tail-truncation recovery, derived state.json)
│   │   ├── git.go                       # Strictly 6 read-only Git commands (rev-parse, merge-base, status --porcelain, diff, show, ls-files)
│   │   ├── manifest.go                  # Canonical SHA-256 source manifest, excluded_build_dirs, ignored-source & symlink-escape checks, protected_inputs_manifest
│   │   └── telemetry.go                 # Structured JSONL exporter (~/.rtam/telemetry.jsonl, deduplicated by run_id)
│   ├── classifier/
│   │   └── tier.go                      # Conservative Tier 0/1/2 classifier: T_effective = max(T_detected, T_configured, T_requested, T_AI)
│   ├── engine/
│   │   ├── state_machine.go             # Enforces stage preconditions, canonical manifest invariance, attempt counters, schema_retries & retry caps
│   │   ├── ownership.go                 # Hard allowed_paths boundary (both old & new rename paths) + readonly Stages 1 & 4 + test_paths Stage 3.5
│   │   ├── attribution.go               # Deterministic Stage 3.8 attribution (test_paths compile/fixture error -> QA; runtime assert -> Dev)
│   │   ├── arbitration.go               # BLOCKER vs NIT filter, finding fingerprinting, distinct Trigger A (gate exhaustion) & Trigger B (severity regression)
│   │   ├── distill.go                   # Deterministic log trimmer (>150 lines) + auth token/secret redactor
│   │   ├── breakglass.go                # Read-only CI break-glass trailer verifier (Rtam-Break-Glass, gitleaks hard floor, evidence, org audit webhook)
│   │   └── evidence.go                  # Versioned local `pr-evidence.md` / `rtam evidence export` & authoritative commit-bound CI evidence generator
│   ├── gates/
│   │   ├── runner.go                    # Fail-fast verify-fast & verify-full orchestrator enforcing M_start = M_before,i = M_after,i and post-QA fast-gate re-run
│   │   ├── resolver.go                  # 3-tier tool resolver: Version-Verified Host/Cache -> Pinned Container (Podman/Docker) -> Fail-Closed
│   │   ├── anticheat.go                 # Policy manifest digest, analyzer-native suppression flags, polyglot regexes (docs-aware), test-count floor
│   │   ├── quality.go                   # Diff line coverage parser, diff-scoped CPD (jscpd), complexity/nesting (lizard -ENS) with legacy non-regression
│   │   ├── mutation.go                  # Normalized MutationResult schema (efficacy_pct, coverage_pct, campaign_timeout vs mutant_timeout)
│   │   ├── contracts.go                 # oasdiff, buf breaking, backward/forward/full pure-Go async event schema diff, quote/$$-aware SQL JSON + CycloneDX + Conftest
│   │   ├── stacks/
│   │   │   ├── interface.go             # StackPlugin interface (Lint, StaticAnalyze, NativeSCA, UnitProperty, DiffMutate, Integration, ArchFitness)
│   │   │   ├── conformance_test.go      # Shared StackPlugin conformance test suite verified across Go, .NET, Python & Java
│   │   │   ├── golang.go                # golangci-lint (unused/nolintlint/depguard), gofmt, go vet, staticcheck, govulncheck, rapid, go test -race -coverprofile, goleak, gremlins, go-arch-lint
│   │   │   ├── python.go                # ruff (F401/F841/RUF100), vulture, mypy/pyright, pip-audit, Hypothesis, pytest --cov --random-order, tracemalloc, mutmut v3, import-linter
│   │   │   ├── dotnet.go                # dotnet format, Roslyn (IDE0051/0052), dotnet vulnerable, CsCheck/FsCheck, xUnit + XPlat Coverage, Stryker.NET, NetArchTest
│   │   │   └── java.go                  # Spotless/Checkstyle/PMD, Error Prone/SpotBugs, Dep-Check, jqwik, JUnit 5 + JaCoCo, PITest, ArchUnit
│   │   └── runtime/
│   │       ├── container.go             # ContainerRuntime abstraction (podman preferred, docker fallback, SELinux :z detection)
│   │       ├── network.go               # Rootless socket detection, internal rtam-net-<run_id>, Compose sanitizer (`dast-resolved.yaml`), labeled volume/container cleanup
│   │       └── dast.go                  # Sanitized Compose/Dockerfile startup, in-network health & connectivity check, auth_seed_cmd (redacted), Schemathesis, zap (0/1/2/3), Nuclei
│   └── eval/
│       └── harness.go                   # Zero-LLM deterministic gate & adversarial state-machine benchmark runner (recall + false-positive rate)
├── schemas/                             # Strict JSON Schemas (embedded via //go:embed)
│   ├── rtam.schema.json                 # Validates repo rtam.yaml
│   ├── state.schema.json                # Validates derived state.json & events.jsonl entries
│   ├── impact-map.schema.json           # Validates Stage 1 Impact Map, Given/When/Then & Blocking Ambiguities
│   ├── answers.schema.json              # Validates Stage 1.5 answers.json
│   ├── verdict.schema.json              # Validates Stage 4 APPROVED/CHANGES_REQUESTED + fingerprinted Proof-of-Defect
│   ├── evidence.schema.json             # Validates versioned exported rtam-evidence.json & CI evidence
│   └── contracts-index.schema.json      # Validates optional cross-repo contracts-index.json
├── containers/
│   └── gate-runner/
│       ├── Containerfile                # Pinned multi-arch image: opengrep + org rules, gitleaks, osv-scanner,
│       │                                # oasdiff, buf, conftest, jscpd, lizard, nuclei, schemathesis, zap, curl
│       ├── zap-rules.conf               # Alert mapping (SQLi/XSS/stack-trace/auth = FAIL; local HTTP noise = IGNORE)
│       ├── rules/
│       │   └── opengrep/                # Versioned baseline + resilience rules (timeouts, swallowed errors, cancellation, unbounded queries)
│       └── nuclei-templates/            # Curated fast templates (authz, SSRF, injection, misconfig)
├── policies/                            # OPA / Conftest org-wide rules (Planes 3 & 4)
│   ├── sql_migrations.rego              # Enforces expand-contract N-1 deploy safety (blocks destructive DROP/locks)
│   ├── k8s_terraform.rego               # Enforces resource limits, non-root, timeouts, network policies
│   ├── licenses.rego                    # Blocks disallowed dependency licenses against CycloneDX SBOM
│   └── incident-rules/
│       └── README.md                    # Permanent rules generated via `rtam capture-rule` from PR rejections & postmortems
├── templates/                           # Embedded via //go:embed for `rtam init`
│   ├── rtam-go.yaml
│   ├── rtam-python.yaml
│   ├── rtam-dotnet.yaml
│   ├── rtam-java.yaml
│   ├── skills/
│   │   └── rtam/                        # Single-source linked skill installed via `--with-skill --target <harness>`
│   │       ├── SKILL.md                 # Master workflow controller + ASD-STE100 rules + CLI invocations + git commit instructions
│   │       └── steps/
│   │           ├── 01-architect.md      # Read-only blast-radius mapper & Given/When/Then contract author
│   │           ├── 02-developer.md      # Feature + unit/property test author (also handles Stage 5 fix loops via ledger.md)
│   │           ├── 03-qa.md             # Integration, failure-mode & query-budget test author (scoped to test_paths)
│   │           ├── 04-spec-audit.md     # Fresh-context read-only spec, N-1 deploy & semantic readability (`NIT`) auditor
│   │           └── 05-security-audit.md # Fresh-context read-only security, authz & concurrency red-teamer
│   └── ci/
│       └── github-actions.yaml          # Reusable/Required CI workflow template (pull_request, push, merge_group; pinned RTAM binary; trusted base policy; authoritative commit-bound evidence)
├── evals/
│   ├── cases/
│   │   ├── go-race-condition/
│   │   ├── dotnet-n-plus-one/
│   │   ├── python-auth-bypass/
│   │   ├── java-breaking-migration/
│   │   └── clean-reference/             # Multi-stack clean fixtures for false-positive rate measurement
│   └── README.md
├── docs/
│   ├── architecture.md
│   ├── operator-runbook.md
│   ├── incident-to-rule-sop.md
│   └── adr/
│       ├── 001-non-invasive-pure-cli-and-linked-skill.md
│       └── 002-isolated-storage-and-state-machine-invariants.md
├── Makefile
├── go.mod
└── README.md
```

## 4. Isolated `~/.rtam/` Storage Layout & CLI Command Surface

### Unified Storage Layout (`~/.rtam/`)

All RTAM runtime state, reports, snapshots, tool caches, and telemetry live strictly under `os.UserHomeDir() + "/.rtam"` with `0700` directory permissions and `0600` file permissions—never inside the repository working tree or `.git/`:

```text
~/.rtam/                                          # Single root folder (0700); `rm -rf ~/.rtam` wipes all RTAM state cleanly
├── runs/
│   └── <repo_slug>-<repo_hash>/
│       └── <run_id>/
│           ├── run.lock                          # Exclusive per-run flock preventing concurrent CLI mutations
│           ├── events.jsonl                      # Append-only, fsynced hash-chained event ledger (0600)
│           ├── state.json                        # Derived state projection (atomic write -> fsync -> rename -> dir fsync)
│           ├── impact-map.json                   # Stage 1 architecture blast radius & Given/When/Then
│           ├── answers.json                      # Stage 1.5 developer clarification answers
│           ├── spec-verdict.json                 # Stage 4a spec-auditor JSON output (AI Attestation)
│           ├── security-verdict.json             # Stage 4b security-redteamer JSON output (AI Attestation)
│           ├── ledger.md                         # Attempt history, fingerprinted blockers & regression log
│           ├── pr-evidence.md                    # Informative local Markdown summary generated at `rtam verify-commit`
│           ├── evidence.json                     # Versioned informative local commit-bound evidence artifact
│           ├── reports/                          # Coverage profiles, TRX/JUnit XML, and scanner outputs (0700; exported as RTAM_REPORTS_DIR)
│           ├── snapshots/                        # Read-only reference copies (`round-<N>/` + `deleted_paths.json`, excluding `protected_paths`) on Stage 5 checkpoints
│           └── dast-resolved.yaml                # Ephemeral sanitized Compose manifest (0600; deleted on DAST teardown & clean)
├── cache/
│   └── tools/                                    # Optional `rtam bootstrap` pinned binaries & rules
└── telemetry.jsonl                               # Structured run metrics (deduplicated by run_id)
```

### Passive Read-Only CLI Command Surface

Every workflow command supports `--json`, emitting one clean JSON object to `stdout` while streaming logs to `stderr`.

| Command | Stage | Purpose |
| :--- | :--- | :--- |
| `rtam init [--with-skill] [--target claude\|antigravity\|copilot\|codex\|all] [--root <dir>]` | Setup | Explicit opt-in scaffolding: auto-detects stack and generates `rtam.yaml`. With `--with-skill`, installs `SKILL.md` + `steps/01..05.md` into the target harness skill directories. |
| `rtam doctor [--root <dir>] [--json]` | Setup | Pre-flight check reporting `[OK]`, `[WARN]`, `[FALLBACK]`, or `[FAIL]` and `[HOST]` vs `[CONTAINER]` trust boundaries for `git`, container runtime (`podman`/`docker`), pinned `rtam-gates` image digest, version-verified tools, stale labeled containers/volumes/networks, and language SDK compatibility. |
| `rtam bootstrap [--json]` | Setup | Optional native accelerator: downloads pinned standalone tools (`opengrep`, `gitleaks`, `osv-scanner`, `jscpd`, `lizard`, etc.) and org rule bundle into `~/.rtam/cache/tools/` with SHA-256 verification. |
| `rtam start --slug <name> [--tier 0\|1\|2] [--keywords "<csv>"] [--allow-path <glob>...] [--allow-policy-change] [--allow-dirty-baseline] [--root <dir>] [--json]` | Stage 0 | Read-only baseline on the developer's current checkout/branch (including `main`): records `base_sha = HEAD`, `service_rel_dir`, `allowed_paths`, `protected_inputs_manifest`, optional `dirty_baseline_manifest`, baseline unit tests (`> 0`), and initial tier floor (`--tier` is a minimum requested tier, never a downgrade). |
| `rtam check-architect --run-id <id> [--json]` | Stage 1 | Acquires `run.lock`, verifies `base_sha` ancestry and zero new repo edits beyond baseline, validates `impact-map.json` (max 3 `schema_retries`), raises tier if high-risk paths are targeted (never lowers below deterministic floor), sets `architect = GREEN` or `NEEDS_CLARIFICATION`. |
| `rtam save-answers --run-id <id> --file <path> [--json]` | Stage 1.5 | Validates `answers.json` against `answers.schema.json`, merges decisions into `impact-map.json`, sets `architect = GREEN` and unlocks Stage 2. |
| `rtam approve-deps --run-id <id>` | Stage 3 | **Interactive developer acknowledgement (TTY)** for changed lockfiles: prints added/upgraded packages, CVEs, and license checks, requires interactive confirmation of the short lockfile digest prefix, and records `approved_lockfile_digest` in `events.jsonl`. |
| `rtam verify-fast --run-id <id> [--json]` | Stage 3 | Acquires `run.lock`, verifies `allowed_paths`, `protected_paths`, ignored-source/symlink rules, and `protected_inputs_manifest`, establishes one canonical `verification_manifest` ($M_{\text{start}}$) and asserts $M_{\text{start}} = M_{\text{before},i} = M_{\text{after},i}$ across every gate group. Runs Anti-Cheat → `gitleaks dir --no-git` → Lockfile Digest Check → Lint/Format & Dead Code → Static Analysis → `opengrep` (SAST + resilience) → `lizard` & `jscpd` → Unit + Property Tests + Diff Coverage ($\ge 80\%$). Records `pre_qa_manifest`. |
| `rtam verify-full --run-id <id> [--tier 2] [--json]` | Stage 3.8 | Acquires `run.lock`, asserts `verify_fast == GREEN`, verifies `allowed_paths`, `protected_inputs_manifest`, ignored-source/symlink rules, and `qa_edits_allowed`, establishes canonical $M_{\text{qa}}$ (equal to `pre_qa_manifest` if `qa_edits_allowed == false`) and asserts $M_{\text{qa}} = M_{\text{before},i} = M_{\text{after},i}$ across every gate group. If `qa_edits_allowed == true` and $M_{\text{qa}} \neq M_{\text{start}}$, re-runs Anti-Cheat, `gitleaks`, lint/static analysis on QA-modified `test_paths`, and unit test compilation/execution (including test-count floor) against $M_{\text{qa}}$ before running SCA → Contract Diff (`oasdiff`/`buf`/direction-aware async events) & OPA → `arch_fitness` → Integration Suite → Normalized Diff Mutation (Tier 2 local & CI) → Sanitized Container DAST (Tier 2 local & CI for `http` surfaces). Records `candidate_manifest` / `green_manifest`. |
| `rtam check-audit --run-id <id> [--json]` | Stage 4–5 | Acquires `run.lock`, asserts `current_manifest == green_manifest`, validates `spec-verdict.json` (and `security-verdict.json` on Tier 1/2), splits `BLOCKER` vs `NIT`, fingerprints findings, evaluates **severity-weighted regression first** against `accepted_findings`, and emits exact verified file list (`verified_files`) on `PASS` so the developer/harness can run `git add -- <files> && git commit`. |
| `rtam verify-commit --run-id <id> [--commit <sha>] [--json]` | Stage 6 | **Idempotent, read-only post-commit check:** Verifies all gates are `GREEN`, confirms `git merge-base --is-ancestor "$BASE_SHA" "$COMMIT_SHA"`, computes the canonical committed net manifest from `base_sha` to `$COMMIT_SHA` across the entire repo (via `git diff --raw -z` + `git show "$COMMIT_SHA:<path>"`), and asserts exact equality with `green_manifest` and zero `protected_paths` or out-of-scope paths committed. On mismatch, marks the run `INVALIDATED` (`COMMIT_MANIFEST_MISMATCH`) and emits **no** successful evidence or telemetry. On match, generates/refreshes `pr-evidence.md` + `evidence.json` and appends deduplicated telemetry. |
| `rtam evidence export --run-id <id> --output <path> [--format json\|md]` | Stage 6 | Exports versioned informative local evidence (`schema_version: 1`) bound to commit SHA, RTAM version, `gate_image` digest, and policy digests. |
| `rtam verify [--fast\|--full] [--ci] [--base <sha>] [--baseline-tests <N>] [--tier 0\|1\|2] [--root <dir>] [--json]` | CI / Manual | Standalone read-only gate execution. In `--ci` mode, loads trusted policy from `$BASE_SHA`, runs full deterministic gates, and emits authoritative, commit-bound CI evidence. |
| `rtam clean [--run-id <id> \| --all] [--json]` | Cleanup | Acquires non-blocking `run.lock` (fails cleanly if active), removes old `~/.rtam/runs/<repo_id>/<run_id>/` directories and prunes stale `rtam-run-id` containers/volumes/networks. Never touches Git branches or worktrees. |
| `rtam capture-rule --id <name> --type <opengrep\|rego> [--platform-root <dir>]` | Plane 4 | Scaffolds a permanent rule + regression eval fixture inside the RTAM platform repository. |
| `rtam eval [--cases <dir>] [--json]` | Eval | Runs zero-LLM deterministic gate and adversarial benchmark suite against `evals/cases/` (positive defect + clean reference fixtures) reporting recall, false-positive rate, and latency per gate. |

## 5. Detailed Functional & Technical Requirements

### R1. Strictly Read-Only Git Model, Canonical Go Manifests & Durable Ledger (`internal/state`)

RTAM **never** mutates your repository or `.git/` during workflow or verification commands. It uses exactly **6 read-only Git commands**:

1. `git rev-parse` — record `base_sha = HEAD` at `rtam start`, inspect `HEAD` / `--commit <sha>`, locate repo root.

2. `git merge-base --is-ancestor "$BASE_SHA" HEAD` — confirm `base_sha` was not rebased away mid-run (normal WIP commits on the branch are allowed).

3. `git status --porcelain=v1 -z -uall` — list every modified, deleted, renamed (both old & new paths), and untracked non-ignored file across the entire repository.

4. `git diff` — inspect tracked diffs against `base_sha` (untracked files are read directly in Go).

5. `git show "$BASE_SHA:<path>"` — read baseline files for contract/event diffs, legacy function complexity comparison, and CI trusted `rtam.yaml`.

6. `git ls-files` — detect gitlinks (submodules), inspect tracked paths for LFS/submodule policy enforcement, and detect gitignored files inside `allowed_paths` (`--others --ignored --exclude-standard`).

#### Core State & Integrity Invariants

* **Tamper-Evident Append-Only Event Ledger & Crash Recovery (`events.jsonl` $\to$ `state.json`):**

  * Acquire exclusive `flock` on `~/.rtam/runs/<repo_id>/<run_id>/run.lock` before any state read/write or gate execution.

  * Every state transition appends one hash-chained JSON event (`prev_hash`, `event_hash`, `timestamp`, `event_type`, `payload`) to `events.jsonl` and calls `fsync` on `events.jsonl` before regenerating `state.json` via atomic `write -> fsync -> rename -> dir fsync`.

  * **Crash & Truncated-Tail Recovery:** On load, verify every complete record and its hash chain. If *only* the final line is truncated from a mid-write crash, truncate that incomplete tail and rebuild `state.json` from replay. If `state.json` lags behind a valid `events.jsonl`, rebuild `state.json` cleanly. Fail closed with `STATE_LEDGER_CORRUPTED` only on corruption in an earlier complete record, invalid event schema, or impossible transition.

* **Hard `allowed_paths`, `protected_paths` & Dirty-Baseline Policy (Pure Go):**

  * `rtam start` locks `allowed_paths` (`service_rel_dir/**` plus any `--allow-path` globs) and `protected_paths` (local secret/config files such as `.env.test`, `appsettings.Test.json`, validated against `..` traversal and symlinks).

  * Clean working tree is the default at `rtam start`. When `--allow-dirty-baseline` is explicitly passed, RTAM records `dirty_baseline_manifest` in `events.jsonl` and includes pre-existing dirty edits inside `allowed_paths` in the run's verified diff and `verified_files`; any out-of-scope dirty edit still fails closed with `OUT_OF_SCOPE_EDIT`.

  * On every check, inspect all changed paths from `git diff --name-status -z "$BASE_SHA"` and `git status --porcelain=v1 -z -uall` (checking **both** old and new paths on renames). Fail closed with `OUT_OF_SCOPE_EDIT` if any path falls outside `allowed_paths`, and `PROTECTED_FILE_EXPOSED` if any `protected_paths` file is tracked, staged, or un-ignored via `.gitignore`.

  * **Submodules & Git LFS Policy:** Detect modified gitlinks (submodules) or Git LFS pointers inside `allowed_paths` via read-only `git ls-files` / `.gitattributes` and fail closed (`UNSUPPORTED_SUBMODULE_OR_LFS`) unless explicitly allowed.

* **Canonical Source Manifest, Ignored-Source & Symlink Policy (`manifest.go`):**

  * Build a canonical manifest **independent of Git porcelain status strings** (`??` vs `A`), sorted by `path`, containing records of `(path, exists_in_candidate, file_mode, content_sha256)` for all changed/untracked files inside `allowed_paths`, representing renames as `delete(old) + add(new)` for manifest hashing while retaining both paths for ownership checks.

  * **Explicit Build-Dir Exclusions & Ignored-Source Block:** Do **not** exclude files merely because `.gitignore` matches them. Exclude only `protected_paths` and an explicit list of recognized build-output/cache directories (`bin/`, `obj/`, `target/`, `.venv/`, `node_modules/`, `.pytest_cache/`, etc., configurable via `manifest.excluded_build_dirs` in `rtam.yaml`). Inspect ignored files inside `allowed_paths` outside those build directories via `git ls-files --others --ignored --exclude-standard`; fail closed with `IGNORED_SOURCE_FILE` if any ignored source or test file exists that could influence compilation or verification while being omitted from the commit.

  * **Symlink Policy:** For any symlink inside `allowed_paths`, resolve its target path. Fail closed with `SYMLINK_ESCAPE_DETECTED` if the resolved target escapes the repository root. For intra-repo symlinks, include the symlink target path and resolved target digest deterministically in the canonical manifest.

  * Compute a separate **`protected_inputs_manifest`** (`relative_path -> sha256(content)`, never secret values).

  * **Single Canonical Manifest Invariant:** Establish one canonical `verification_manifest` ($M_{\text{start}}$) before the first gate of `verify-fast` (and $M_{\text{qa}}$ before the first gate of `verify-full`), and assert:

    $$
    M_{\text{start}} = M_{\text{before},i} = M_{\text{after},i} = M_{\text{audit}} = M_{\text{commit}}
    $$

    (with $M_{\text{qa}}$ superseding $M_{\text{start}}$ only when Stage 3.5 QA edits inside `test_paths` are permitted) plus unchanged `protected_inputs_manifest` across every gate group $i$. Any drift fails closed immediately with `SOURCE_MUTATED_MID_GATE` or `PROTECTED_INPUT_DRIFT`.

### R2. Conservative Risk-Based Tier Classifier (`internal/classifier`)

* **Effective Tier Formula:** Explicit `--tier 0|1|2` on `rtam start` or `rtam verify` is strictly a **minimum requested tier** (floor), never an override that permits downgrading below deterministic detection:

  $$
  T_{\text{effective}} = \max(T_{\text{detected}}, T_{\text{configured}}, T_{\text{requested}}, T_{\text{AI}})
  $$

* **Conservative Rules:**

  * Tier 0 is restricted strictly to documentation, formatting-only diffs, or **newly added** test files (`A` status in `test_paths`).

  * **Modifying or deleting existing tests (`M`/`D`)** or touching executable compiler/build directives (`//go:build`, `//go:embed`, `#pragma`) forces **at least Tier 1** so an agent cannot silently weaken existing assertions under Tier 0.

  * Internal helper files (`internal/helper.go`, `shared.go`) are **never** Tier 0.

  * An AI-authored `impact-map.json` ($T_{\text{AI}}$) may **raise** the risk tier, never **lower** it below deterministic diff classification. Once binding **Tier 2** is reached, it cannot be downgraded.

| Tier | Trigger Condition | Local Execution (`verify-fast` + `verify-full`) | CI Authority (`rtam verify --ci`) |
| :--- | :--- | :--- | :--- |
| **Tier 0 (Fast)** | Docs, formatting-only, or newly added (`A`) files in `test_paths` only; zero directives or prod source edits. | `verify-fast` (0 coverable lines = safe pass) → `verify-full` (`current_manifest == pre_qa_manifest`, Anti-Cheat, SCA/OPA if applicable; skips integration & DAST) → `04-spec-audit.md` only → `verify-commit`. | Re-verifies Tier 0 + test-quality checks on PR; skips DAST (zero production code changed). |
| **Tier 1 (Standard)** | Normal feature changes or modified/deleted existing tests; no `tier2_paths`, lockfiles, or LOC > threshold. | `verify-fast` (incl. diff coverage, `jscpd`, `lizard`, resilience `opengrep`) + `03-qa.md` + `verify-full` (post-QA fast gates if edited, SCA, contracts, OPA, `arch_fitness`, **1x integration**; diff mutation & passive DAST optional locally unless `--tier 2` is passed) + full Stage 4 audits. | Enforces full Tier 1 + normalized diff mutation + 3x flake integration + passive DAST (mandatory for `http` surfaces). |
| **Tier 2 (Heavy)** | Diff touches `tier2_paths` OR lockfiles OR exceeds `tier2_loc_threshold` (default 400 non-test LOC) OR `--tier 2` passed. | **Fully runnable locally:** Everything in Tier 1 + optional Tier 2 ADR sign-off + **3x flake integration** + **normalized diff mutation** + **sanitized Container DAST** (for `http` surfaces) + full Stage 4 audits. | Authoritatively re-verifies full Tier 2 + emits authoritative, commit-bound CI evidence under branch protection. |

### R3. Linked Skill, Clarification Rules & Log Distillation (`templates/skills/rtam/`, `internal/engine/distill.go`)

1. **Single-Source Linked Skill with Harness Adapters:** Embedded via `//go:embed`; `rtam init --with-skill --target claude|antigravity|copilot|codex|all` writes `SKILL.md` + `steps/01..05.md` into `.claude/skills/rtam/`, `.agents/skills/rtam/`, and/or `.github/skills/rtam/`.

2. **Interactive Clarification Rules (ASD-STE100):** One question at a time, `Question X/Y` counter, active voice ($\le 20$ words/sentence), 2–3 compact options, 8-line max.

3. **Deterministic Log Distillation & Secret Redaction (`distill.go`):** Trims logs > 150 lines (stripping ANSI, progress, passing lines) and scrubs all `auth_seed_cmd` tokens/cookies and bearer strings from stdout/stderr, `ledger.md`, and evidence.

### R4. 3-Tier Tool Resolution & Container Runtime Parity (`internal/gates/resolver.go`, `internal/gates/runtime/container.go`)

1. **Tier A (Version-Verified Host/Cache Fast Path):** Check `~/.rtam/cache/tools/` and system `PATH`, verifying exact pinned semver/checksum (falling back to container on version mismatch).

2. **Tier B (Pinned Container Fallback):** Run inside `gate_image` via `ContainerRuntime` (`podman` preferred, automatic `docker` fallback, `RTAM_CONTAINER_RUNTIME` override) with read-only mount (`-v "$REPO:/workspace:ro"`, appending `,z` on SELinux-enforcing Linux). Require `@sha256:` digest pinning in `--ci`; allow local dev tags locally with `[WARN]` in `rtam doctor`.

3. **Tier C (Fail Closed):** Abort with `MISSING_TOOL` and remediation steps if neither host nor container is available.

### R5. Anti-Cheat, Ownership, Code Craftsmanship & Supply-Chain Gates (`internal/gates/`)

1. **Anti-Cheat Gate (Step 0 of `verify-fast` & `verify-full`):**

   * **Protected Policy Manifest Digest:** Compute SHA-256 over repo-root harness/CI files (`.claude/**`, `.agents/**`, `.github/workflows/**`, `.gitlab-ci.yml`) and service-scoped policy/linter configs (`rtam.yaml`, `scripts/verify-*`, `.golangci.yml`, `ruff.toml`, etc.). Fail closed (`POLICY_TAMPER_DETECTED`) unless `--allow-policy-change` was passed (which CI independently enforces via CODEOWNERS review).

   * **Analyzer-Native + Polyglot Suppression Checks:** Enable native suppression diagnostics (`nolintlint`, Ruff `RUF100`) alongside docs-aware regex scanning on added non-documentation lines (`nosemgrep`, `gitleaks:allow`, `//nolint`, `//gosec`, `#nosec`, `t\.Skip`, `noqa`, `# type: ignore`, `# pyright: ignore`, `@pytest\.mark\.skip`, `pytest\.skip\(`, `unittest\.skip`, `@pytest\.mark\.xfail`, `pragma warning disable`, `SuppressMessage`, `#nullable disable`, `\[ExcludeFromCodeCoverage\]`, `Skip\s*=`, `@SuppressWarnings`, `@Disabled`, `@Ignore`, `CHECKSTYLE:OFF`, `NOPMD`, `@SuppressFBWarnings`, plus `anti_cheat.extra_suppression_patterns`).

   * **Test-Count Floor:** Enforce `executed_unit_tests >= baseline_unit_tests` (in CI, compute baseline from trusted `$BASE_SHA` or `--baseline-tests`; if unavailable, mark explicitly `UNVERIFIED` in CI evidence—never `PASS`).

2. **Secrets & Interactive Dependency Acknowledgement (`verify-fast`):**

   * **Secret Scan:** Copy only changed/added (non-deleted) files inside `allowed_paths` (preserving relative paths, `0700`/`0600` perms) into an ephemeral `~/.rtam/runs/<repo_id>/<run_id>/tmp-gitleaks/` directory, run `gitleaks dir --no-git` on that directory, and delete it immediately via `defer os.RemoveAll` (never scanning untouched legacy files or an empty commit range).

   * **Lockfile Digest Gate:** Before running linters or tests, compute the SHA-256 digest of all changed `lockfiles`. If it differs from `approved_lockfile_digest` in `events.jsonl`, run targeted `osv-scanner` + `licenses.rego` and exit with `NEEDS_DEPENDENCY_APPROVAL`. The developer runs interactive TTY `rtam approve-deps --run-id <id>` (entering the short digest prefix) to record acknowledgement.

3. **Code Craftsmanship Gates (`internal/gates/quality.go` — `verify-fast`):**

   * **Differential Line Coverage:** Ensure `~/.rtam/runs/<id>/reports/` (`0700`) is exported as `RTAM_REPORTS_DIR` to all `commands.*` subprocesses (failing closed with `SOURCE_MUTATED_MID_GATE` and hinting to redirect output to `$RTAM_REPORTS_DIR` if a custom command writes an untracked artifact inside `allowed_paths` outside `manifest.excluded_build_dirs`). Parse native coverage outputs (`go test -coverprofile`, `pytest --cov` Cobertura XML, `dotnet test` XPlat Cobertura XML, JaCoCo XML) against changed non-test lines; enforce `min_line_percent: 80` (0 coverable non-test lines = safe pass; missing report when enabled = `COVERAGE_REPORT_MISSING`). Record branch coverage as informational in evidence (`N/A (statement-only)` for Go).

   * **Diff-Scoped Duplication (`jscpd`):** Fail if a clone touches a modified non-test file and exceeds `max_clone_lines: 25` or `max_diff_percent: 5%` (`ignore_test_paths: true`; skipped when 0 non-test source files changed).

   * **Structural Complexity & Nesting (`lizard -ENS --csv`):** Enforce `CCN <= 15`, `NLOC <= 80`, `params <= 6`, `nesting <= 4` on modified/added non-test functions. **Legacy Non-Regression:** Pre-existing functions matched by `(file, function_name)` on `$BASE_SHA` fail only if the edit increases CCN, NLOC, or nesting; renamed functions are treated as new.

   * **Diff-Scoped Dead Code:** Filter unused-symbol diagnostics (`unused`, `ruff F401/F841` + `vulture --min-confidence 80` with framework decorator ignores, Roslyn `IDE0051`/`IDE0052`, PMD/SpotBugs) strictly to newly added/modified lines/symbols.

4. **Normalized Differential Mutation (`internal/gates/mutation.go` — Tier 2 local & CI):**

   * Normalize Gremlins, mutmut v3, Stryker.NET, and PITest into one schema (`killed`, `lived`, `timed_out`, `not_covered`, `not_viable`, `efficacy_pct`, `coverage_pct`, `campaign_timed_out`, `status`).

   * Enforce **both** `min_efficacy_percent: 80` and `min_mutant_coverage_percent: 70`. Distinguish `NO_ELIGIBLE_MUTANTS` (safe pass with explicit reason) from `MUTANTS_UNCOVERED` and `MUTATION_PARSE_ERROR` (fail closed), and track `campaign_timeout` separately from per-mutant timeouts.

### R6. Deterministic 10-Stage State Machine (`internal/engine/`)

1. **Stage 0 (`rtam start`):** Read-only baseline on current checkout/branch; record `base_sha`, `service_rel_dir`, `allowed_paths`, `protected_inputs_manifest`, optional `dirty_baseline_manifest`, baseline unit tests (`> 0`), initial tier floor.

2. **Stage 1 (`01-architect.md` → `rtam check-architect`):** Read-only impact map; validates schema (max 3 `schema_retries`), enforces 0 new repo edits, updates $T_{\text{effective}}$ via $\max(\dots)$, sets `architect = GREEN` or `NEEDS_CLARIFICATION`.

3. **Stage 1.5 (`rtam save-answers`):** Blocks `verify-fast`/`verify-full`/`check-audit`/`verify-commit` (`CLARIFICATION_PENDING`) until ASD-STE100 answers are saved and `architect = GREEN`.

4. **Stage 2 (`02-developer.md`):** Harness implements feature + unit/property/concurrent tests.

5. **Stage 3 (`rtam verify-fast`):** Asserts `architect == GREEN`, establishes canonical $M_{\text{start}}$, and enforces $M_{\text{start}} = M_{\text{before},i} = M_{\text{after},i}$ across all fast gate groups. Tracks `fast_gate_attempts` (max 3 per round; round 0 exhaustion $\to$ `ESCALATED`; round $> 0$ exhaustion $\to$ Trigger A). On pass, records `pre_qa_manifest`, sets `verify_fast = GREEN`, and sets `qa_edits_allowed` (`false` on Tier 0, `true` on Tier 1/2 round 0, `needs_qa_rerun` on Stage 5).

6. **Stage 3.5 (`03-qa.md`):** Runs when `qa_edits_allowed == true`, scoped strictly to `test_paths`.

7. **Stage 3.8 (`rtam verify-full`):** Asserts `architect == GREEN` and `verify_fast == GREEN`. Checks `qa_edits_allowed` (`current_manifest == pre_qa_manifest` if `false`; else `test_paths` ownership—never mutating repo files; on violation, fails closed with `OWNERSHIP_VIOLATION`, lists the exact unauthorized modified/created/deleted paths outside `test_paths` in `distilled_errors`, and routes to `03-qa.md` within its 1 `qa_retries` budget so QA knows which files to restore to match `pre_qa_manifest`). Establishes canonical $M_{\text{qa}}$ and enforces $M_{\text{qa}} = M_{\text{before},i} = M_{\text{after},i}$ across all full gate groups.
   * **Post-QA Fast-Gate Re-Verification:** Whenever `qa_edits_allowed == true` and $M_{\text{qa}} \neq M_{\text{start}}$, `verify-full` MUST re-run **Two-Pass Anti-Cheat**, **scoped `gitleaks dir --no-git`**, **lint/static analysis on the QA-modified `test_paths`**, and **unit test compilation/execution (re-asserting `executed_unit_tests >= baseline_unit_tests`)** against $M_{\text{qa}}$ before proceeding to SCA → Contracts & OPA → `arch_fitness` → Integration → Normalized Mutation (Tier 2/CI) → Sanitized DAST (Tier 2/CI for `http` surfaces).
   * **`SKIPPED` / `NOT_APPLICABLE` Aggregation Rule:** Permitted optional or non-applicable gates (`arch_fitness` when unconfigured; `dast` on Tier 0 or non-`http` surfaces; `mutation` / `dast` on Tier 1 local) do **not** block `verify_full == GREEN`, but are always recorded and displayed as `SKIPPED` or `NOT_APPLICABLE` in evidence—never `PASS`.
   * **Failure Routing & Bounded Counters:** Routes failures deterministically via `attribution.go` (QA compile/fixture/secret/lint errors in QA-modified `test_paths` $\to$ `03-qa.md`, max 1 `qa_retries`; runtime/SCA/contract/mutation/DAST $\to$ `02-developer.md` with `verify_fast = STALE`).
     * **Round 0 (`convergence_round == 0`):** Tracked by `full_gate_attempts` (max 3 total attempts; attempt 3 marks the run `ESCALATED` with `MAX_FULL_GATE_RETRIES_EXCEEDED`).
     * **Stage 5 (`convergence_round > 0`):** Tracked by `stage5_full_repairs` (max 1 local repair per round; 2nd failure fires Trigger A).
   * On pass, records `candidate_manifest` / `green_manifest` and `verify_full = GREEN`.

8. **Stage 4 (`04-spec-audit.md` + `05-security-audit.md` → `rtam check-audit`):** Asserts `current_manifest == green_manifest`, validates verdicts (max 3 `schema_retries`; `security-verdict.json` skipped on Tier 0), fingerprints findings (`category + severity + file + symbol/invariant`), records them as **AI Attestations**. On `PASS`, sets `audit = GREEN` and outputs exact `verified_files` for `git add -- <files> && git commit`.

9. **Stage 5 — Distinct Trigger A & Trigger B Convergence Transitions (Read-Only, Max 3 Rounds):**
   * **Counter Reset Rule:** Both Trigger A and Trigger B reset the exact same per-round counter set: `fast_gate_attempts = 0`, `stage5_full_repairs = 0`, `qa_retries = 0` (`full_gate_attempts` applies only to round 0 and is never reused in Stage 5).
   * **Trigger A (`STAGE5_GATE_EXHAUSTED` — distinct handler):** Fires when `fast_gate_attempts >= 3` or `stage5_full_repairs >= 1` fails again during `convergence_round > 0`. Preserves `accepted_findings` unchanged (never fabricates audit findings), invalidates all `GREEN` flags, clears `green_manifest = ""`, logs `STAGE5_GATE_EXHAUSTED` in `events.jsonl` & `ledger.md` (referencing the `snapshots/round-<N>/` path without mutating the working tree), increments `convergence_round`, resets the per-round counters, and escalates if `convergence_round >= 3` or re-enters `02-developer.md`.
   * **Trigger B (`AUDIT_REGRESSION` — 3-manifest ordering):** At `check-audit` when blockers exist, first invalidate all `GREEN` flags and clear `green_manifest = ""`. Compare fingerprinted findings against `accepted_findings` **before** updating `recovery_checkpoint_manifest`. If any new Security/Data-Integrity blocker appeared, max severity rose, or severity-weighted score increased, log `AUDIT_REGRESSION` (keeping `recovery_checkpoint_manifest` and `accepted_findings` intact and referencing `snapshots/round-<N>/` without mutating the working tree), increment `convergence_round`, reset per-round counters, and escalate if `convergence_round >= 3` or re-enter `02-developer.md`. Only if non-regressing: promote `recovery_checkpoint_manifest = candidate_manifest` and `accepted_findings = new_findings` (saving read-only reference copies of changed files + `deleted_paths.json`, excluding `protected_paths`, into `~/.rtam/runs/<repo_id>/<run_id>/snapshots/round-<N>/` with `0700`/`0600` perms), increment `convergence_round`, reset per-round counters, set `needs_qa_rerun`, and route to `02-developer.md`.

10. **Stage 6 (`git commit` by Developer/Harness → `rtam verify-commit`):** Developer or harness runs normal `git add -- <verified_files> && git commit` (supporting either 1 squashed commit or multiple WIP commits). `rtam verify-commit [--commit <sha>]` (defaulting to `HEAD`) runs idempotently and read-only: confirms all stages `GREEN`, verifies `git merge-base --is-ancestor "$BASE_SHA" "$COMMIT_SHA"`, computes the canonical committed net manifest from `base_sha` to `$COMMIT_SHA` across the entire repo (via `git diff --raw -z "$BASE_SHA" "$COMMIT_SHA"` + `git show "$COMMIT_SHA:<path>"`, enforcing `allowed_paths` and `protected_paths`), and asserts exact equality with `green_manifest`. Any missing, extra, out-of-scope, protected, or hook-modified file fails closed with `COMMIT_MANIFEST_MISMATCH` (`INVALIDATED`) and emits **no** successful evidence or telemetry. On exact match, generates/refreshes `pr-evidence.md` + `evidence.json` and writes deduplicated telemetry.

### R7. Polyglot Stack Plugins (`internal/gates/stacks/`)

All 7 gate slots (`lint`, `static_analyze`, `native_sca`, `unit`, `integration`, `mutate`, `arch_fitness`) run in `service_rel_dir`, direct reports into `~/.rtam/runs/<id>/reports/`, and pass the shared `conformance_test.go` suite:

| Gate | Go (`golang.go`) | Python (`python.go`) | C# / .NET (`dotnet.go`) | Java (`java.go`) |
| :--- | :--- | :--- | :--- | :--- |
| **Lint, Format & Dead Code** | `golangci-lint` (`unused`, `nolintlint`) + `gofmt` | `ruff check` (`F401`/`F841`/`RUF100`) + `ruff format --check` + diff-scoped `vulture` | `dotnet format --verify-no-changes` + Roslyn (`TreatWarningsAsErrors`, `IDE0051`/`0052`) | `Spotless` + `Checkstyle` + `PMD` |
| **Static / Bytecode** | `go vet` + `staticcheck` | `mypy --strict` or `pyright` | Roslyn `AnalysisLevel=latest-recommended` | `Error Prone` + `SpotBugs`/`FindSecBugs` |
| **Native SCA** | `govulncheck ./...` | `pip-audit` | `dotnet list package --vulnerable --include-transitive` | `OWASP Dependency-Check` |
| **Unit, Property & Diff Cov** | `go test -race -coverprofile` + `rapid` + `-fuzz` | `pytest --cov --cov-report=xml` + `Hypothesis` | `dotnet test --collect:"XPlat Code Coverage"` + `CsCheck`/`FsCheck` | JUnit 5 + JaCoCo XML + `jqwik` |
| **Arch Fitness (Opt-In)** | `go-arch-lint` / `depguard` | `import-linter` | `NetArchTest` | `ArchUnit` |
| **Diff Mutation (Normalized)** | `gremlins unleash --diff "$BASE_SHA"` (guarded on `*.go` diff) | `mutmut` v3 incremental | `dotnet stryker --since:"$BASE_SHA"` | `PITest` (`scmMutationCoverage`, `withHistory=true`) |
| **Integration / Flake** | `go test -race -shuffle=on` + `goleak` + `testcontainers-go` | `pytest --random-order` + `tracemalloc` + `testcontainers-python` | `xUnit` + EF query-count assert + `Testcontainers.NET` | JUnit 5 + `datasource-proxy` + `Testcontainers` |

### R8. Sanitized Container Networking & Tiered Local DAST (`internal/gates/runtime/`)

1. **Explicit Service Profile & Exposed Surfaces:** `rtam.yaml` declares `service.type` (`http-api | grpc-api | worker | library | cli`) and `service.exposed_surfaces` (`[http]`, `[grpc]`, `[http, grpc]`, `[none]`). Never infer a DAST exemption from missing config:
   * **`http` surface:** DAST is **mandatory** in CI on Tier 1 and Tier 2 (and runnable locally on Tier 2); skipped on Tier 0 (docs/formatting/new tests only).
   * **`grpc`-only surface:** Uses `buf` + gRPC integration/authz tests.
   * **`none` surface:** Marks DAST `NOT_APPLICABLE`.

2. **Sanitized Compose Normalization (`dast-resolved.yaml`, `0600`):**
   * Parse `<runtime> compose config --format json` and **reject**: any non-empty `network_mode` (`host`, `service:*`, `container:*`), `pid: host`, `ipc: host`, `privileged`, `devices`, dangerous `cap_add`, socket/host bind mounts, `host-gateway`, external networks/volumes, and host-published ports.
   * Materialize `~/.rtam/runs/<repo_id>/<run_id>/dast-resolved.yaml` (`0600`, preserving `${VAR}` refs where possible, never logged, deleted on teardown & `rtam clean`) attaching every service **exclusively** to an **`internal: true`** network `rtam-net-<run_id>` (blocking external egress) with explicit `rtam-run-id=<run_id>` labels on all containers, networks, and RTAM-created volumes.
   * Teardown never passes `-v` by default; cleanup removes only resources carrying `rtam-run-id=<run_id>` via `defer` + `SIGINT`/`SIGTERM` traps.

3. **In-Network Health, Connectivity & ZAP Exit Codes:** Poll `dast.health_url` and verify runtime egress isolation from inside `rtam-net-<run_id>`. Execute `auth_seed_cmd` (redacting returned headers/cookies everywhere). Map ZAP exit codes explicitly: `0` = pass, `1` = fail, `2` = warnings (fail only on `FAIL` rules in `zap-rules.conf`), `3` (or any other non-zero) = `DAST_SCANNER_ERROR` (fail closed).

### R9. Repo Contract (`rtam.yaml`), Direction-Aware Event Contracts, CI Authority & Eval Corpus

1. **`rtam.yaml` Additions:** Includes `service: { type, exposed_surfaces }`, `allowed_paths`, `protected_paths`, `manifest: { excluded_build_dirs }`, `anti_cheat.extra_suppression_patterns`, `quality: { diff_coverage, duplication, complexity, dead_code }`, `contracts: { openapi, proto_dir, events_dir, events_compatibility_mode: backward|forward|full, migrations, index_path }`, `mutation: { min_efficacy_percent: 80, min_mutant_coverage_percent: 70, campaign_timeout_seconds: 120, on_timeout: fail }`, and `dast: { compose_file, health_url, auth_seed_cmd, auth_seed_in_network, zap_rules }`.

2. **Direction-Aware Async Event Compatibility (`internal/gates/contracts.go`):** Pure-Go checker comparing `$BASE_SHA` vs. current `contracts.events_dir` for `backward` (new consumer reads old producer), `forward` (old consumer reads new producer), and `full` (both). For JSON Schema/AsyncAPI: resolves `$ref`, `allOf`/`oneOf`/`anyOf`, `additionalProperties`, `required` (new `required` is **always** backward-breaking even with `default`), types/enums, and nested schemas; for Avro: applies writer/reader resolution; fails closed (`UNSUPPORTED_SCHEMA_CONSTRUCT`) on unsupported constructs.

3. **Trusted CI Authority (`templates/ci/github-actions.yaml`):**
   * **Trusted Workflow Provenance:** Must be enforced via either:
     1. An **organization-level Required Workflow (GitHub Rulesets)**, or
     2. A **centrally controlled reusable workflow pinned to a trusted commit SHA** with minimal permissions (`contents: read`), paired with a **protected repository ruleset requiring its status check bound to its trusted workflow/app identity** so a PR cannot delete, alter, or spoof the caller workflow to bypass verification.
   * Triggers on `pull_request`, `push`, and **`merge_group`** (GitHub merge queues).
   * Runs a **pinned, checksum-verified RTAM release binary** independent of PR code (PRs modifying RTAM itself are evaluated by the previous trusted RTAM release).
   * **Exact Event-Payload `BASE_SHA` Resolution:**
     * `pull_request`: `github.event.pull_request.base.sha` (never mutable `GITHUB_BASE_REF`).
     * `merge_group`: `github.event.merge_group.base_sha`.
     * `push`: `github.event.before` (if all-zero SHA on initial branch push, fall back explicitly to `git merge-base HEAD origin/<default_branch>` or fail closed).
   * Loads trusted policy from `git show "$BASE_SHA":<service_rel_dir>/rtam.yaml` unless `--allow-policy-change` is backed by protected CODEOWNERS review.
   * **Break-Glass Policy (`internal/engine/breakglass.go` in `rtam verify --ci`):** Developers commit P0 hotfixes normally with `Rtam-Break-Glass: <INCIDENT_ID>` and `Rtam-Break-Glass-Reason: <text>` trailers on `$HEAD` (or commits in `base_sha..HEAD`). `breakglass.go` operates strictly as the read-only CI verifier: parses the trailers, hard-enforces `gitleaks` regardless of break-glass status, records `break_glass: true`, incident ID, and reason in the authoritative CI evidence artifact, enforces org CODEOWNER/on-call approval, and optionally fires the org audit webhook.
   * Uploads **authoritative, commit-bound CI evidence** (`rtam-evidence.json`, `schema_version: 1`) as a CI artifact bound to the exact commit SHA.

## 6. Phased Implementation Plan

### Milestone 1 — Trustworthy Read-Only Core, Ledger, Canonical Manifests & Linked Skill

* Implement `internal/config`, `internal/state` (`0700/0600` store, `flock`, `fsync`ed `events.jsonl` with truncated-tail recovery, derived `state.json`, 6 read-only Git commands, canonical SHA-256 source & `protected_inputs_manifest`, `excluded_build_dirs`, ignored-source & symlink-escape checks, rename/submodule/LFS checks), `internal/classifier` ($T_{\text{effective}} = \max(\dots)$), `internal/gates/anticheat.go`, `internal/gates/resolver.go`, `internal/engine` (`state_machine.go`, `ownership.go`, `attribution.go`, `arbitration.go` with distinct Trigger A & Trigger B, `distill.go`, `evidence.go`), and CLI commands (`init` with harness `--target` adapters, `start`, `check-architect`, `save-answers`, `approve-deps`, `verify-fast`, `verify-full` with post-QA fast-gate re-run, `check-audit`, `verify-commit`, `evidence export`, `verify`, `clean`).

* **Exit Gate (9-Category Adversarial & Crash-Consistency Test Suite):** `go build ./...` and `go test -race ./...` pass automated tests covering: (1) Read-only workflow guarantee (zero `.git/` or working-tree writes), (2) `allowed_paths`, `protected_paths`, `IGNORED_SOURCE_FILE`, `SYMLINK_ESCAPE_DETECTED`, cross-boundary renames, `.gitignore` tampering, and `--allow-dirty-baseline`, (3) `events.jsonl` crash recovery & truncated trailing line replay, (4) `run.lock` concurrency & canonical $M_{\text{start}} = M_{\text{before},i} = M_{\text{after},i}$ / `protected_inputs_manifest` drift detection, (5) Tier 0 test-weakening, directive escalation, and `--tier` floor enforcement, (6) Stage 3.8 post-QA fast-gate re-verification + `full_gate_attempts` (3) and Stage 5 distinct Trigger A & Trigger B ordering + counter resets, (7) idempotent `verify-commit` invalidating runs on hook/manual commit drift, (8) interactive `approve-deps` digest binding, and (9) `MISSING_TOOL` fail-closed behavior.

### Milestone 2a — Go Reference Stack + Shared `StackPlugin` Conformance Suite

* Implement `golang.go` end-to-end (all 7 slots, normalized `gremlins` mutation, `diff_coverage`, `jscpd`, `lizard -ENS`, `arch_fitness`), `internal/gates/quality.go`, `internal/gates/mutation.go`, and `internal/gates/stacks/conformance_test.go`. Dogfood RTAM on its own Go repository.

### Milestone 2b — .NET, Python & Java Plugins, Sanitized Container DAST, Contracts & OPA

* Implement `dotnet.go`, `python.go`, and `java.go` against `conformance_test.go`; implement `internal/gates/contracts.go` (direction-aware async events, `oasdiff`, `buf`, quote/`$$`-aware SQL + CycloneDX + Conftest), `internal/gates/runtime/` (sanitized `internal: true` Compose DAST, ZAP 0/1/2/3), `containers/gate-runner/Containerfile`, resilience `opengrep` rules, and `policies/*.rego`.

### Milestone 3 — Trusted CI Authority, Governance & Multi-Case Eval Corpus

* Implement `rtam doctor`, `rtam bootstrap`, `rtam capture-rule`, `templates/ci/github-actions.yaml` (required/reusable workflow with protected status check, `merge_group`, exact event-payload `BASE_SHA`, pinned RTAM binary + trusted base policy, break-glass trailer verification, authoritative commit-bound CI evidence), and `rtam eval` with multi-case positive + clean-reference fixtures across all 4 stacks measuring recall, false-positive rate, and latency.