# RTAM FAQ (Executive, Engineering Director & Staff Engineer Guide)

> **One-line pitch:** AI tools accelerate code generation; **RTAM (`ऋतम् · R̥tam`) guarantees every AI-assisted commit is bounded, tested, secure, contract-safe, and auditable — deterministically, without trusting the AI to grade its own homework.**

---

## 1. What makes RTAM different from linters, SonarQube, or AI prompt rules (`CLAUDE.md` / `.cursorrules`)?

| Capability | AI Prompt Rules (`CLAUDE.md`) | Traditional Linters / SonarQube | **RTAM** |
| :--- | :--- | :--- | :--- |
| Enforced mechanically (LLM cannot ignore) | No — soft text | Partial (style/bugs) | **Yes** — fail-closed CLI + state machine |
| Prevents AI self-grading / cheating (suppression tokens, fake tests, skipping checks) | No | Partial | **Yes** — anti-cheat, hash-chained `events.jsonl`, SHA-256 `green_manifest` |
| Stops runaway AI retry loops & token burn | No | No | **Yes** — bounded retries (3 fast, 3 full, 3 audit rounds) then `ESCALATED` |
| Multi-stage verification (unit + integration + mutation + contracts + DAST + blind AI review) | No | Partial | **Yes** — single unified pipeline |
| Same rules locally (during AI loop) and in branch-protected CI | No | Usually separate | **Yes** — `rtam verify --ci` uses trusted `$BASE_SHA` config |
| Vendor-agnostic (Claude, Antigravity, Copilot, Codex, Cursor) | Partial | N/A | **Yes** — pure Go CLI + portable markdown skill |
| Modifies your repo or sends code to RTAM servers | N/A | Often SaaS | **No** — local-first, zero SaaS, zero `.git` hooks |

**Key idea:** AI generates freely; **deterministic tools enforce**; humans approve high-risk exceptions (`deps`, `breaking`, `pipeline`, `config`).

---

## 2. How does RTAM handle unit tests vs. integration tests?

RTAM enforces **both**, at different stages, because they answer different questions:

### Stage 3 — Fast Gate (`rtam run fast`, runs on every iteration)
- **Unit & property tests** run with language-native race/strict flags and report parsing:
  - **Go:** `go test -race -json -coverprofile=... ./...`
  - **Python:** `pytest` + `pytest-cov` (JUnit XML + Cobertura)
  - **C# / .NET:** `dotnet test --filter "Category!=Integration"` (TRX + XPlat Cobertura)
  - **Java:** Maven/Gradle + JaCoCo (JUnit XML)
  - **TypeScript / JS:** `vitest`, `jest`, or `bun test` (JUnit + Cobertura/LCOV)
- **Diff line coverage (default: `>= 80%`):** Measured **only on lines changed in this diff**, not the entire legacy codebase.
  - Files under `test_paths` are excluded from coverage denominators so adding tests never skews the number.
  - Configurable via `quality.diff_coverage.min_line_percent` (or `enabled: false` when explicitly desired).

### Stage 3.8 — Full Gate (`rtam run full`, runs before blind audit & commit)
- **Integration tests** run **separately** with flake/order randomization (`FlakeRuns` repeats when configured):
  - **Go:** `go test -race -count=<N> -shuffle=on -tags=integration ./...`
  - **Python:** `pytest -m integration --count=<N> --random-order`
  - **C# / .NET:** `dotnet test --filter Category=Integration`
  - **Java:** `./mvnw -q verify -DskipUnitTests` or `./gradlew integrationTest`
  - **TypeScript / JS:** `test:integration` script (auto-skipped with `SKIPPED` if `package.json` has no `test:integration` script and `commands.integration` is unset)
- **Override anytime:** Any stack's default command can be replaced in `rtam.yaml` via `commands.unit` and `commands.integration`.
- **Test-count honesty:** RTAM parses real JUnit/TRX/Go-JSON reports (`ExecutedTests`). A command that exits `0` while running `0` tests is flagged.
- **Diff mutation testing (default: `>= 80%` efficacy, `>= 70%` mutant coverage):** Runs on changed code only (`gremlins`, `mutmut`, `stryker`, `pitest`) to prove tests actually catch real bugs — not just execute lines for 80% coverage.

> **Short answer for leadership:** *Unit tests + 80% diff coverage run fast on every edit. Integration tests run separately with randomization/flake checks in `full`. Mutation testing verifies those tests actually catch injected bugs.*

---

## 3. What does RTAM ignore (and why)?

- **Untouched legacy code (surgical diff):** `diff_coverage`, `gitleaks`, `opengrep`, `jscpd`, contracts, mutation, and UI static checks scope to **changed files/lines**.
- **Existing oversized functions (legacy non-regression):** `lizard` only blocks a pre-existing function over complexity ceilings if your edit makes it worse.
- **Pre-existing red unit tests on legacy repos (opt-in):** `rtam run start --allow-baseline-failures` records the baseline so teams can ship fixes without halting all work.
- **Build/cache artifacts:** `manifest.excluded_build_dirs` (auto-detected per stack: `bin`, `dist`, `node_modules`, `.next`, `target`, `.venv`, etc.).
- **Test files in complexity & duplication:** `lizard` and `jscpd` skip `test_paths` by default (configurable via `quality.duplication.ignore_test_paths`).
- **UI gates on backend-only repos:** Zero milliseconds / skipped automatically when `has_ui == false`.
- **Performance smoke tests locally:** `perf.load_enabled` is opt-in (default `false`) and skippable per run via `--skip-perf` so it never slows down feature work.
- **Zero-diff scans:** `rtam scan` runs across the full repo with no `rtam.yaml` and no git diff — ideal for onboarding or auditing a new repo.

---

## 4. What stops an AI from bypassing RTAM or faking "all green"?

- **Anti-cheat gate:** Blocks suppression tokens (`nolint`, `noqa`, `nosemgrep`, `@SuppressWarnings`, `.skip`, etc.) and edits to `protected_paths`, `policies/`, `.github/workflows/`, or `rtam.yaml` without explicit human approval.
- **Tamper-evident manifest:** Computes canonical SHA-256 hashes of the source tree and protected inputs (`M_start = M_after_fast = M_after_full = M_audit = M_commit`). Modifying a single byte after tests pass invalidates `GREEN`.
- **Hash-chained audit log:** Every transition writes to `~/.rtam/projects/<project_id>/runs/<run_id>/events.jsonl` under `flock`.
- **Blind dual AI audit:** Fresh-context read-only reviewers (`04-spec-audit.md`, `05-security-audit.md`) inspect the diff without seeing the developer agent's excuses.
- **Authoritative CI:** Local evidence is labeled `LOCAL_INFORMATIVE`. Only `rtam verify --ci` in branch-protected CI produces `CI_AUTHORITATIVE` evidence — using the trusted `$BASE_SHA` config, never trusting PR-modified rules or local lane caches.

---

## 5. Doesn't this slow developers down?

- **Tiered risk classification:**
  - **Tier 0** (docs, tiny safe edits): skips heavy gates and security audit.
  - **Tier 1** (normal features/fixes): fast gates + standard full checks.
  - **Tier 2** (auth, payments, crypto, migrations, APIs, uploads, >400 LOC): full security, DAST, contracts, mutation, and blind dual audit.
- **Smart wave caching:** On local `rtam run full` retries, already-passed expensive lanes (including `dast`) are cached by `(tree_hash, config_digest, tier)`. If only a waiver or non-DAST gate failed, DAST does not re-run.
- **Incremental `verify_fast` preservation:** A `verify-full` failure with zero code edits keeps `verify_fast: GREEN`.
- **Live stderr progress:** Long gates emit timestamped per-lane status lines so nothing looks hung.
- **One command for non-AI workflows:** Humans can use `rtam scan`, `rtam review`, and `rtam verify --ci` with zero AI agent involved.

---

## 6. How are intentional breaking changes, dependency updates, and CI/config edits handled?

RTAM **never silently blocks legitimate work forever** — it pauses and creates a structured approval card (`problem`, `description`, `proposed_solution`, `risk`, `digest`):
- `rtam run approve --run-id <id> --approval-id <aid> --reason "<why>"` (interactive TTY required for human sign-off on `deps`, `breaking`, `pipeline`, `config`).
- Breaking SQL/OpenAPI waivers require `contracts.breaking_policy: "approve"` and are bound to the exact file/diff fingerprint — any further edit invalidates the waiver.
- Approved waivers are permanently recorded in `events.jsonl` and surfaced in `pr-evidence.md`.
- **SQLite table rebuilds** (`CREATE _new → INSERT → DROP old → RENAME`) are recognized automatically when paired with `contracts.sql_fixture_db` replay verification.

---

## 7. What does RTAM *not* guarantee? (Honest Limits)

Deterministic gates eliminate high-frequency mechanical defects: secrets, CVEs, license violations, common OWASP/CWE patterns, complexity/duplication regressions, breaking contracts, destructive SQL/IaC/Dockerfile flaws, weak tests (via mutation), and baseline DAST vulnerabilities.

They **do not** prove absence of:
- Business-logic or product-requirement flaws
- Subtle object-level authorization bugs (BOLA/IDOR)
- Distributed cross-service race conditions
- Production cloud/IAM misconfigurations outside the repo

RTAM dramatically raises the baseline quality floor and shrinks reviewer toil — **it complements, not replaces, human architectural judgment, strong integration tests, and production observability.**

---

## 8. Security, Privacy & Licensing

- **Zero RTAM telemetry leaves your machine.** All RTAM state lives locally in `~/.rtam/projects/<project_id>/`. *(Note: upstream vulnerability scanners such as `osv-scanner`, `govulncheck`, `pip-audit`, `npm audit`, and `nuclei` query their public advisory/update feeds when enabled.)*
- **No source code leaves your machine** (except whatever AI coding tool *you* choose to invoke).
- **MIT licensed.** RTAM ships its own MIT-licensed OpenGrep rules and OPA/Conftest policies; it does not vendor `semgrep-rules` or `opengrep-rules`.
- **SHA-256 verified installs/upgrades** and pinned role-split gate images (`rtam-gates-{core,dast,ui}`).
