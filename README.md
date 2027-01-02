# RTAM (`ऋतम् · R̥tam`)

> **Deterministic Governance for AI-Assisted Software.**  
> **AI generates and reviews freely. Deterministic gates, state machine, and manifests enforce.**

RTAM (`rtam`) is a vendor-agnostic, read-only AI SDLC governance CLI written in **Go** supporting **Go, Python, C# / .NET, Java, and TypeScript / JavaScript (Node.js & Bun)**.

## Installation

### One-Line Install (SHA-256 Verified)

**macOS / Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/VrajeshShah/RTAM/main/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/VrajeshShah/RTAM/main/install.ps1 | iex
```

<details>
<summary>Manual install & checksum verification</summary>

Download from [GitHub Releases](https://github.com/VrajeshShah/RTAM/releases) and verify against `checksums.txt`:

- **macOS:** `rtam_darwin_arm64` / `rtam_darwin_amd64` (`shasum -a 256 -c -`)
- **Linux:** `rtam_linux_amd64` / `rtam_linux_arm64` (`sha256sum -c -`)
- **Windows:** `rtam_windows_amd64.exe` (`Get-FileHash -Algorithm SHA256`)

Optional — pull the role-split scanner container images from GHCR:
```bash
docker pull ghcr.io/vrajeshshah/rtam-gates-core:latest
docker pull ghcr.io/vrajeshshah/rtam-gates-dast:latest
docker pull ghcr.io/vrajeshshah/rtam-gates-ui:latest   # only if ui.runtime_enabled: true
```
</details>

### Build From Source
```bash
make build   # outputs ./bin/rtam with version injected from git tag
```

## Quick Start

```bash
# One-time setup (choose stack(s), container vs host scanners, and install universal user-level AI skill)
rtam setup

# Pre-flight environment check & installed version
rtam run doctor
rtam version

# Initialize in a target repo (auto-detects http-api/grpc-api/cli; fails closed with NEEDS_SERVICE_PROFILE if unknown):
# - Default: local-only config under ~/.rtam/projects/<project_id>/config/rtam.yaml (zero files added to git)
rtam init --root /path/to/service
# - Team / CI mode: commit rtam.yaml inside the repository
rtam init --team --root /path/to/service
# - Override detected profile explicitly when needed:
rtam init --type cli --force --root /path/to/service

# Run deterministic Golden Eval benchmark
rtam run eval --cases evals/cases

# Upgrade RTAM binary (SHA-256 verified), auto-sync installed AI skills, and pull updated gate image
rtam upgrade

# Clean up everything (~/.rtam/, user-level RTAM skills, and cached rtam-gates images with --remove-image)
rtam uninstall --remove-image
```

## Command Overview (`rtam --help`)
**9 top-level commands** + one **`rtam run <step>`** namespace for AI agents & diagnostics:
- **Setup & maintenance:** `setup`, `init`, `upgrade`, `uninstall`, `version`
- **Daily checks (human / CI):** `scan` (whole repo, no diff; `--debt` for TODO/FIXME/HACK), `review` (PR diff + anti-downgrade check), `verify` (CI authoritative gate), `epic` (cross-repo milestone queue)
- **AI agent & diagnostics:** `rtam run <step>` (`start`, `architect`, `answers`, `confirm`, `approve`, `scope-add`, `resume`, `fast`, `full`, `audit`, `commit`, `context`, `probe-compare`, `retro`, `tune`, `telemetry`, `wiki`, `evidence`, `clean`, `doctor`, `bootstrap`, `capture-rule`, `eval`)

## Three Core Workflows

### 1. Build a New Feature End-to-End (With Your AI Coding Agent)
After `rtam setup` and `rtam init`, invoke the installed `rtam` skill in Claude, Antigravity, Copilot, or Codex. Under the hood, the agent orchestrates RTAM's durable, file-locked state machine stored outside the repo in `~/.rtam/projects/<project_id>/runs/<run_id>/`:

```bash
rtam run start --slug add-idempotency --keywords "payment,idempotency" --json
rtam run architect --run-id <id> --json          # validates impact-map.json (read-only)
rtam run answers --run-id <id> --file <path>     # only if NEEDS_CLARIFICATION
rtam run confirm --run-id <id>                   # Tier 1-2 intent confirmation (or --pre-approved on start)
rtam run fast --run-id <id> --json               # anti-cheat, gitleaks, lint, static, opengrep, unit, cov, jscpd, lizard, ui_static
rtam run approve --run-id <id> --approval-id <aid> --reason "..."  # only if NEEDS_APPROVAL / NEEDS_BREAKING_APPROVAL
rtam run full --run-id <id> --json               # QA ownership, SCA/licenses, contracts/OPA, mutation, integration, DAST
rtam run audit --run-id <id> --json              # validates blind spec + security audit verdicts
git add -- <verified_files> && git commit -m "feat: add idempotency"
rtam run commit --run-id <id> --json             # proves committed net diff == green_manifest; emits pr-evidence.md
```

Bounded retry caps prevent infinite loops (3 schema retries, 3 fast-gate attempts, 3 full-gate attempts in Round 0 / 1 local repair in Stage 5, max 1 QA retry per round, max 3 audit convergence rounds — then `ESCALATED`).

### 2. Review Someone Else's PR (Read-Only)
Check out the PR branch and run:

```bash
# Deterministic PR diff checks + review bundle in ~/.rtam/projects/<project_id>/reviews/
rtam review --base origin/main --head HEAD --full --output pr-review.md

# Optional: fold in read-only AI audit verdicts (spec-verdict.json + security-verdict.json)
rtam review --base origin/main --head HEAD --verdicts-dir /path/to/verdicts --output pr-review.md
```

### 3. Full Zero-Diff Scan of Any Repo (Read-Only)
Works with **no `rtam.yaml`**, **no git diff**, and auto-detects Go / Python / .NET / Java / TypeScript / JS (Node & Bun):

```bash
rtam scan --root /path/to/repo

# Stricter NASA-inspired 60 NLOC ceiling + include test_paths + JSON output
rtam scan --root /path/to/repo --strict-complexity --include-tests --json
```

Runs `gitleaks` (redacted), `opengrep` (MIT resilience, design-safety & concurrency rules), `osv-scanner` + `licenses.rego`, `jscpd`, `lizard` (skips `test_paths` by default), and stack `lint` / `static_analyze` / `native_sca` **in parallel** with deterministic output ordering.

## Legacy & Large Monorepos
- Place one `rtam.yaml` per service subdirectory (or use personal mode per service).
- Diff-scoped checks (`gitleaks`, `opengrep`, `diff_coverage`, `jscpd`, `osv-scanner`, contracts, mutation) only inspect changed files.
- `lizard` applies a **legacy non-regression rule**: already-oversized functions are only blocked if your edit makes them worse (renaming treats them as new).
- For pre-existing service-wide linter warnings, temporarily override `commands.lint` / `commands.static_analyze` (e.g., `golangci-lint run --new-from-rev=$BASE_SHA`).

## Stack Support & Prerequisites Matrix

`rtam-gates-{core,dast,ui}` split language-agnostic scanners across minimal role images (`core`: `gitleaks`, `opengrep`, `osv-scanner`, `oasdiff`, `buf`, `conftest`, `lizard`, `jscpd`; `dast`: `nuclei`, `zap`, `schemathesis`; `ui`: Playwright + `@axe-core/playwright`). Language SDKs and stack analyzers run on the host/CI:

| Stack | Lint & Format | Static Analysis | Native SCA | Unit / Coverage | Diff Mutation | Race / Concurrency | Host / Repo Requirements |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Go** | `golangci-lint` (`govet`, `staticcheck`, `unused`, `nolintlint`) + `gofmt` | Covered by `golangci-lint` (single pass; override via `commands.static_analyze`) | `govulncheck` | `go test -race -json -coverprofile` | `gremlins` | Native `-race` (needs `CGO_ENABLED=1` + C compiler) | `go`, `golangci-lint`, `govulncheck`, `gremlins` |
| **Python** | `ruff` + `vulture` | `mypy --strict` / `pyright` | `pip-audit` | `pytest` + `pytest-cov` | `mutmut` | OpenGrep `global` rule + parallel isolation tests | `ruff`, `vulture`, `mypy`/`pyright`, `pip-audit`, `pytest`, `mutmut` |
| **C# / .NET** | `dotnet format` | Roslyn analyzers (`TreatWarningsAsErrors`) | `dotnet list package --vulnerable` | `dotnet test` + XPlat Cobertura | `dotnet-stryker` | OpenGrep mutable `static` / `static readonly` collection rules + parallel tests | .NET SDK + `dotnet-stryker` (for mutation) |
| **Java** | Spotless, Checkstyle, PMD | SpotBugs | `osv-scanner` by default; OWASP Dependency-Check only when configured in build or `commands.native_sca` | Maven/Gradle + JaCoCo | Pitest | OpenGrep mutable `static` / `static final` collection rules + parallel tests | `./mvnw` or `./gradlew` with plugins configured in project build |
| **TypeScript / JS (Node & Bun)** | `biome` or `eslint` (if configured) | `tsc --noEmit` (+ `svelte-check` if Svelte) | `npm` / `pnpm` / `yarn` / `bun audit` | `vitest`, `jest`, or `bun test` (JUnit + Cobertura/LCOV) | StrykerJS (if configured) | OpenGrep TS/JS + Svelte `{@html}` / Vue `v-html` rules + parallel tests | `node`+`npm`/`pnpm`/`yarn`, or `bun` |

## Built-In OpenGrep Rules (MIT — 80 Rules) & OPA Policies
RTAM ships its own MIT-licensed rules (no `semgrep-rules` / `opengrep-rules` vendored):
- `resilience.yaml`: outbound HTTP timeouts (`http.Client`, `requests`, `axios`), swallowed errors/empty catches, C# sync-over-async.
- `sql-safety.yaml`: `SELECT *`, `UPDATE`/`DELETE` without `WHERE`, leading-wildcard `LIKE '%...'`, and `ORDER BY RAND()/RANDOM()` on `*.sql` files.
- `design-safety.yaml`: NASA-inspired control-flow & security rules (`goto`, `http.Client{...}` without `Timeout`, `http.ListenAndServe`, `template.HTML`, SQL concat/`fmt.Sprintf`/`%`/`.format`/`String.format`, Python `eval`/`exec`/`pickle`/`yaml.load`/`marshal`/`httpx` timeout/`jwt` `verify_signature=False`/`tempfile.mktemp`/`tarfile.extractall`/`httponly=False`, C# `BinaryFormatter`/`UseShellExecute`/weak crypto/`ExecuteSqlRaw` concat/`XmlUrlResolver`/`ValidateIssuerSigningKey=false`/`AllowAnyOrigin`/`Html.Raw`, Java `Runtime.exec`/`ObjectInputStream`/`ScriptEngine.eval`/empty `checkServerTrusted`/`setHostnameVerifier` true/weak crypto/XXE factories, TLS bypass, `subprocess(..., shell=True)`).
- `concurrency-safety.yaml`: mutable `static` / module-global shared state warnings (Java non-`final` `static` + mutable `static final` collections/`SimpleDateFormat`, C# non-`readonly` `static` + mutable `static readonly` collections, Python `global`).
- `typescript-safety.yaml`: `eval`/`new Function`, `child_process` `exec`/`execSync`, `spawn`/`execFile` `shell: true`, SQL template-literal interpolation, `innerHTML`/`outerHTML`/`document.write`/`dangerouslySetInnerHTML`/`insertAdjacentHTML`, Svelte `{@html ...}`, Vue `v-html`, MD5/SHA-1 weak crypto, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED = "0"`, `postMessage(..., "*")`, `httpOnly: false`, JWT `"none"` alg, and CORS `"*"` + `credentials: true`.
- `ui-safety.yaml`: inline styles, missing `img` `alt`, clickable `<div>`/`<span>` without keyboard/role handlers, and arbitrary UI styling drift on frontend files.
- **OPA/Conftest Policies** ([policies/](policies/)):
  - `k8s_terraform.rego`: K8s workload hardening (`resources.limits.memory`, no `privileged`, `runAsNonRoot`) **and** Terraform HCL2 checks (public SSH/RDP SGs, public S3 ACLs, public/unencrypted RDS).
  - `dockerfile.rego`: blocks `:latest` tags, unverified `curl`/`wget | sh`, and embedded secret `ENV` keys.
  - `sql_migrations.rego`: blocks `DROP TABLE/COLUMN`, `TRUNCATE TABLE`, `ALTER COLUMN TYPE`, and `DELETE FROM` without `WHERE` across all dialects, and blocks non-`CONCURRENTLY` `CREATE INDEX` on PostgreSQL (auto-detecting PostgreSQL, SQLite 3 / D1, and MySQL/MariaDB).
  - `licenses.rego`: CycloneDX SBOM license allow/deny policy (boundary-aware regex so `LGPL-*` is not misclassified as `GPL-*`).

### What RTAM Automates vs. What Still Needs Human Review
Deterministic gates eliminate high-frequency mechanical defects (secrets, CVEs, license violations, common OWASP/CWE patterns, complexity regressions, copy-paste duplication, contract breaks, destructive SQL/IaC/Dockerfile flaws, weak tests via mutation, and basic DAST issues). They **do not** prove absence of domain/business-logic bugs, subtle object-level authorization flaws, cross-service distributed race conditions, or production config/IAM mistakes — keep human PR review, strong integration tests, and runtime observability active.

## Documentation
* [FAQ (Executive, Director & Engineering Guide)](docs/faq.md)
* [Full Requirements & Architecture Specification](requirements.md)
* [Architecture & Threat Model](docs/architecture.md)
* [Security Policy](SECURITY.md)
* [Changelog](CHANGELOG.md)
* [Operator Runbook](docs/operator-runbook.md)
* [Incident-to-Rule Flywheel SOP](docs/incident-to-rule-sop.md)
* [Third-Party Licenses & Notices](THIRD_PARTY_NOTICES.md)
* [ADR-001: Non-Invasive Pure CLI & Linked Skill](docs/adr/001-non-invasive-pure-cli-and-linked-skill.md)
* [ADR-002: Isolated `~/.rtam/` Storage & Canonical Manifests](docs/adr/002-isolated-storage-and-state-machine-invariants.md)
