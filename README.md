# RTAM (`ऋतम् · R̥tam`)

> **Deterministic Governance for AI-Assisted Software.**  
> **AI generates and reviews freely. Deterministic gates, state machine, and manifests enforce.**

RTAM (`rtam`) is a vendor-agnostic, read-only AI SDLC governance CLI written in **Go** supporting **Go, Python, C# / .NET, and Java**.

## Installation

### Download Prebuilt Release Binary
Grab the latest release binary from [GitHub Releases](https://github.com/VrajeshShah/RTAM/releases) and verify its SHA-256 checksum against `checksums.txt`:

**macOS (Apple Silicon / Intel):**
```bash
ARCH=$(uname -m); [ "$ARCH" = "x86_64" ] && BIN="rtam_darwin_amd64" || BIN="rtam_darwin_arm64"
curl -fsSLO "https://github.com/VrajeshShah/RTAM/releases/latest/download/${BIN}"
curl -fsSLO "https://github.com/VrajeshShah/RTAM/releases/latest/download/checksums.txt"
grep "  ${BIN}\$" checksums.txt | shasum -a 256 -c -
sudo install -m 0755 "${BIN}" /usr/local/bin/rtam
```

**Linux (x86_64 / ARM64):**
```bash
ARCH=$(uname -m); [ "$ARCH" = "aarch64" ] && BIN="rtam_linux_arm64" || BIN="rtam_linux_amd64"
curl -fsSLO "https://github.com/VrajeshShah/RTAM/releases/latest/download/${BIN}"
curl -fsSLO "https://github.com/VrajeshShah/RTAM/releases/latest/download/checksums.txt"
grep "  ${BIN}\$" checksums.txt | sha256sum -c -
sudo install -m 0755 "${BIN}" /usr/local/bin/rtam
```

**Windows (PowerShell, x86_64):**
```powershell
Invoke-WebRequest -Uri "https://github.com/VrajeshShah/RTAM/releases/latest/download/rtam_windows_amd64.exe" -OutFile "rtam.exe"
Invoke-WebRequest -Uri "https://github.com/VrajeshShah/RTAM/releases/latest/download/checksums.txt" -OutFile "checksums.txt"
$expected = (Select-String -Path checksums.txt -Pattern "rtam_windows_amd64\.exe$").Line.Split(" ", [System.StringSplitOptions]::RemoveEmptyEntries)[0]
$actual = (Get-FileHash rtam.exe -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected.ToLower()) { throw "SHA-256 mismatch!" }
New-Item -ItemType Directory -Force -Path "$env:LOCALAPPDATA\rtam\bin" | Out-Null
Move-Item -Force rtam.exe "$env:LOCALAPPDATA\rtam\bin\rtam.exe"
# Add $env:LOCALAPPDATA\rtam\bin to your User PATH, then open a new terminal
```

**Optional — pull the multi-arch scanner container image from GHCR:**
```bash
docker pull ghcr.io/vrajeshshah/rtam-gates:latest
```

### Build From Source
```bash
make build   # outputs ./bin/rtam with version injected from git tag
```

## Quick Start

```bash
# One-time setup (choose stack(s), container vs host scanners, and install universal user-level AI skill)
rtam setup

# Pre-flight environment check & installed version
rtam doctor
rtam version

# Initialize in a target repo (auto-detects http-api/grpc-api/cli; fails closed with NEEDS_SERVICE_PROFILE if unknown):
# - Default: local-only config under ~/.rtam/configs/<repo_id>/rtam.yaml (zero files added to git)
rtam init --root /path/to/service
# - Team / CI mode: commit rtam.yaml inside the repository
rtam init --team --root /path/to/service
# - Override detected profile explicitly when needed:
rtam init --type cli --force --root /path/to/service

# Run deterministic Golden Eval benchmark
rtam eval --cases evals/cases

# Upgrade RTAM binary (SHA-256 verified), auto-sync installed AI skills, and pull updated gate image
rtam upgrade

# Clean up everything (~/.rtam/, user-level RTAM skills, and cached rtam-gates images with --remove-image)
rtam uninstall --remove-image
```

## Command Overview (`rtam --help`)
- **Humans run daily:** `setup`, `init`, `doctor`, `scan` (whole repo, no diff), `review` (PR diff + anti-downgrade check), `upgrade`, `uninstall`, `version`.
- **CI runs:** `verify --ci`.
- **AI agents orchestrate:** `start`, `check-architect`, `save-answers`, `approve-deps`, `verify-fast`, `verify-full`, `check-audit`, `verify-commit`, `evidence export`, `clean`, `bootstrap`.

## Three Core Workflows

### 1. Build a New Feature End-to-End (With Your AI Coding Agent)
After `rtam setup` and `rtam init`, invoke the installed `rtam` skill in Claude, Antigravity, Copilot, or Codex. Under the hood, the agent orchestrates RTAM's durable, file-locked state machine stored outside the repo in `~/.rtam/runs/<repo_id>/<run_id>/`:

```bash
rtam start --slug add-idempotency --keywords "payment,idempotency" --json
rtam check-architect --run-id <id> --json        # validates impact-map.json (read-only)
rtam save-answers --run-id <id> --file <path>    # only if NEEDS_CLARIFICATION
rtam verify-fast --run-id <id> --json            # anti-cheat, gitleaks, lint, static, opengrep, unit, cov, jscpd, lizard
rtam approve-deps --run-id <id>                  # only if NEEDS_DEPENDENCY_APPROVAL (lockfile changed)
rtam verify-full --run-id <id> --json            # QA ownership, SCA/licenses, contracts/OPA, mutation, integration, DAST
rtam check-audit --run-id <id> --json            # validates blind spec + security audit verdicts
git add -- <verified_files> && git commit -m "feat: add idempotency"
rtam verify-commit --run-id <id> --json          # proves committed net diff == green_manifest; emits pr-evidence.md
```

Bounded retry caps prevent infinite loops (3 schema retries, 3 fast-gate attempts, 3 full-gate attempts in Round 0 / 1 local repair in Stage 5, max 1 QA retry per round, max 3 audit convergence rounds — then `ESCALATED`).

### 2. Review Someone Else's PR (Read-Only)
Check out the PR branch and run:

```bash
# Deterministic PR diff checks + review bundle in ~/.rtam/reviews/
rtam review --base origin/main --head HEAD --full --output pr-review.md

# Optional: fold in read-only AI audit verdicts (spec-verdict.json + security-verdict.json)
rtam review --base origin/main --head HEAD --verdicts-dir /path/to/verdicts --output pr-review.md
```

### 3. Full Zero-Diff Scan of Any Repo (Read-Only)
Works with **no `rtam.yaml`**, **no git diff**, and auto-detects Go / Python / .NET / Java:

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

`rtam-gates` bundles language-agnostic scanners (`gitleaks`, `opengrep`, `osv-scanner`, `oasdiff`, `buf`, `conftest`, `nuclei`, `zap`, `lizard`, `schemathesis`, `jscpd`). Language SDKs and stack analyzers run on the host/CI:

| Stack | Lint & Format | Static Analysis | Native SCA | Unit / Coverage | Diff Mutation | Race / Concurrency | Host / Repo Requirements |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Go** | `golangci-lint` (`govet`, `staticcheck`, `unused`, `nolintlint`) + `gofmt` | Covered by `golangci-lint` (single pass; override via `commands.static_analyze`) | `govulncheck` | `go test -race -json -coverprofile` | `gremlins` | Native `-race` (needs `CGO_ENABLED=1` + C compiler) | `go`, `golangci-lint`, `govulncheck`, `gremlins` |
| **Python** | `ruff` + `vulture` | `mypy --strict` / `pyright` | `pip-audit` | `pytest` + `pytest-cov` | `mutmut` | OpenGrep `global` rule + parallel isolation tests | `ruff`, `vulture`, `mypy`/`pyright`, `pip-audit`, `pytest`, `mutmut` |
| **C# / .NET** | `dotnet format` | Roslyn analyzers (`TreatWarningsAsErrors`) | `dotnet list package --vulnerable` | `dotnet test` + XPlat Cobertura | `dotnet-stryker` | OpenGrep mutable `static` / `static readonly` collection rules + parallel tests | .NET SDK + `dotnet-stryker` (for mutation) |
| **Java** | Spotless, Checkstyle, PMD | SpotBugs | `osv-scanner` by default; OWASP Dependency-Check only when configured in build or `commands.native_sca` | Maven/Gradle + JaCoCo | Pitest | OpenGrep mutable `static` / `static final` collection rules + parallel tests | `./mvnw` or `./gradlew` with plugins configured in project build |

## Built-In OpenGrep Rules (MIT) & OPA Policies
RTAM ships its own MIT-licensed rules (no `semgrep-rules` / `opengrep-rules` vendored):
- `resilience.yaml`: outbound HTTP timeouts, swallowed errors/empty catches, C# sync-over-async, unbounded `SELECT *`.
- `design-safety.yaml`: NASA-inspired control-flow/safety rules (`goto`, Python `eval`/`exec`/`pickle.load*`, C# `BinaryFormatter`, Java `Runtime.getRuntime().exec`, `http.Client{}` without `Timeout`), SQL injection (Python/Go/Java/C#), TLS verification bypass (Go/Python/C#), `subprocess(..., shell=True)`, weak hashes (`md5`/`sha1`), and XML/XXE factories.
- `concurrency-safety.yaml`: mutable `static` / module-global shared state warnings (Java non-`final` `static` + mutable `static final` collections/`SimpleDateFormat`, C# non-`readonly` `static` + mutable `static readonly` collections, Python `global`).
- **OPA/Conftest Policies** ([policies/](policies/)):
  - `k8s_terraform.rego`: K8s workload hardening (`resources.limits.memory`, no `privileged`, `runAsNonRoot`) **and** Terraform HCL2 checks (public SSH/RDP SGs, public S3 ACLs, public/unencrypted RDS).
  - `dockerfile.rego`: blocks `:latest` tags, unverified `curl`/`wget | sh`, and embedded secret `ENV` keys.
  - `sql_migrations.rego`: blocks `DROP TABLE/COLUMN`, `TRUNCATE TABLE`, non-`CONCURRENTLY` `CREATE INDEX`, `ALTER COLUMN TYPE`, and `DELETE FROM` without `WHERE`.
  - `licenses.rego`: CycloneDX SBOM license allow/deny policy (boundary-aware regex so `LGPL-*` is not misclassified as `GPL-*`).

### What RTAM Automates vs. What Still Needs Human Review
Deterministic gates eliminate high-frequency mechanical defects (secrets, CVEs, license violations, common OWASP/CWE patterns, complexity regressions, copy-paste duplication, contract breaks, destructive SQL/IaC/Dockerfile flaws, weak tests via mutation, and basic DAST issues). They **do not** prove absence of domain/business-logic bugs, subtle object-level authorization flaws, cross-service distributed race conditions, or production config/IAM mistakes — keep human PR review, strong integration tests, and runtime observability active.

## Documentation
* [Full Requirements & Architecture Specification](requirements.md)
* [Architecture & Threat Model](docs/architecture.md)
* [Security Policy](SECURITY.md)
* [Changelog](CHANGELOG.md)
* [Operator Runbook](docs/operator-runbook.md)
* [Incident-to-Rule Flywheel SOP](docs/incident-to-rule-sop.md)
* [Third-Party Licenses & Notices](THIRD_PARTY_NOTICES.md)
* [ADR-001: Non-Invasive Pure CLI & Linked Skill](docs/adr/001-non-invasive-pure-cli-and-linked-skill.md)
* [ADR-002: Isolated `~/.rtam/` Storage & Canonical Manifests](docs/adr/002-isolated-storage-and-state-machine-invariants.md)
