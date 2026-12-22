# Changelog

All notable changes to RTAM are documented in this file.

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
- **Governance & Adoption Docs:** [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), and an explicit per-stack prerequisite + automated-vs-human bug-coverage matrix in [README.md](README.md).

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
