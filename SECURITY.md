# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.8.x` | Yes |
| `< 1.8` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (including command injection, path traversal, manifest/state-machine bypasses, secret leakage in evidence/logs, or supply-chain issues in `rtam-gates`).

Report issues privately through **GitHub Security Advisories** on the repository (`Security` tab → `Report a vulnerability`), including:
- RTAM version (`rtam version`) and OS/architecture
- Container runtime (Docker/Podman) or host-tool mode
- Minimal reproduction steps and impact assessment

## Design Guarantees & Known Boundaries

- RTAM operates read-only against your repository working tree during `rtam run fast|full|audit|commit`, `rtam review`, and `rtam scan`; per-project state and reports live under `~/.rtam/projects/<project_id>/`.
- `rtam upgrade` verifies downloaded release binaries strictly against `checksums.txt` (SHA-256) before replacing the executable.
- `rtam-gates-{core,dast,ui}` role images verify every standalone binary download with SHA-256 checksums.
- Static analysis, OpenGrep rules, OPA policies, tests, mutation, and DAST reduce high-frequency defects but **cannot prove absence of business-logic, complex distributed-race, or authorization bugs**. Keep human PR review and runtime observability enabled for production services.

See [Architecture & Threat Model](docs/architecture.md) and [ADR-002](docs/adr/002-isolated-storage-and-state-machine-invariants.md) for details.
