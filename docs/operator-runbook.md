# RTAM Operator Runbook

## Prerequisites & Diagnostics
1. Run `rtam doctor --json` in a service repository to verify `git`, container runtime (`podman` preferred, `docker` fallback), pinned `gate_image` (`@sha256:` required in `--ci`), per-tool resolution (`[HOST]` vs `[CONTAINER]`), stale labeled containers, and language SDKs.
2. Optional native speedup: `rtam bootstrap --manifest <pinned-manifest.json>` caches SHA-256-verified binaries under `~/.rtam/cache/tools/`.

## Building the Pinned Gate Image
```bash
docker build -f containers/gate-runner/Containerfile -t ghcr.io/vrajeshshah/rtam-gates:1.3.2 containers/gate-runner
```
Pin the resulting `@sha256:...` digest into `rtam.yaml` (`gate_image`) and `templates/ci/github-actions.yaml`.

## Break-Glass SLA (P0 Hotfixes)
1. Engineers commit normally with Git trailers:
   ```text
   Rtam-Break-Glass: INC-4821
   Rtam-Break-Glass-Reason: Mitigate checkout outage; backfill tests within 48h
   ```
2. CI runs `rtam verify --ci`, hard-enforces `gitleaks`, verifies trailers + org CODEOWNER approval, marks `break_glass: true` in `rtam-evidence.json`, and notifies the org audit webhook.
3. Follow up with a full governed PR within 48 hours.

## Cleanup
Run `rtam clean --run-id <id>` or `rtam clean --all` to remove completed `~/.rtam/runs/<repo_id>/<run_id>/` directories. Active runs holding `run.lock` are protected from deletion.
