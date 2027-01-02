# RTAM Operator Runbook

## Prerequisites & Diagnostics
1. Run `rtam run doctor --json` in a service repository to verify `git`, container runtime (`podman` preferred, `docker` fallback), pinned `gate_images.{core,dast,ui}` (versioned tag like `:2.0.0` or optional `@sha256:` digest required in `--ci`; `:latest` and untagged refs rejected), per-tool resolution (`[HOST]` vs `[CONTAINER]`), stale labeled containers, config resolution/shadow warnings, legacy `~/.rtam/` directory cleanup warnings, and language SDKs.
2. Optional native speedup: `rtam run bootstrap --manifest <pinned-manifest.json>` caches SHA-256-verified binaries under `~/.rtam/cache/tools/`.

## Building the Pinned Role Images
```bash
docker build -f containers/gate-runner/Containerfile.core -t ghcr.io/vrajeshshah/rtam-gates-core:2.0.0 containers/gate-runner
docker build -f containers/gate-runner/Containerfile.dast -t ghcr.io/vrajeshshah/rtam-gates-dast:2.0.0 containers/gate-runner
docker build -f containers/gate-runner/Containerfile.ui   -t ghcr.io/vrajeshshah/rtam-gates-ui:2.0.0   containers/gate-runner
```
Reference the versioned tags (e.g., `:2.0.0`) in `rtam.yaml` (`gate_images.{core,dast,ui}`) and `templates/ci/github-actions.yaml` (optional `@sha256:` digests are also supported).

## Break-Glass SLA (P0 Hotfixes)
1. Engineers commit normally with Git trailers:
   ```text
   Rtam-Break-Glass: INC-4821
   Rtam-Break-Glass-Reason: Mitigate checkout outage; backfill tests within 48h
   ```
2. CI runs `rtam verify --ci`, hard-enforces `gitleaks`, verifies trailers + org CODEOWNER approval, marks `break_glass: true` in `rtam-evidence.json`, and notifies the org audit webhook.
3. Follow up with a full governed PR within 48 hours.

## Cleanup
Run `rtam run clean --run-id <id>` or `rtam run clean --all` to remove completed `~/.rtam/projects/<project_id>/runs/<run_id>/` directories. Active runs holding `run.lock` are protected from deletion.
