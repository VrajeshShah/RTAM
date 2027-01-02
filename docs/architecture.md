# RTAM Architecture & 3-Tier Threat Model

## Overview

RTAM (`rtam`) is a passive, strictly read-only deterministic governance CLI written in Go. It enforces engineering invariants across **Go, Python, C# / .NET, Java, and TypeScript / JavaScript (Node.js & Bun)** without writing inside `.git/`, mutating repository working trees during runs, or wrapping AI harnesses.

## 5-Plane Architecture

1. **Plane 1 — Upstream & Spec:** Cross-repo `contracts-index.json`, `impact-map.schema.json`, N-1 deploy invariants, and `Given/When/Then` behavioral acceptance criteria (`01-architect.md`).
2. **Plane 2 — Golden-Path Inner Loop:** Isolated `~/.rtam/` ledger + canonical SHA-256 source manifests ($M_{\text{start}} = M_{\text{before},i} = M_{\text{after},i} = M_{\text{audit}} = M_{\text{commit}}$), diff coverage, `jscpd`, `lizard -ENS`, dead code, and polyglot stack plugins.
3. **Plane 3 — Policy & CI Parity:** OPA/Conftest policies (`sql_migrations.rego`, `k8s_terraform.rego`, `dockerfile.rego`, `licenses.rego`, plus `policies/incident-rules/*.rego`), `arch_fitness`, direction-aware async event schema compatibility, and authoritative branch-protected CI (`rtam verify --ci`).
4. **Plane 4 — Delivery & Feedback:** N-1 expand-contract migration safety, `pr-evidence.md` / `evidence.json`, and `rtam run capture-rule` postmortem flywheel.
5. **Plane 5 — Governance & Economics:** `rtam run eval` recall/false-positive benchmark, CI-verified `Rtam-Break-Glass` trailers, unified Risk-Axis Planner (`internal/engine/planner.go`) with audited local `--skip-lane` / `--require-lane` autonomy, cue-indexed `wiki`, durable `epic` queue, and `~/.rtam/projects/<project_id>/telemetry/{telemetry.jsonl,steps.jsonl}`.

## 3-Tier Threat Model

1. **Accidental Corruption & Agent Shortcuts (Best-Effort Local Trust):** `flock` locking, hash-chained `events.jsonl` with truncated-tail recovery, `allowed_paths`/`protected_paths`, `IGNORED_SOURCE_FILE`, `SYMLINK_ESCAPE_DETECTED`, and canonical source manifests.
2. **Host-Command Trust Boundary:** Custom `commands.*` and host `auth_seed_cmd` run with developer privileges; `rtam run doctor` labels `[HOST]` vs `[CONTAINER]` and `distill.go` scrubs tokens/cookies.
3. **Authoritative CI & Branch Protection:** `rtam verify --ci` inside a required/reusable protected workflow independently verifies the pushed commit using a pinned RTAM binary and trusted `$BASE_SHA` policy.
