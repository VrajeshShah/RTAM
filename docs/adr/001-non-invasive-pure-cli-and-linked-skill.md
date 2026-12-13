# ADR-001: Non-Invasive Read-Only Pure CLI & Linked Skill Architecture

* **Status:** Accepted
* **Project:** RTAM (`ऋतम् · R̥tam`)

## Context
Wrapping AI coding CLIs via vendor-specific flags, installing `.git/hooks/`, or mutating user harness configs (`~/.claude/`, `~/.gemini/antigravity/`) creates flag churn and operational intrusion.

## Decision
1. `rtam` is a strictly passive, read-only Go CLI invoked at stage boundaries (`start`, `check-architect`, `save-answers`, `approve-deps`, `verify-fast`, `verify-full`, `check-audit`, `verify-commit`).
2. `rtam` spawns zero LLM subprocesses, makes zero LLM API calls, writes zero files inside `.git/`, and leaves Git branching/committing to the developer or harness.
3. Portable AI instructions live in `templates/skills/rtam/SKILL.md` and `steps/01..05.md`, installed opt-in via `rtam init --with-skill --target <harness>`.
