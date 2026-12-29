# ADR-001: Non-Invasive Read-Only Pure CLI & Linked Skill Architecture

* **Status:** Accepted
* **Project:** RTAM (`ऋतम् · R̥tam`)

## Context
Wrapping AI coding CLIs via vendor-specific flags, installing `.git/hooks/`, or mutating user harness configs (`~/.claude/`, `~/.gemini/antigravity/`) creates flag churn and operational intrusion.

## Decision
1. `rtam` is a strictly passive, read-only Go CLI invoked at stage boundaries (`rtam run start|architect|answers|confirm|approve|scope-add|resume|fast|full|audit|commit`).
2. `rtam` spawns zero LLM subprocesses, makes zero LLM API calls, writes zero files inside `.git/`, and leaves Git branching/committing to the developer or harness.
3. Portable AI instructions live in `templates/skills/rtam/SKILL.md` and `steps/00..05.md`, installed once at user level via `rtam setup` and auto-synced on `rtam upgrade`.
