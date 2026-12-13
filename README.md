# RTAM (`ऋतम् · R̥tam`)

> **Deterministic Governance for AI-Generated Software.**  
> **Generate freely. Enforce rigorously.**

RTAM (`rtam`) is a vendor-agnostic, read-only AI SDLC governance CLI written in **Go** supporting **Go, Python, C# / .NET, and Java**.

## Quick Start

```bash
# Build
make build

# Initialize in a target service repository (with portable linked skill)
./bin/rtam init --with-skill --target all --root /path/to/service

# Run pre-flight diagnostics
./bin/rtam doctor --root /path/to/service

# Run deterministic Golden Eval benchmark
./bin/rtam eval --cases evals/cases
```

## Documentation
* [Full Requirements & Architecture Specification](requirements.md)
* [Architecture & Threat Model](docs/architecture.md)
* [Operator Runbook](docs/operator-runbook.md)
* [Incident-to-Rule Flywheel SOP](docs/incident-to-rule-sop.md)
* [ADR-001: Non-Invasive Pure CLI & Linked Skill](docs/adr/001-non-invasive-pure-cli-and-linked-skill.md)
* [ADR-002: Isolated `~/.rtam/` Storage & Canonical Manifests](docs/adr/002-isolated-storage-and-state-machine-invariants.md)
