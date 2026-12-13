# RTAM (`ऋतम् · R̥tam`)

> **Deterministic Governance for AI-Generated Software.**  
> **Generate freely. Enforce rigorously.**

RTAM (`rtam`) is a vendor-agnostic, read-only AI SDLC governance CLI written in **Go** supporting **Go, Python, C# / .NET, and Java**.

## Installation

### Download Prebuilt Release Binary
Grab the latest release binary from [GitHub Releases](https://github.com/VrajeshShah/RTAM/releases) (and verify with `checksums.txt`):

```bash
# macOS (Apple Silicon) example with SHA-256 verification
curl -fsSLO "https://github.com/VrajeshShah/RTAM/releases/latest/download/rtam_darwin_arm64"
curl -fsSLO "https://github.com/VrajeshShah/RTAM/releases/latest/download/checksums.txt"
grep "rtam_darwin_arm64" checksums.txt | shasum -a 256 -c -
install -m 0755 rtam_darwin_arm64 /usr/local/bin/rtam

# Optional: pull multi-arch scanner container image from GHCR
docker pull ghcr.io/vrajeshshah/rtam-gates:latest
```

### Build From Source
```bash
make build
```

## Quick Start

```bash
# One-time setup (choose stack(s), container vs host scanners, and install universal user-level AI skill)
rtam setup

# Pre-flight environment check
./bin/rtam doctor

# Initialize in a target repo:
# - Default: personal zero-footprint config under ~/.rtam/configs/<repo_id>/rtam.yaml (zero files in git)
./bin/rtam init --root /path/to/service
# - Team / CI mode: commit rtam.yaml inside the repository
./bin/rtam init --team --root /path/to/service

# Run deterministic Golden Eval benchmark
./bin/rtam eval --cases evals/cases

# Clean up everything (~/.rtam/, user-level RTAM skills, stale containers)
./bin/rtam uninstall
```

## Documentation
* [Full Requirements & Architecture Specification](requirements.md)
* [Architecture & Threat Model](docs/architecture.md)
* [Operator Runbook](docs/operator-runbook.md)
* [Incident-to-Rule Flywheel SOP](docs/incident-to-rule-sop.md)
* [ADR-001: Non-Invasive Pure CLI & Linked Skill](docs/adr/001-non-invasive-pure-cli-and-linked-skill.md)
* [ADR-002: Isolated `~/.rtam/` Storage & Canonical Manifests](docs/adr/002-isolated-storage-and-state-machine-invariants.md)
