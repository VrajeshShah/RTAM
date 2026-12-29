# Third-Party Notices

RTAM (`github.com/rtam-dev/rtam`) itself—including all Go source code, schemas, templates, RTAM-authored OpenGrep rules (`containers/gate-runner/rules/opengrep/`), and RTAM-authored OPA Rego policies (`policies/*.rego`)—is licensed under the [MIT License](LICENSE).

RTAM does **not** vendor or redistribute `semgrep/semgrep-rules` (Semgrep Rules License v1.0) or `opengrep/opengrep-rules` (source-available/Commons Clause terms). Users wishing to apply third-party rule packs must supply or fetch them directly into their own environment under those upstream terms.

## Go Module Dependencies (`go.mod`)

| Module | License |
| :--- | :--- |
| `github.com/santhosh-tekuri/jsonschema/v6` | Apache-2.0 |
| `golang.org/x/sys` | BSD-3-Clause |
| `golang.org/x/text` | BSD-3-Clause |
| `gopkg.in/yaml.v3` | MIT / Apache-2.0 |

## External Gate-Runner Tools (`containers/gate-runner/Containerfile.{core,dast,ui}`)

When building or distributing the optional `rtam-gates-{core,dast,ui}` container images, the images download and package the following upstream open-source tools as standalone CLI executables:

| Tool | Upstream Repository / Image | License |
| :--- | :--- | :--- |
| OWASP ZAP (`zaproxy`) | `ghcr.io/zaproxy/zaproxy` | Apache-2.0 |
| OSV-Scanner | `github.com/google/osv-scanner` | Apache-2.0 |
| oasdiff | `github.com/oasdiff/oasdiff` | Apache-2.0 |
| Buf | `github.com/bufbuild/buf` | Apache-2.0 |
| Conftest | `github.com/open-policy-agent/conftest` | Apache-2.0 |
| Gitleaks | `github.com/gitleaks/gitleaks` | MIT |
| Nuclei | `github.com/projectdiscovery/nuclei` | MIT |
| Schemathesis | `github.com/schemathesis/schemathesis` | MIT |
| Lizard | `github.com/terryyin/lizard` | MIT |
| jscpd | `github.com/kucherenko/jscpd` | MIT |
| OpenGrep (CLI engine) | `github.com/opengrep/opengrep` | LGPL-2.1 |
| Playwright (`playwright`) | `github.com/microsoft/playwright` | Apache-2.0 |
| Axe-Core (`@axe-core/playwright`, `axe-core`) | `github.com/dequelabs/axe-core-npm` | MPL-2.0 |

## Host Stack Tools (Invoked as External CLIs, Not Bundled)

Depending on the repository's `stack`, RTAM invokes standard upstream ecosystem tools installed on the host/CI runner (never linked or redistributed by RTAM). Notable licenses include: `golangci-lint` (GPL-3.0), `checkstyle` (LGPL-2.1), `spotbugs` (LGPL-2.1), `mutmut` (BSD-3-Clause), `staticcheck` / `govulncheck` / `ruff` / `mypy` / `pyright` / `pytest` / `vulture` / `gremlins` / `stryker` / `spotless` / `jacoco` / `pitest` / `dependency-check` (MIT / Apache-2.0 / BSD).
