# Incident-to-Rule Flywheel SOP

Turn every SEV-1/SEV-2 postmortem or recurring PR review rejection into a permanent deterministic gate so the same defect cannot recur.

## Procedure

1. From inside the `rtam` platform repository (or passing `--platform-root <path>`):
   ```bash
   rtam run capture-rule --id <rule-slug> --type <opengrep|rego> --incident <INCIDENT-ID>
   ```
2. Edit the generated rule:
   * `containers/gate-runner/rules/opengrep/<rule-slug>.yaml` (for code/resilience patterns), or
   * `policies/incident-rules/<rule-slug>.rego` and `<rule-slug>_test.rego` (for SQL/K8s/license/infra policies).
3. Populate the paired regression fixture under `evals/cases/incident-<rule-slug>/` (`base/`, `after/`, `case.yaml`).
4. Verify with:
   ```bash
   rtam run eval --cases evals/cases
   go test -race ./...
   ```
5. Rebuild and promote the pinned `rtam-gates-{core,dast,ui}@sha256:...` digests.
