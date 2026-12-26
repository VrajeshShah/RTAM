package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/templates"
)

// UIRuntimeReq configures optional Playwright + axe-core verification against a live container.
type UIRuntimeReq struct {
	RunID       string
	RunDir      string
	NetName     string
	Env         *ContainerEnv
	Config      *config.RepoConfig
	HasUI       bool
	HasUIInDiff bool
	BaseURL     string
}

// UIRuntimeReport matches the JSON emitted by templates/ui-audit.mjs.
type UIRuntimeReport struct {
	BaseURL        string   `json:"base_url"`
	ConsoleErrors  []string `json:"console_errors"`
	PageErrors     []string `json:"page_errors"`
	FailedRequests []string `json:"failed_requests"`
	Overflows      []string `json:"overflows"`
	AxeViolations  []string `json:"axe_violations"`
	Screenshots    []string `json:"screenshots"`
}

// UIRuntimeOutcome captures normalized runtime UI audit status and findings.
type UIRuntimeOutcome struct {
	Status      string   `json:"status"` // PASS | FAIL | SKIPPED | NOT_APPLICABLE
	Findings    []string `json:"findings,omitempty"`
	Screenshots []string `json:"screenshots,omitempty"`
	Reason      string   `json:"reason,omitempty"`
}

// ParseUIRuntimeReport converts ui-audit.mjs JSON output into findings and status.
func ParseUIRuntimeReport(raw []byte) (UIRuntimeOutcome, error) {
	var rep UIRuntimeReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return UIRuntimeOutcome{Status: "FAIL"}, fmt.Errorf("UI_RUNTIME_PARSE_ERROR: %w", err)
	}
	var findings []string
	findings = append(findings, rep.ConsoleErrors...)
	findings = append(findings, rep.PageErrors...)
	findings = append(findings, rep.FailedRequests...)
	findings = append(findings, rep.Overflows...)
	findings = append(findings, rep.AxeViolations...)
	if len(findings) > 0 {
		return UIRuntimeOutcome{
			Status:      "FAIL",
			Findings:    findings,
			Screenshots: rep.Screenshots,
			Reason:      fmt.Sprintf("%d UI runtime violation(s) found", len(findings)),
		}, fmt.Errorf("UI_RUNTIME_AUDIT_FAILED: %s", strings.Join(findings, "; "))
	}
	return UIRuntimeOutcome{Status: "PASS", Screenshots: rep.Screenshots}, nil
}

// RunUIRuntimeAudit runs templates/ui-audit.mjs inside the optional ui.runner_image sharing the DAST network.
func RunUIRuntimeAudit(ctx context.Context, req UIRuntimeReq) (UIRuntimeOutcome, error) {
	if !req.HasUI {
		return UIRuntimeOutcome{Status: "NOT_APPLICABLE", Reason: "repository has no UI surface"}, nil
	}
	if !req.HasUIInDiff {
		return UIRuntimeOutcome{Status: "SKIPPED", Reason: "no UI files changed in diff"}, nil
	}
	if req.Config == nil || !req.Config.UI.RuntimeEnabled {
		return UIRuntimeOutcome{Status: "SKIPPED", Reason: "ui.runtime_enabled is false"}, nil
	}
	runnerImg := strings.TrimSpace(req.Config.UI.RunnerImage)
	if runnerImg == "" {
		return UIRuntimeOutcome{Status: "SKIPPED", Reason: "ui.runner_image not configured"}, nil
	}
	baseURL := resolveUIBaseURL(req)
	if baseURL == "" {
		return UIRuntimeOutcome{Status: "SKIPPED", Reason: "no ui.base_url or dast.health_url configured"}, nil
	}
	if req.Env == nil {
		return UIRuntimeOutcome{Status: "SKIPPED", Reason: "container runtime unavailable"}, nil
	}
	return execUIRuntimeContainer(ctx, req, runnerImg, baseURL)
}

func resolveUIBaseURL(req UIRuntimeReq) string {
	if req.BaseURL != "" {
		return req.BaseURL
	}
	if req.Config.UI.BaseURL != "" {
		return req.Config.UI.BaseURL
	}
	return extractBaseURL(req.Config.DAST.HealthURL)
}

func execUIRuntimeContainer(ctx context.Context, req UIRuntimeReq, runnerImg, baseURL string) (UIRuntimeOutcome, error) {
	scriptBytes, err := templates.FS.ReadFile("ui-audit.mjs")
	if err != nil {
		return UIRuntimeOutcome{Status: "FAIL"}, err
	}
	tmpScriptDir, err := os.MkdirTemp(req.RunDir, "rtam-ui-script-*")
	if err != nil {
		return UIRuntimeOutcome{Status: "FAIL"}, err
	}
	defer func() { _ = os.RemoveAll(tmpScriptDir) }()
	scriptPath := filepath.Join(tmpScriptDir, "ui-audit.mjs")
	if err := os.WriteFile(scriptPath, scriptBytes, 0o600); err != nil {
		return UIRuntimeOutcome{Status: "FAIL"}, err
	}
	evidenceDir := filepath.Join(req.RunDir, "ui-evidence")
	if err := os.MkdirAll(evidenceDir, 0o700); err != nil {
		return UIRuntimeOutcome{Status: "FAIL"}, err
	}
	viewports := strings.Join(req.Config.UI.Viewports, ",")
	if viewports == "" {
		viewports = "375x812,768x1024,1440x900"
	}
	args := []string{
		"run", "--rm", "--network", req.NetName, "--label", "rtam-run-id=" + req.RunID,
		"-e", "UI_BASE_URL=" + baseURL,
		"-e", "UI_EVIDENCE_DIR=/ui-evidence",
		"-e", "UI_VIEWPORTS=" + viewports,
		"-v", fmt.Sprintf("%s:/ui-audit.mjs:ro%s", scriptPath, req.Env.SELinuxSuffix),
		"-v", fmt.Sprintf("%s:/ui-evidence:rw%s", evidenceDir, req.Env.SELinuxSuffix),
		runnerImg, "node", "/ui-audit.mjs",
	}
	cmd := exec.CommandContext(ctx, req.Env.Binary, args...)
	cmd.Env = req.Env.SubprocessEnv()
	out, rerr := cmd.CombinedOutput()
	if rerr != nil {
		return UIRuntimeOutcome{Status: "FAIL", Reason: strings.TrimSpace(string(out))},
			fmt.Errorf("UI_RUNTIME_AUDIT_FAILED: %w\n%s", rerr, strings.TrimSpace(string(out)))
	}
	repRaw, readErr := os.ReadFile(filepath.Join(evidenceDir, "ui-audit-report.json"))
	if readErr != nil {
		repRaw = out
	}
	return ParseUIRuntimeReport(repRaw)
}
