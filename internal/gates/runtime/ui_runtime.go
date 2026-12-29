package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/templates"
)

// UIRuntimeReq configures optional Playwright + axe-core verification against a live container.
type UIRuntimeReq struct {
	RunID       string
	RunDir      string
	ServiceDir  string
	NetName     string
	Env         *ContainerEnv
	Config      *config.RepoConfig
	HasUI       bool
	HasUIInDiff bool
	CIMode      bool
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
	JourneyErrors  []string `json:"journey_errors"`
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
	findings = append(findings, rep.JourneyErrors...)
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
	runnerImg := strings.TrimSpace(req.Config.UIImage())
	if runnerImg == "" {
		return UIRuntimeOutcome{Status: "SKIPPED", Reason: "gate_images.ui / ui.runner_image not configured"}, nil
	}
	if req.CIMode && !gates.IsPinnedGateImage(runnerImg) {
		err := &gates.MissingToolError{
			Tool: "ui-audit",
			Hint: fmt.Sprintf("gate_images.ui / ui.runner_image %q must use a pinned version tag (e.g. :1.8.1) or @sha256: digest in --ci mode", runnerImg),
		}
		return UIRuntimeOutcome{Status: "FAIL", Reason: err.Error()}, err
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
	viewports := strings.Join(req.Config.UI.Viewports, ",")
	if viewports == "" {
		viewports = "375x812,768x1024,1440x900"
	}
	envVars := []string{
		"UI_BASE_URL=" + baseURL,
		"UI_EVIDENCE_DIR=/ui-evidence",
		"UI_VIEWPORTS=" + viewports,
	}
	mounts := []gates.ContainerMount{
		{HostPath: scriptPath, ContainerPath: "/ui-audit.mjs", ReadOnly: true},
		{HostPath: evidenceDir, ContainerPath: "/ui-evidence", EnsureDir: true},
	}
	if req.Config.UI.JourneysEnabled && strings.TrimSpace(req.Config.UI.JourneysDir) != "" {
		jDir, jerr := resolveUIJourneysDir(req)
		if jerr != nil {
			return UIRuntimeOutcome{Status: "FAIL", Reason: jerr.Error()}, jerr
		}
		envVars = append(envVars, "UI_JOURNEYS_DIR=/ui-journeys")
		mounts = append(mounts, gates.ContainerMount{HostPath: jDir, ContainerPath: "/ui-journeys", ReadOnly: true})
	}
	spec := gates.ContainerExecSpec{
		Tool: "ui-audit", Runtime: req.Env.Binary, Env: req.Env.SubprocessEnv(),
		Image: runnerImg, Args: []string{"node", "/ui-audit.mjs"},
		Network: req.NetName, Labels: []string{"rtam-run-id=" + req.RunID},
		EnvVars:       envVars,
		Mounts:        mounts,
		SELinuxSuffix: req.Env.SELinuxSuffix,
		Timeout:       scannerTimeout(req.Config),
		Memory:        scannerMemory(req.Config),
	}
	res, rerr := gates.ExecContainer(ctx, spec)
	if rerr != nil {
		if gates.IsContainerInfraFailure(res) {
			return UIRuntimeOutcome{Status: "FAIL", Reason: "INFRA_ERROR"}, gates.FormatContainerInfraError(spec, res, string(res.Combined()))
		}
		return UIRuntimeOutcome{Status: "FAIL", Reason: strings.TrimSpace(string(res.Combined()))},
			fmt.Errorf("UI_RUNTIME_AUDIT_FAILED: %w\n%s", rerr, strings.TrimSpace(string(res.Combined())))
	}
	repRaw, readErr := os.ReadFile(filepath.Join(evidenceDir, "ui-audit-report.json"))
	if readErr != nil {
		repRaw = res.Stdout
	}
	return ParseUIRuntimeReport(repRaw)
}

func resolveUIJourneysDir(req UIRuntimeReq) (string, error) {
	jDir := req.Config.UI.JourneysDir
	if !filepath.IsAbs(jDir) {
		base := req.ServiceDir
		if strings.TrimSpace(base) == "" {
			base = filepath.Dir(req.RunDir)
		}
		cleanBase := filepath.Clean(base)
		jDir = filepath.Join(cleanBase, filepath.FromSlash(jDir))
		if rel, rerr := filepath.Rel(cleanBase, jDir); rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("UI_CONFIG_INVALID: ui.journeys_dir %q escapes %s", req.Config.UI.JourneysDir, cleanBase)
		}
	}
	info, serr := os.Stat(jDir)
	if serr != nil || !info.IsDir() {
		return "", fmt.Errorf("UI_CONFIG_INVALID: ui.journeys_dir %q does not exist or is not a directory", req.Config.UI.JourneysDir)
	}
	return jDir, nil
}
