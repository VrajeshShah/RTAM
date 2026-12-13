package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
)

// AuthSeedPayload is the strict stdout JSON contract from dast.auth_seed_cmd.
type AuthSeedPayload struct {
	Headers map[string]string `json:"headers"`
	Cookies map[string]string `json:"cookies"`
}

// DASTOutcome summarizes Stage 3.8 DAST execution.
type DASTOutcome struct {
	Status       string   `json:"status"` // PASS | FAIL | SKIPPED | NOT_APPLICABLE
	Notes        []string `json:"notes,omitempty"`
	SecretValues []string `json:"-"` // Returned for redaction in logs/evidence, never persisted
}

// MapZAPExitCode translates OWASP ZAP exit codes deterministically:
// 0 = PASS, 1 = FAIL, 2 = WARN (passes unless fail-rules triggered), 3/other = DAST_SCANNER_ERROR.
func MapZAPExitCode(code int, output string) (string, error) {
	switch code {
	case 0:
		return "PASS", nil
	case 1:
		return "FAIL", fmt.Errorf("DAST_ZAP_FAIL: ZAP detected high-severity alert(s):\n%s", output)
	case 2:
		return "WARN", nil
	default:
		return "FAIL", fmt.Errorf("DAST_SCANNER_ERROR: ZAP exited unexpectedly with code %d:\n%s", code, output)
	}
}

// EvaluateDASTApplicability enforces explicit service.exposed_surfaces gating (never inferred from missing config).
func EvaluateDASTApplicability(cfg *config.RepoConfig, tier int, ciMode bool) (run bool, status string, note string, err error) {
	hasHTTP := false
	hasGRPC := false
	hasNone := false
	for _, s := range cfg.Service.ExposedSurfaces {
		switch s {
		case "http":
			hasHTTP = true
		case "grpc":
			hasGRPC = true
		case "none":
			hasNone = true
		}
	}

	if hasNone && !hasHTTP && !hasGRPC {
		return false, "NOT_APPLICABLE", "service.exposed_surfaces=[none]", nil
	}
	if hasGRPC && !hasHTTP {
		return false, "SKIPPED", "grpc-only surface uses buf + gRPC integration tests", nil
	}
	if !hasHTTP {
		return false, "NOT_APPLICABLE", "no http surface exposed", nil
	}
	if tier == 0 {
		return false, "SKIPPED", "Tier 0 skips DAST", nil
	}
	if tier == 1 && !ciMode {
		return false, "SKIPPED", "Tier 1 local skips DAST (enforced in CI or with --tier 2)", nil
	}

	// Mandatory HTTP DAST: fail closed if startup configuration is incomplete.
	if strings.TrimSpace(cfg.DAST.HealthURL) == "" || (strings.TrimSpace(cfg.DAST.ComposeFile) == "" && strings.TrimSpace(cfg.DAST.Dockerfile) == "") {
		return false, "FAIL", "", errors.New("DAST_MISCONFIGURED: http surface requires dast.health_url and dast.compose_file (or dast.dockerfile)")
	}
	return true, "RUN", "", nil
}

// ExecuteAuthSeed runs dast.auth_seed_cmd on the host or inside rtam-net-<run_id> and parses JSON headers/cookies.
func ExecuteAuthSeed(ctx context.Context, env *ContainerEnv, serviceDir, runID, netName string, cfg *config.RepoConfig) (*AuthSeedPayload, error) {
	if strings.TrimSpace(cfg.DAST.AuthSeedCmd) == "" {
		return &AuthSeedPayload{}, nil
	}
	var cmd *exec.Cmd
	if cfg.DAST.AuthSeedInNetwork {
		cmd = exec.CommandContext(ctx, env.Binary, "run", "--rm", "--network", netName, "--label", "rtam-run-id="+runID,
			"-v", fmt.Sprintf("%s:/workspace:ro%s", serviceDir, env.SELinuxSuffix), "-w", "/workspace",
			cfg.GateImage, "sh", "-c", cfg.DAST.AuthSeedCmd)
		cmd.Env = env.SubprocessEnv()
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", cfg.DAST.AuthSeedCmd)
		cmd.Dir = serviceDir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("DAST_AUTH_SEED_FAILED: %w\n%s", err, stderr.String())
	}
	var payload AuthSeedPayload
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &payload); err != nil {
		return nil, fmt.Errorf("DAST_AUTH_SEED_FAILED: invalid JSON stdout: %w", err)
	}
	return &payload, nil
}

// ExtractSecretValues collects auth tokens/cookies so distill.go can scrub them from all logs and evidence.
func (a *AuthSeedPayload) ExtractSecretValues() []string {
	if a == nil {
		return nil
	}
	var secrets []string
	for _, v := range a.Headers {
		if strings.TrimSpace(v) != "" {
			secrets = append(secrets, v)
		}
	}
	for _, v := range a.Cookies {
		if strings.TrimSpace(v) != "" {
			secrets = append(secrets, v)
		}
	}
	return secrets
}

// RunTieredDAST executes sanitized Compose/Dockerfile startup, in-network health polling, and Tier 1/2 scanners.
func RunTieredDAST(
	ctx context.Context,
	repoRoot, serviceDir, runDir, runID string,
	tier int,
	ciMode bool,
	cfg *config.RepoConfig,
) (*DASTOutcome, error) {
	shouldRun, st, note, err := EvaluateDASTApplicability(cfg, tier, ciMode)
	if err != nil {
		return &DASTOutcome{Status: "FAIL"}, err
	}
	if !shouldRun {
		return &DASTOutcome{Status: st, Notes: []string{note}}, nil
	}

	env, err := DetectContainerEnv(ctx)
	if err != nil {
		return &DASTOutcome{Status: "FAIL"}, fmt.Errorf("MISSING_TOOL (container runtime): %w", err)
	}

	netName, err := CreateIsolatedNetwork(ctx, env, runID)
	if err != nil {
		return &DASTOutcome{Status: "FAIL"}, err
	}
	var resolvedCompose string
	stopTrap := RegisterSignalCleanup(env, runID, resolvedCompose)
	defer func() {
		stopTrap()
		CleanupRunResources(context.Background(), env, runID, resolvedCompose)
	}()

	if cfg.DAST.ComposeFile != "" {
		composePath := cfg.DAST.ComposeFile
		if !filepath.IsAbs(composePath) {
			composePath = filepath.Join(serviceDir, composePath)
		}
		cfgCmd := exec.CommandContext(ctx, env.Binary, "compose", "-f", composePath, "config", "--format", "json")
		cfgCmd.Dir = serviceDir
		cfgCmd.Env = env.SubprocessEnv()
		cfgJSON, cerr := cfgCmd.Output()
		if cerr != nil {
			return &DASTOutcome{Status: "FAIL"}, fmt.Errorf("compose config failed: %w", cerr)
		}
		sanitizedYAML, serr := SanitizeComposeConfig(cfgJSON, repoRoot, runID)
		if serr != nil {
			return &DASTOutcome{Status: "FAIL"}, serr
		}
		resolvedCompose, err = WriteResolvedCompose(runDir, sanitizedYAML)
		if err != nil {
			return &DASTOutcome{Status: "FAIL"}, err
		}
		upCmd := exec.CommandContext(ctx, env.Binary, "compose", "-f", resolvedCompose, "-p", "rtam-"+runID, "up", "-d")
		upCmd.Env = env.SubprocessEnv()
		if out, uerr := upCmd.CombinedOutput(); uerr != nil {
			return &DASTOutcome{Status: "FAIL"}, fmt.Errorf("compose up failed: %w\n%s", uerr, string(out))
		}
	}

	// Poll dast.health_url from INSIDE rtam-net-<run_id> via rtam-gates curl.
	if err := pollInNetworkHealth(ctx, env, netName, runID, cfg.GateImage, cfg.DAST.HealthURL, cfg.DAST.StartupTimeoutSeconds); err != nil {
		return &DASTOutcome{Status: "FAIL"}, err
	}

	authSeed, err := ExecuteAuthSeed(ctx, env, serviceDir, runID, netName, cfg)
	if err != nil {
		return &DASTOutcome{Status: "FAIL"}, err
	}
	outcome := &DASTOutcome{
		Status:       "PASS",
		SecretValues: authSeed.ExtractSecretValues(),
	}

	// Run ZAP (zap-baseline.py on Tier 1, zap-api-scan.py + Nuclei on Tier 2).
	zapScript := "zap-baseline.py"
	if tier >= 2 {
		zapScript = "zap-api-scan.py"
	}
	zapArgs := []string{
		"run", "--rm", "--network", netName, "--label", "rtam-run-id=" + runID,
		cfg.GateImage, zapScript, "-t", cfg.DAST.HealthURL,
	}
	if cfg.DAST.ZapRules != "" {
		zapArgs = append(zapArgs, "-c", cfg.DAST.ZapRules)
	}
	zapCmd := exec.CommandContext(ctx, env.Binary, zapArgs...)
	zapCmd.Env = env.SubprocessEnv()
	var zapOut bytes.Buffer
	zapCmd.Stdout = &zapOut
	zapCmd.Stderr = &zapOut
	zerr := zapCmd.Run()
	exitCode := 0
	if zerr != nil {
		var ee *exec.ExitError
		if errors.As(zerr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 3
		}
	}
	zStatus, zMappedErr := MapZAPExitCode(exitCode, zapOut.String())
	if zMappedErr != nil {
		return outcome, zMappedErr
	}
	if zStatus == "WARN" {
		outcome.Notes = append(outcome.Notes, "ZAP exited with code 2 (warnings logged)")
	}

	// Tier 2 targeted Nuclei.
	if tier >= 2 {
		nucCmd := exec.CommandContext(ctx, env.Binary, "run", "--rm", "--network", netName, "--label", "rtam-run-id="+runID,
			cfg.GateImage, "nuclei", "-u", cfg.DAST.HealthURL, "-t", "/opt/rtam/nuclei-templates/", "-silent")
		nucCmd.Env = env.SubprocessEnv()
		if out, nerr := nucCmd.CombinedOutput(); nerr != nil {
			return outcome, fmt.Errorf("DAST_NUCLEI_FAIL: %w\n%s", nerr, string(out))
		}
	}

	return outcome, nil
}

func pollInNetworkHealth(ctx context.Context, env *ContainerEnv, netName, runID, gateImage, healthURL string, timeoutSec int) error {
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)
	for {
		cmd := exec.CommandContext(ctx, env.Binary, "run", "--rm", "--network", netName, "--label", "rtam-run-id="+runID,
			gateImage, "curl", "-fsS", "--max-time", "3", healthURL)
		cmd.Env = env.SubprocessEnv()
		if err := cmd.Run(); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("DAST_HEALTH_TIMEOUT: %s did not become healthy within %ds inside %s", healthURL, timeoutSec, netName)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
