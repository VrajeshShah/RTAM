package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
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
	hasHTTP, hasGRPC, hasNone := classifyExposedSurfaces(cfg.Service.ExposedSurfaces)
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
	if strings.TrimSpace(cfg.DAST.HealthURL) == "" || (strings.TrimSpace(cfg.DAST.ComposeFile) == "" && strings.TrimSpace(cfg.DAST.Dockerfile) == "") {
		return false, "FAIL", "", errors.New("DAST_MISCONFIGURED: http surface requires dast.health_url and dast.compose_file (or dast.dockerfile)")
	}
	return true, "RUN", "", nil
}

func classifyExposedSurfaces(surfaces []string) (hasHTTP, hasGRPC, hasNone bool) {
	for _, s := range surfaces {
		switch s {
		case "http":
			hasHTTP = true
		case "grpc":
			hasGRPC = true
		case "none":
			hasNone = true
		}
	}
	return hasHTTP, hasGRPC, hasNone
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

// DASTContext bundles target repository, run, tier, and config for RunTieredDAST.
type DASTContext struct {
	RepoRoot    string
	ServiceDir  string
	RunDir      string
	RunID       string
	Tier        int
	CIMode      bool
	Config      *config.RepoConfig
	HasUI       bool
	HasUIInDiff bool
}

// RunTieredDAST executes sanitized Compose/Dockerfile startup, in-network health polling, and Tier 1/2 scanners.
func RunTieredDAST(ctx context.Context, dctx DASTContext) (*DASTOutcome, error) {
	shouldRun, st, note, err := EvaluateDASTApplicability(dctx.Config, dctx.Tier, dctx.CIMode)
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
	// Scope every verify-full attempt to a unique network/container/label ID so retries never collide.
	attemptCtx := dctx
	attemptCtx.RunID = NewAttemptID(dctx.RunID)
	netName, err := CreateIsolatedNetwork(ctx, env, attemptCtx.RunID)
	if err != nil {
		return &DASTOutcome{Status: "FAIL"}, err
	}
	var resolvedCompose string
	var resolvedComposePtr atomic.Pointer[string]
	stopTrap := RegisterSignalCleanup(env, attemptCtx.RunID, &resolvedComposePtr)
	defer func() {
		stopTrap()
		CleanupRunResources(context.Background(), env, attemptCtx.RunID, resolvedCompose)
	}()

	bootStart := time.Now()
	if resolvedCompose, err = launchDASTTarget(ctx, env, attemptCtx, netName, &resolvedComposePtr); err != nil {
		gates.RecordTiming(ctx, "dast_boot", bootStart)
		return &DASTOutcome{Status: "FAIL"}, err
	}
	if err := pollInNetworkHealth(ctx, env, attemptCtx, netName); err != nil {
		gates.RecordTiming(ctx, "dast_boot", bootStart)
		return &DASTOutcome{Status: "FAIL"}, err
	}
	gates.RecordTiming(ctx, "dast_boot", bootStart)

	authStart := time.Now()
	authSeed, err := ExecuteAuthSeed(ctx, env, attemptCtx.ServiceDir, attemptCtx.RunID, netName, attemptCtx.Config)
	gates.RecordTiming(ctx, "dast_auth", authStart)
	if err != nil {
		return &DASTOutcome{Status: "FAIL"}, err
	}
	outcome := &DASTOutcome{Status: "PASS", SecretValues: authSeed.ExtractSecretValues()}
	if attemptCtx.Tier < 2 {
		zapStart := time.Now()
		err := runZAPScan(ctx, env, attemptCtx, netName, authSeed, outcome)
		gates.RecordTiming(ctx, "dast_zap", zapStart)
		return outcome, err
	}
	if err := runZAPAndNucleiParallel(ctx, env, attemptCtx, netName, authSeed, outcome); err != nil {
		return outcome, err
	}
	schStart := time.Now()
	err = runSchemathesisScan(ctx, env, attemptCtx, netName, authSeed)
	gates.RecordTiming(ctx, "dast_schemathesis", schStart)
	if err != nil {
		return outcome, err
	}
	return runPhase3RuntimeChecks(ctx, env, attemptCtx, netName, outcome)
}

func runPhase3RuntimeChecks(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string, outcome *DASTOutcome) (*DASTOutcome, error) {
	uiStart := time.Now()
	uiRes, uiErr := RunUIRuntimeAudit(ctx, UIRuntimeReq{
		RunID: dctx.RunID, RunDir: dctx.RunDir, NetName: netName, Env: env,
		Config: dctx.Config, HasUI: dctx.HasUI, HasUIInDiff: dctx.HasUIInDiff,
	})
	gates.RecordTiming(ctx, "dast_ui_audit", uiStart)
	if uiRes.Reason != "" {
		outcome.Notes = append(outcome.Notes, "ui_runtime="+uiRes.Status+": "+uiRes.Reason)
	}
	if uiErr != nil {
		outcome.Status = "FAIL"
		return outcome, uiErr
	}

	loadStart := time.Now()
	loadRes, loadErr := RunSmokeLoadTest(ctx, LoadSmokeReq{
		RunID: dctx.RunID, NetName: netName, Env: env, Config: dctx.Config,
	})
	gates.RecordTiming(ctx, "dast_load_smoke", loadStart)
	if loadRes.Reason != "" {
		outcome.Notes = append(outcome.Notes, "load_smoke="+loadRes.Status+": "+loadRes.Reason)
	}
	if loadErr != nil {
		outcome.Status = "FAIL"
		return outcome, loadErr
	}
	return outcome, nil
}

func runZAPAndNucleiParallel(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string, authSeed *AuthSeedPayload, outcome *DASTOutcome) error {
	var (
		wg     sync.WaitGroup
		zapErr error
		nucErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		start := time.Now()
		zapErr = runZAPScan(ctx, env, dctx, netName, authSeed, outcome)
		gates.RecordTiming(ctx, "dast_zap", start)
	}()
	go func() {
		defer wg.Done()
		start := time.Now()
		nucErr = runNucleiScan(ctx, env, dctx, netName, authSeed)
		gates.RecordTiming(ctx, "dast_nuclei", start)
	}()
	wg.Wait()
	if zapErr != nil || nucErr != nil {
		return errors.Join(zapErr, nucErr)
	}
	return nil
}

func launchDASTTarget(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string, resolvedPtr *atomic.Pointer[string]) (string, error) {
	if dctx.Config.DAST.ComposeFile != "" {
		return startDASTCompose(ctx, env, dctx, resolvedPtr)
	}
	if dctx.Config.DAST.Dockerfile != "" {
		return "", startDASTDockerfile(ctx, env, dctx, netName)
	}
	return "", nil
}

func startDASTCompose(ctx context.Context, env *ContainerEnv, dctx DASTContext, resolvedPtr *atomic.Pointer[string]) (string, error) {
	composePath := dctx.Config.DAST.ComposeFile
	if !filepath.IsAbs(composePath) {
		composePath = filepath.Join(dctx.ServiceDir, composePath)
	}
	cfgCmd := exec.CommandContext(ctx, env.Binary, "compose", "-f", composePath, "config", "--format", "json")
	cfgCmd.Dir = dctx.ServiceDir
	cfgCmd.Env = env.SubprocessEnv()
	cfgJSON, err := cfgCmd.Output()
	if err != nil {
		return "", fmt.Errorf("compose config failed: %w", err)
	}
	sanitizedYAML, err := SanitizeComposeConfig(cfgJSON, dctx.RepoRoot, dctx.RunID)
	if err != nil {
		return "", err
	}
	resolvedCompose, err := WriteResolvedCompose(dctx.RunDir, sanitizedYAML)
	if err != nil {
		return "", err
	}
	resolvedPtr.Store(&resolvedCompose)
	upCmd := exec.CommandContext(ctx, env.Binary, "compose", "-f", resolvedCompose, "-p", "rtam-"+dctx.RunID, "up", "-d")
	upCmd.Env = env.SubprocessEnv()
	if out, uerr := upCmd.CombinedOutput(); uerr != nil {
		return resolvedCompose, fmt.Errorf("compose up failed: %w\n%s", uerr, string(out))
	}
	return resolvedCompose, nil
}

func startDASTDockerfile(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string) error {
	dfPath := dctx.Config.DAST.Dockerfile
	if !filepath.IsAbs(dfPath) {
		dfPath = filepath.Join(dctx.ServiceDir, filepath.FromSlash(dfPath))
	}
	ctxDir := dctx.ServiceDir
	if strings.TrimSpace(dctx.Config.DAST.BuildContext) != "" {
		if filepath.IsAbs(dctx.Config.DAST.BuildContext) {
			ctxDir = dctx.Config.DAST.BuildContext
		} else {
			ctxDir = filepath.Join(dctx.ServiceDir, filepath.FromSlash(dctx.Config.DAST.BuildContext))
		}
	}
	appTag := "rtam-dast-" + dctx.RunID
	bCmd := exec.CommandContext(ctx, env.Binary, "build", "-f", dfPath, "-t", appTag, ctxDir)
	bCmd.Env = env.SubprocessEnv()
	if out, berr := bCmd.CombinedOutput(); berr != nil {
		return fmt.Errorf("dast dockerfile build failed: %w\n%s", berr, string(out))
	}
	rCmd := exec.CommandContext(ctx, env.Binary, "run", "-d", "--rm", "--name", "rtam-dast-app-"+dctx.RunID,
		"--network", netName, "--network-alias", "app", "--label", "rtam-run-id="+dctx.RunID, appTag)
	rCmd.Env = env.SubprocessEnv()
	if out, rerr := rCmd.CombinedOutput(); rerr != nil {
		if isDockerInfraFailure(rerr, string(out)) {
			return fmt.Errorf("DAST_INFRA_ERROR: dast dockerfile run failed: %w\n%s", rerr, string(out))
		}
		return fmt.Errorf("dast dockerfile run failed: %w\n%s", rerr, string(out))
	}
	return nil
}

func scannerTimeout(cfg *config.RepoConfig) time.Duration {
	if cfg != nil && cfg.DAST.ScannerTimeoutSeconds > 0 {
		return time.Duration(cfg.DAST.ScannerTimeoutSeconds) * time.Second
	}
	return 300 * time.Second
}

func scannerMemory(cfg *config.RepoConfig) string {
	if cfg == nil {
		return ""
	}
	return strings.TrimSpace(cfg.DAST.ScannerMemory)
}

func isDockerInfraFailure(err error, out string) bool {
	code := exitCodeFromErr(err)
	if code == 125 || code == 137 {
		return true
	}
	low := strings.ToLower(out)
	return strings.Contains(low, "network ") && (strings.Contains(low, "not found") || strings.Contains(low, "already exists"))
}

type containerStateInfo struct {
	OOMKilled bool
	ExitCode  int
	ErrorText string
}

func inspectContainerState(env *ContainerEnv, cname string) containerStateInfo {
	cmd := exec.Command(env.Binary, "inspect", "--format", "{{.State.OOMKilled}} {{.State.ExitCode}} {{.State.Error}}", cname)
	cmd.Env = env.SubprocessEnv()
	raw, err := cmd.Output()
	if err != nil {
		return containerStateInfo{}
	}
	fields := strings.SplitN(strings.TrimSpace(string(raw)), " ", 3)
	info := containerStateInfo{}
	if len(fields) >= 1 {
		info.OOMKilled = fields[0] == "true"
	}
	if len(fields) >= 2 {
		_, _ = fmt.Sscanf(fields[1], "%d", &info.ExitCode)
	}
	if len(fields) >= 3 {
		info.ErrorText = strings.TrimSpace(fields[2])
	}
	return info
}

type scannerFailInfo struct {
	Scanner  string
	ExitCode int
	OOM      bool
	Elapsed  time.Duration
	Timeout  time.Duration
	Memory   string
	Detail   string
}

func formatScannerInfraError(info scannerFailInfo) error {
	memLabel := info.Memory
	if memLabel == "" {
		memLabel = "default"
	}
	err := fmt.Errorf("DAST_INFRA_ERROR (%s): exit=%d oom_killed=%t elapsed=%s timeout=%s memory=%s — increase Docker/Colima RAM or configure dast.scanner_memory / dast.scanner_timeout_seconds in rtam.yaml",
		info.Scanner, info.ExitCode, info.OOM, info.Elapsed.Round(time.Millisecond), info.Timeout, memLabel)
	if strings.TrimSpace(info.Detail) != "" {
		return fmt.Errorf("%w\n%s", err, info.Detail)
	}
	return err
}

func runZAPScan(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string, authSeed *AuthSeedPayload, outcome *DASTOutcome) error {
	zapArgs, zapScript, zapTarget, extraZAPFlags, cleanupPaths, err := buildZAPCommandSpec(env, dctx, netName, authSeed)
	if err != nil {
		return err
	}
	defer func() {
		for _, p := range cleanupPaths {
			_ = os.RemoveAll(p)
		}
	}()
	zapArgs = append(zapArgs, dctx.Config.GateImage, zapScript, "-t", zapTarget)
	zapArgs = append(zapArgs, extraZAPFlags...)
	timeout := scannerTimeout(dctx.Config)
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	zapCmd := exec.CommandContext(scanCtx, env.Binary, zapArgs...)
	zapCmd.Env = env.SubprocessEnv()
	var zapOut bytes.Buffer
	zapCmd.Stdout = &zapOut
	zapCmd.Stderr = &zapOut
	runErr := zapCmd.Run()
	elapsed := time.Since(start)
	exitCode := exitCodeFromErr(runErr)
	if exitCode == 137 || exitCode == 125 || errors.Is(scanCtx.Err(), context.DeadlineExceeded) {
		return formatScannerInfraError(scannerFailInfo{
			Scanner: "zap", ExitCode: exitCode, Elapsed: elapsed, Timeout: timeout,
			Memory: scannerMemory(dctx.Config), Detail: scrubSecrets(zapOut.String(), authSeed),
		})
	}
	zStatus, zMappedErr := MapZAPExitCode(exitCode, zapOut.String())
	if zMappedErr != nil {
		return zMappedErr
	}
	if zStatus == "WARN" {
		outcome.Notes = append(outcome.Notes, "ZAP exited with code 2 (warnings logged)")
	}
	return nil
}

func buildZAPCommandSpec(env *ContainerEnv, dctx DASTContext, netName string, authSeed *AuthSeedPayload) ([]string, string, string, []string, []string, error) {
	zapArgs := []string{"run", "--rm", "--network", netName, "--label", "rtam-run-id=" + dctx.RunID}
	var cleanupPaths []string
	zapScript := "zap-baseline.py"
	zapTarget := dctx.Config.DAST.HealthURL
	var extra []string
	wrkDir, err := os.MkdirTemp(dctx.RunDir, "zap-wrk-*")
	if err != nil {
		return nil, "", "", nil, nil, err
	}
	cleanupPaths = append(cleanupPaths, wrkDir)
	zapArgs = append(zapArgs, "-v", fmt.Sprintf("%s:/zap/wrk:rw%s", wrkDir, env.SELinuxSuffix))
	if dctx.Tier >= 2 && strings.TrimSpace(dctx.Config.Contracts.OpenAPI) != "" {
		specPath := filepath.Join(dctx.ServiceDir, filepath.FromSlash(dctx.Config.Contracts.OpenAPI))
		if _, serr := os.Stat(specPath); serr == nil {
			zapScript = "zap-api-scan.py"
			zapArgs = append(zapArgs, "-v", fmt.Sprintf("%s:/openapi-spec:ro%s", specPath, env.SELinuxSuffix))
			zapTarget = "/openapi-spec"
			extra = append(extra, "-f", "openapi")
			if u, uerr := url.Parse(dctx.Config.DAST.HealthURL); uerr == nil && u.Scheme != "" && u.Host != "" {
				extra = append(extra, "-O", u.Scheme+"://"+u.Host)
			}
		}
	}
	if dctx.Config.DAST.ZapRules != "" {
		rulesArg := resolveZAPRulesArg(env, dctx, &zapArgs)
		extra = append(extra, "-c", rulesArg)
	}
	propFile, err := writeZAPAuthPropertiesFile(dctx.RunDir, authSeed)
	if err != nil {
		_ = os.RemoveAll(wrkDir)
		return nil, "", "", nil, nil, err
	}
	if propFile != "" {
		cleanupPaths = append(cleanupPaths, propFile)
		zapArgs = append(zapArgs, "-v", fmt.Sprintf("%s:/zap-auth.prop:ro%s", propFile, env.SELinuxSuffix))
		extra = append(extra, "-z", "-configfile /zap-auth.prop")
	}
	return zapArgs, zapScript, zapTarget, extra, cleanupPaths, nil
}

func buildSchemathesisArgs(env *ContainerEnv, dctx DASTContext, netName, specPath, baseURL, hdrFile string) []string {
	args := []string{
		"run", "--rm", "--network", netName, "--label", "rtam-run-id=" + dctx.RunID,
		"-v", fmt.Sprintf("%s:/openapi-spec:ro%s", specPath, env.SELinuxSuffix),
	}
	if hdrFile == "" {
		return append(args, dctx.Config.GateImage,
			"schemathesis", "run", "--checks", "all", "--request-timeout", "10", "--url", baseURL, "/openapi-spec")
	}
	args = append(args, "-v", fmt.Sprintf("%s:/auth-headers.txt:ro%s", hdrFile, env.SELinuxSuffix))
	return append(args, dctx.Config.GateImage, "sh", "-c",
		`base="$1"; shift; hdr="$1"; set --; while IFS= read -r h; do [ -n "$h" ] && set -- "$@" -H "$h"; done < "$hdr"; exec schemathesis run --checks all --request-timeout 10 --url "$base" "$@" /openapi-spec`,
		"rtam-schemathesis", baseURL, "/auth-headers.txt")
}

func runSchemathesisScan(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string, authSeed *AuthSeedPayload) error {
	if strings.TrimSpace(dctx.Config.Contracts.OpenAPI) == "" {
		return nil
	}
	specPath := filepath.Join(dctx.ServiceDir, filepath.FromSlash(dctx.Config.Contracts.OpenAPI))
	if _, err := os.Stat(specPath); err != nil {
		return nil
	}
	baseURL := extractBaseURL(dctx.Config.DAST.HealthURL)
	hdrFile, err := writeAuthHeadersFile(dctx.RunDir, "rtam-st-headers-*.txt", authSeed)
	if err != nil {
		return err
	}
	if hdrFile != "" {
		defer func() { _ = os.Remove(hdrFile) }()
	}
	cname := "rtam-st-" + dctx.RunID
	timeout := scannerTimeout(dctx.Config)
	mem := scannerMemory(dctx.Config)
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Do NOT pass --rm so State.OOMKilled/ExitCode remain inspectable if killed with SIGKILL (137).
	args := buildSchemathesisArgs(env, dctx, netName, specPath, baseURL, hdrFile)
	args = injectContainerRunFlags(args, cname, mem)
	start := time.Now()
	cmd := exec.CommandContext(scanCtx, env.Binary, args...)
	cmd.Env = env.SubprocessEnv()
	out, err := cmd.CombinedOutput()
	elapsed := time.Since(start)
	defer func() {
		rm := exec.Command(env.Binary, "rm", "-f", cname)
		rm.Env = env.SubprocessEnv()
		_ = rm.Run()
	}()
	if err != nil {
		scrubbed := scrubSecrets(string(out), authSeed)
		info := inspectContainerState(env, cname)
		exitCode := exitCodeFromErr(err)
		if info.ExitCode != 0 {
			exitCode = info.ExitCode
		}
		if info.OOMKilled || exitCode == 137 || exitCode == 125 || errors.Is(scanCtx.Err(), context.DeadlineExceeded) {
			return formatScannerInfraError(scannerFailInfo{
				Scanner: "schemathesis", ExitCode: exitCode, OOM: info.OOMKilled,
				Elapsed: elapsed, Timeout: timeout, Memory: mem, Detail: scrubbed,
			})
		}
		return fmt.Errorf("DAST_SCHEMATHESIS_FAIL (elapsed=%s): %w\n%s", elapsed.Round(time.Millisecond), err, scrubbed)
	}
	return nil
}

func injectContainerRunFlags(args []string, cname, mem string) []string {
	out := make([]string, 0, len(args)+4)
	inserted := false
	for _, a := range args {
		if a == "--rm" {
			continue
		}
		out = append(out, a)
		if a == "run" && !inserted {
			out = append(out, "--name", cname)
			if mem != "" {
				out = append(out, "--memory", mem)
			}
			inserted = true
		}
	}
	return out
}

func extractBaseURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	return raw
}

func resolveZAPRulesArg(env *ContainerEnv, dctx DASTContext, zapArgs *[]string) string {
	rulesArg := dctx.Config.DAST.ZapRules
	if strings.HasPrefix(rulesArg, "/opt/rtam/") {
		return rulesArg
	}
	hostRules := rulesArg
	if !filepath.IsAbs(hostRules) {
		hostRules = filepath.Join(dctx.ServiceDir, filepath.FromSlash(hostRules))
	}
	if _, rerr := os.Stat(hostRules); rerr == nil {
		*zapArgs = append(*zapArgs, "-v", fmt.Sprintf("%s:/zap-rules.conf:ro%s", hostRules, env.SELinuxSuffix))
		return "/zap-rules.conf"
	}
	return rulesArg
}

func exitCodeFromErr(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 3
}

func runNucleiScan(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string, authSeed *AuthSeedPayload) error {
	nucArgs := []string{"run", "--rm", "--network", netName, "--label", "rtam-run-id=" + dctx.RunID}
	hdrFile, err := writeAuthHeadersFile(dctx.RunDir, "rtam-nuc-headers-*.txt", authSeed)
	if err != nil {
		return err
	}
	var postImgFlags []string
	if hdrFile != "" {
		defer func() { _ = os.Remove(hdrFile) }()
		nucArgs = append(nucArgs, "-v", fmt.Sprintf("%s:/nuclei-headers.txt:ro%s", hdrFile, env.SELinuxSuffix))
		postImgFlags = append(postImgFlags, "-H", "/nuclei-headers.txt")
	}
	nucArgs = append(nucArgs, dctx.Config.GateImage, "nuclei", "-u", dctx.Config.DAST.HealthURL, "-t", "/opt/rtam/nuclei-templates/", "-jsonl", "-silent")
	nucArgs = append(nucArgs, postImgFlags...)
	timeout := scannerTimeout(dctx.Config)
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	nucCmd := exec.CommandContext(scanCtx, env.Binary, nucArgs...)
	nucCmd.Env = env.SubprocessEnv()
	out, nerr := nucCmd.CombinedOutput()
	elapsed := time.Since(start)
	if nerr != nil {
		scrubbed := scrubSecrets(string(out), authSeed)
		exitCode := exitCodeFromErr(nerr)
		if exitCode == 137 || exitCode == 125 || errors.Is(scanCtx.Err(), context.DeadlineExceeded) {
			return formatScannerInfraError(scannerFailInfo{
				Scanner: "nuclei", ExitCode: exitCode, Elapsed: elapsed, Timeout: timeout,
				Memory: scannerMemory(dctx.Config), Detail: scrubbed,
			})
		}
		return fmt.Errorf("DAST_NUCLEI_FAIL (elapsed=%s): %w\n%s", elapsed.Round(time.Millisecond), nerr, scrubbed)
	}
	if matches := countNucleiJSONLFindings(out); matches > 0 {
		return fmt.Errorf("DAST_NUCLEI_FAIL: nuclei detected %d security finding(s):\n%s", matches, scrubSecrets(string(out), authSeed))
	}
	return nil
}

func pollInNetworkHealth(ctx context.Context, env *ContainerEnv, dctx DASTContext, netName string) error {
	deadline := time.Now().Add(time.Duration(dctx.Config.DAST.StartupTimeoutSeconds) * time.Second)
	for {
		cmd := exec.CommandContext(ctx, env.Binary, "run", "--rm", "--network", netName, "--label", "rtam-run-id="+dctx.RunID,
			dctx.Config.GateImage, "curl", "-fsS", "--max-time", "3", dctx.Config.DAST.HealthURL)
		cmd.Env = env.SubprocessEnv()
		if err := cmd.Run(); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("DAST_HEALTH_TIMEOUT: %s did not become healthy within %ds inside %s",
				dctx.Config.DAST.HealthURL, dctx.Config.DAST.StartupTimeoutSeconds, netName)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func buildAuthHeaderList(a *AuthSeedPayload) []string {
	if a == nil {
		return nil
	}
	var out []string
	var keys []string
	for k := range a.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.TrimSpace(a.Headers[k]) != "" {
			out = append(out, fmt.Sprintf("%s: %s", k, a.Headers[k]))
		}
	}
	if len(a.Cookies) > 0 {
		var cKeys, pairs []string
		for k := range a.Cookies {
			cKeys = append(cKeys, k)
		}
		sort.Strings(cKeys)
		for _, k := range cKeys {
			pairs = append(pairs, fmt.Sprintf("%s=%s", k, a.Cookies[k]))
		}
		out = append(out, "Cookie: "+strings.Join(pairs, "; "))
	}
	return out
}

func formatZAPAuthProperties(a *AuthSeedPayload) string {
	headers := buildAuthHeaderList(a)
	if len(headers) == 0 {
		return ""
	}
	var b strings.Builder
	for i, hdr := range headers {
		parts := strings.SplitN(hdr, ":", 2)
		if len(parts) != 2 {
			continue
		}
		name := escapeJavaPropValue(strings.TrimSpace(parts[0]))
		val := escapeJavaPropValue(strings.TrimSpace(parts[1]))
		fmt.Fprintf(&b, "replacer.full_list(%d).description=rtam-%d\n", i, i)
		fmt.Fprintf(&b, "replacer.full_list(%d).enabled=true\n", i)
		fmt.Fprintf(&b, "replacer.full_list(%d).matchtype=REQ_HEADER\n", i)
		fmt.Fprintf(&b, "replacer.full_list(%d).matchstr=%s\n", i, name)
		fmt.Fprintf(&b, "replacer.full_list(%d).replacement=%s\n", i, val)
	}
	return b.String()
}

func escapeJavaPropValue(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return r.Replace(s)
}

func writeZAPAuthPropertiesFile(runDir string, a *AuthSeedPayload) (string, error) {
	props := formatZAPAuthProperties(a)
	if props == "" {
		return "", nil
	}
	return writeRestrictedTempFile(runDir, "zap-auth.prop", "rtam-zap-auth-*.prop", props)
}

func writeAuthHeadersFile(runDir, pattern string, a *AuthSeedPayload) (string, error) {
	headers := buildAuthHeaderList(a)
	if len(headers) == 0 {
		return "", nil
	}
	return writeRestrictedTempFile(runDir, strings.ReplaceAll(pattern, "*", "static"), pattern, strings.Join(headers, "\n")+"\n")
}

func writeRestrictedTempFile(runDir, namedFile, pattern, content string) (string, error) {
	if strings.TrimSpace(runDir) != "" {
		path := filepath.Join(runDir, namedFile)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return "", err
		}
		return path, nil
	}
	f, err := state.CreateTemp(pattern)
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func scrubSecrets(s string, a *AuthSeedPayload) string {
	for _, sec := range a.ExtractSecretValues() {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	return s
}

func countNucleiJSONLFindings(raw []byte) int {
	count := 0
	for _, line := range bytes.Split(raw, []byte("\n")) {
		trim := bytes.TrimSpace(line)
		if len(trim) == 0 || trim[0] != '{' {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(trim, &doc) == nil {
			if _, ok := doc["template-id"]; ok {
				count++
			}
		}
	}
	return count
}
