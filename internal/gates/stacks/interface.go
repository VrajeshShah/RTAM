package stacks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

// ExecResult captures command execution output and exit metadata.
type ExecResult struct {
	Output   []byte
	ExitCode int
	TimedOut bool
}

// CommandExecutor runs host commands inside ServiceDir with RTAM_REPORTS_DIR and BASE_SHA exported.
type CommandExecutor interface {
	Run(ctx context.Context, dir, reportsDir, baseSHA string, timeout time.Duration, shellCmd string) (ExecResult, error)
}

// OSExecutor executes commands via `sh -c` on the host.
type OSExecutor struct{}

func (OSExecutor) Run(ctx context.Context, dir, reportsDir, baseSHA string, timeout time.Duration, shellCmd string) (ExecResult, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", shellCmd)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"RTAM_REPORTS_DIR="+reportsDir,
		"BASE_SHA="+baseSHA,
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	res := ExecResult{Output: out.Bytes()}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = -1
		return res, err
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
	}
	return res, err
}

// StackContext carries all inputs needed by a StackPlugin gate invocation.
type StackContext struct {
	RepoRoot      string
	ServiceDir    string
	ServiceRelDir string
	ReportsDir    string
	BaseSHA       string
	Entries       []state.ChangedEntry
	Config        *config.RepoConfig
	Tier          int
	FlakeRuns     int
	Exec          CommandExecutor
}

// UnitOutcome captures unit test count and parsed coverage data.
type UnitOutcome struct {
	ExecutedTests int
	Coverage      map[string]*gates.FileCoverage
	HasCoverage   bool
	RawOutput     string
}

// GateStatus represents a single stack gate's result (PASS or SKIPPED).
type GateStatus struct {
	Status string
	Output string
}

// StackPlugin defines the uniform polyglot interface implemented by Go, Python, .NET, and Java.
type StackPlugin interface {
	Name() string
	Lint(ctx context.Context, sc StackContext) (GateStatus, error)
	StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error)
	NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error)
	UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error)
	DiffMutate(ctx context.Context, sc StackContext) (gates.MutationResult, error)
	IntegrationTest(ctx context.Context, sc StackContext) (GateStatus, error)
	ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error)
}

// ForStack resolves the StackPlugin for a configured stack name.
func ForStack(stack string) (StackPlugin, error) {
	switch stack {
	case "go":
		return GoPlugin{}, nil
	case "python":
		return PythonPlugin{}, nil
	case "dotnet":
		return DotnetPlugin{}, nil
	case "java":
		return JavaPlugin{}, nil
	case "typescript":
		return TypeScriptPlugin{}, nil
	default:
		return nil, fmt.Errorf("unsupported stack %q", stack)
	}
}

func execOrDefault(sc StackContext) CommandExecutor {
	if sc.Exec != nil {
		return sc.Exec
	}
	return OSExecutor{}
}

func hasChangedExtension(sc StackContext, exts ...string) bool {
	return len(changedFilesWithExt(sc, exts...)) > 0
}

func firstExistingFile(dir string, candidates ...string) string {
	for _, c := range candidates {
		if c == "" {
			continue
		}
		p := c
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, c)
		}
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func resolveReportPath(sc StackContext, configuredPath, defaultPath string) string {
	raw := strings.TrimSpace(configuredPath)
	if raw == "" {
		return defaultPath
	}
	replacer := strings.NewReplacer(
		"${RTAM_REPORTS_DIR}", sc.ReportsDir,
		"$RTAM_REPORTS_DIR", sc.ReportsDir,
		"${BASE_SHA}", sc.BaseSHA,
		"$BASE_SHA", sc.BaseSHA,
	)
	expanded := replacer.Replace(raw)
	if filepath.IsAbs(expanded) {
		return expanded
	}
	if sc.ReportsDir != "" {
		inReports := filepath.Join(sc.ReportsDir, filepath.FromSlash(expanded))
		if info, err := os.Stat(inReports); err == nil && !info.IsDir() {
			return inReports
		}
	}
	if sc.ServiceDir != "" {
		return filepath.Join(sc.ServiceDir, filepath.FromSlash(expanded))
	}
	return expanded
}

func changedFilesWithExt(sc StackContext, exts ...string) []string {
	var out []string
	for _, e := range sc.Entries {
		if e.Status == "D" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, sc.ServiceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(sc.Config.TestPaths, rel) {
			continue
		}
		ext := strings.ToLower(filepath.Ext(rel))
		for _, target := range exts {
			if ext == target {
				out = append(out, rel)
				break
			}
		}
	}
	return out
}

func runSimpleGate(ctx context.Context, sc StackContext, override, defaultCmd string) (GateStatus, error) {
	cmd := strings.TrimSpace(override)
	if cmd == "" {
		cmd = defaultCmd
	}
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, 0, cmd)
	if err != nil {
		return GateStatus{Status: "FAIL", Output: string(res.Output)}, fmt.Errorf("%s failed: %w\n%s", cmd, err, string(res.Output))
	}
	return GateStatus{Status: "PASS", Output: string(res.Output)}, nil
}

func runRepeatedIntegration(ctx context.Context, sc StackContext, defaultCmd string) (GateStatus, error) {
	runs := sc.FlakeRuns
	if runs <= 0 {
		runs = 1
	}
	cmd := strings.TrimSpace(sc.Config.Commands.Integration)
	if cmd == "" {
		cmd = defaultCmd
	}
	for i := 0; i < runs; i++ {
		st, err := runSimpleGate(ctx, sc, cmd, cmd)
		if err != nil {
			return st, fmt.Errorf("integration flake run %d/%d failed: %w", i+1, runs, err)
		}
	}
	return GateStatus{Status: "PASS"}, nil
}

type diffMutateSpec struct {
	ToolName   string
	DefaultCmd string
	FindReport func() string
	Parse      func([]byte, config.MutationConfig) (gates.MutationResult, error)
}

func runDiffMutate(ctx context.Context, sc StackContext, spec diffMutateSpec) (gates.MutationResult, error) {
	if stale := spec.FindReport(); stale != "" {
		_ = os.Remove(stale)
	}
	cmd := strings.TrimSpace(sc.Config.Commands.Mutate)
	if cmd == "" {
		cmd = spec.DefaultCmd
	}
	timeout := time.Duration(sc.Config.Mutation.CampaignTimeoutSeconds) * time.Second
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, timeout, cmd)
	if res.TimedOut {
		mr := gates.EvaluateMutationThresholds(gates.MutationResult{CampaignTimedOut: true}, sc.Config.Mutation)
		if mr.Status != gates.MutationPass {
			return mr, fmt.Errorf("MUTATION_TIMEOUT: %s", mr.Reason)
		}
		return mr, nil
	}
	if reportPath := spec.FindReport(); reportPath != "" {
		if raw, rerr := os.ReadFile(reportPath); rerr == nil && len(raw) > 0 {
			mr, perr := spec.Parse(raw, sc.Config.Mutation)
			if perr != nil {
				return mr, perr
			}
			if mr.Status != gates.MutationPass && mr.Status != gates.MutationNoEligibleMutants {
				return mr, fmt.Errorf("%s: %s", mr.Status, mr.Reason)
			}
			return mr, nil
		}
	}
	if err != nil {
		return gates.MutationResult{Status: gates.MutationParseError}, fmt.Errorf("%s failed: %w\n%s", spec.ToolName, err, string(res.Output))
	}
	return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
}

func gremlinsMapWorkers() int {
	w := runtime.GOMAXPROCS(0)
	if w > 4 {
		return 4
	}
	if w < 1 {
		return 1
	}
	return w
}
