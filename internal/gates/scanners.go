package gates

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/rtam-dev/rtam/containers"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
	"github.com/rtam-dev/rtam/policies"
	"gopkg.in/yaml.v3"
)

// ScannerContext groups common repository, reporting, and container inputs for scanner gates.
type ScannerContext struct {
	RepoRoot      string
	ServiceRelDir string
	ReportsDir    string
	GateImage     string
	CIMode        bool
	Entries       []state.ChangedEntry
}

type containerMount struct {
	hostPath      string
	containerPath string
	readOnly      bool
}

type toolExecSpec struct {
	Resolved      *ResolvedTool
	WorkDir       string
	Mounts        []containerMount
	HostArgs      []string
	ContainerArgs []string
	Stdin         []byte
}

func runResolvedTool(ctx context.Context, spec toolExecSpec) ([]byte, error) {
	stdout, stderr, err := runResolvedToolSplit(ctx, spec)
	if len(stderr) == 0 {
		return stdout, err
	}
	combined := make([]byte, 0, len(stdout)+len(stderr))
	combined = append(combined, stdout...)
	combined = append(combined, stderr...)
	return combined, err
}

func runResolvedToolSplit(ctx context.Context, spec toolExecSpec) ([]byte, []byte, error) {
	if spec.Resolved.Mode == ModeContainer {
		mounts := make([]ContainerMount, 0, len(spec.Mounts))
		for _, m := range spec.Mounts {
			mounts = append(mounts, ContainerMount{
				HostPath: m.hostPath, ContainerPath: m.containerPath,
				ReadOnly: m.readOnly, EnsureDir: !m.readOnly,
			})
		}
		toolName := "scanner"
		if len(spec.ContainerArgs) > 0 {
			toolName = spec.ContainerArgs[0]
		}
		cSpec := ContainerExecSpec{
			Tool: toolName, Runtime: spec.Resolved.ContainerRuntime, Image: spec.Resolved.GateImage,
			Args: spec.ContainerArgs, WorkDir: spec.WorkDir, Mounts: mounts,
			SELinuxSuffix: spec.Resolved.SELinuxSuffix, Stdin: spec.Stdin,
		}
		res, err := ExecContainer(ctx, cSpec)
		if err != nil && IsContainerInfraFailure(res) {
			return res.Stdout, res.Stderr, FormatContainerInfraError(cSpec, res, string(res.Combined()))
		}
		return res.Stdout, res.Stderr, err
	}
	cmd := exec.CommandContext(ctx, spec.Resolved.BinaryPath, spec.HostArgs...)
	if spec.WorkDir != "" {
		cmd.Dir = spec.WorkDir
	}
	if spec.Stdin != nil {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func nonDeletedRepoFiles(entries []state.ChangedEntry) []string {
	var out []string
	for _, e := range entries {
		if e.Status != "D" {
			out = append(out, e.Path)
		}
	}
	sort.Strings(out)
	return out
}

// RunOpenGrep executes OpenGrep using RTAM-authored MIT rules plus any repo-local overrides.
func RunOpenGrep(ctx context.Context, repoRoot, tmpRulesDir, gateImage string, ciMode bool, entries []state.ChangedEntry) error {
	var targets []string
	for _, p := range nonDeletedRepoFiles(entries) {
		if !isEvalFixturePath(repoRoot, p) {
			targets = append(targets, p)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	if err := containers.MaterializeOpenGrepRules(tmpRulesDir, repoRoot); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpRulesDir) }()

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "opengrep"}, gateImage, ciMode)
	if err != nil {
		return err
	}
	hostArgs := append([]string{"scan", "--no-git-ignore", "--config", tmpRulesDir, "--error", "--"}, targets...)
	containerArgs := []string{"opengrep", "scan", "--no-git-ignore", "--config", "/rules", "--error", "--"}
	for _, t := range targets {
		containerArgs = append(containerArgs, "/workspace/"+t)
	}
	out, err := runResolvedTool(ctx, toolExecSpec{
		Resolved:      resolved,
		WorkDir:       containerWorkDir(resolved, repoRoot),
		Mounts:        []containerMount{{repoRoot, "/workspace", true}, {tmpRulesDir, "/rules", true}},
		HostArgs:      hostArgs,
		ContainerArgs: containerArgs,
	})
	if err != nil {
		var infraErr *InfraError
		if errors.As(err, &infraErr) {
			return infraErr
		}
		return fmt.Errorf("OPENGREP_FINDING: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// RunWholeTreeOpenGrep runs embedded MIT + repo-override OpenGrep rules across the full repository.
func RunWholeTreeOpenGrep(ctx context.Context, repoRoot, tmpRulesDir, gateImage string, ciMode bool) error {
	if err := containers.MaterializeOpenGrepRules(tmpRulesDir, repoRoot); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpRulesDir) }()

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "opengrep"}, gateImage, ciMode)
	if err != nil {
		return err
	}
	out, err := runResolvedTool(ctx, toolExecSpec{
		Resolved:      resolved,
		WorkDir:       containerWorkDir(resolved, repoRoot),
		Mounts:        []containerMount{{repoRoot, "/workspace", true}, {tmpRulesDir, "/rules", true}},
		HostArgs:      []string{"scan", "--config", tmpRulesDir, "--error", "--exclude", "evals/cases", "."},
		ContainerArgs: []string{"opengrep", "scan", "--config", "/rules", "--error", "--exclude", "evals/cases", "/workspace"},
	})
	if err != nil {
		var infraErr *InfraError
		if errors.As(err, &infraErr) {
			return infraErr
		}
		return fmt.Errorf("OPENGREP_FINDING: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// RunWholeTreeJSCPD runs copy-paste detection across the whole repository.
func RunWholeTreeJSCPD(ctx context.Context, sc ScannerContext, cfg *config.RepoConfig) (int, error) {
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "jscpd"}, sc.GateImage, sc.CIMode)
	if err != nil {
		return 0, err
	}
	outDir, err := state.MkdirTemp("rtam-jscpd-tree-*")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(outDir) }()
	raw, err := execJSCPD(ctx, resolved, sc, cfg, outDir)
	if err != nil {
		return 0, err
	}
	var report struct {
		Duplicates []json.RawMessage `json:"duplicates"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return 0, fmt.Errorf("parse jscpd report: %w", err)
	}
	return len(report.Duplicates), nil
}

// RunWholeTreeLizard runs complexity checks across the whole repository against the configured ceilings.
// Test paths are skipped unless includeTests is true (matching diff-scoped verify behavior).
func RunWholeTreeLizard(ctx context.Context, sc ScannerContext, cfg *config.RepoConfig, includeTests bool) ([]string, error) {
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "lizard"}, sc.GateImage, sc.CIMode)
	if err != nil {
		return nil, err
	}
	excludes := []string{"*/.git/*", "*/evals/cases/*", "*/node_modules/*", "*/.venv/*", "*/venv/*", "*/vendor/*"}
	for _, d := range cfg.Manifest.ExcludedBuildDirs {
		if d = strings.Trim(filepath.ToSlash(d), "/"); d != "" {
			excludes = append(excludes, "*/"+d+"/*")
		}
	}
	if !includeTests {
		for _, tp := range cfg.TestPaths {
			if tp = strings.TrimSpace(filepath.ToSlash(tp)); tp != "" {
				excludes = append(excludes, "*/"+strings.TrimPrefix(tp, "**/"))
			}
		}
	}
	hostArgs := []string{"-ENS", "--csv"}
	contArgs := []string{"lizard", "-ENS", "--csv"}
	for _, ex := range excludes {
		hostArgs = append(hostArgs, "-x", ex)
		contArgs = append(contArgs, "-x", ex)
	}
	hostArgs = append(hostArgs, ".")
	contArgs = append(contArgs, "/workspace")

	out, err := runResolvedTool(ctx, toolExecSpec{
		Resolved:      resolved,
		WorkDir:       containerWorkDir(resolved, sc.RepoRoot),
		Mounts:        []containerMount{{sc.RepoRoot, "/workspace", true}},
		HostArgs:      hostArgs,
		ContainerArgs: contArgs,
	})
	if err != nil {
		return nil, fmt.Errorf("lizard failed: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	funcs, err := ParseLizardCSV(out)
	if err != nil {
		return nil, err
	}
	res := EvaluateComplexity(nil, funcs, nil, cfg.Quality.Complexity)
	return res.Violations, nil
}

// RunJSCPD executes diff-scoped copy-paste duplication detection over changed non-test source files.
func RunJSCPD(ctx context.Context, sc ScannerContext, cfg *config.RepoConfig, totalChangedNonTestLines int) (*DuplicationResult, error) {
	if cfg.Quality.Duplication.Enabled != nil && !*cfg.Quality.Duplication.Enabled {
		return &DuplicationResult{Status: "SKIPPED"}, nil
	}
	files := ChangedNonTestCodeFiles(cfg.Stack, sc.ServiceRelDir, cfg.TestPaths, sc.Entries)
	if len(files) == 0 {
		return &DuplicationResult{Status: "PASS"}, nil
	}
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "jscpd"}, sc.GateImage, sc.CIMode)
	if err != nil {
		return nil, err
	}
	outDir, err := state.MkdirTemp("rtam-jscpd-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(outDir) }()
	raw, err := execJSCPD(ctx, resolved, sc, cfg, outDir)
	if err != nil {
		return nil, err
	}
	modSet := map[string]bool{}
	for _, f := range files {
		modSet[filepath.ToSlash(f)] = true
	}
	maxClone := cfg.Quality.Duplication.MaxCloneLines
	if maxClone <= 0 {
		maxClone = 25
	}
	maxPct := cfg.Quality.Duplication.MaxDiffPercent
	if maxPct < 0 {
		maxPct = 0
	}
	return ParseJSCPDReport(raw, modSet, maxClone, maxPct, totalChangedNonTestLines)
}

func execJSCPD(ctx context.Context, resolved *ResolvedTool, sc ScannerContext, cfg *config.RepoConfig, outDir string) ([]byte, error) {
	scanHost, scanCont := serviceScanTargets(sc.RepoRoot, sc.ServiceRelDir)
	minLines := cfg.Quality.Duplication.MaxCloneLines
	if minLines <= 0 {
		minLines = 25
	}
	minLinesArg := fmt.Sprintf("%d", minLines)
	hostArgs := []string{"--silent", "--min-lines", minLinesArg, "--reporters", "json", "--output", outDir}
	contArgs := []string{"jscpd", "--silent", "--min-lines", minLinesArg, "--reporters", "json", "--output", "/reports"}
	if ignores := buildJSCPDIgnoreGlobs(cfg); len(ignores) > 0 {
		joined := strings.Join(ignores, ",")
		hostArgs = append(hostArgs, "--ignore", joined)
		contArgs = append(contArgs, "--ignore", joined)
	}
	hostArgs = append(hostArgs, scanHost)
	contArgs = append(contArgs, scanCont)
	out, rerr := runResolvedTool(ctx, toolExecSpec{
		Resolved:      resolved,
		WorkDir:       containerWorkDir(resolved, sc.RepoRoot),
		Mounts:        []containerMount{{sc.RepoRoot, "/workspace", true}, {outDir, "/reports", false}},
		HostArgs:      hostArgs,
		ContainerArgs: contArgs,
	})
	reportPath := filepath.Join(outDir, "jscpd-report.json")
	raw, readErr := os.ReadFile(reportPath)
	if readErr != nil {
		if rerr != nil {
			return nil, fmt.Errorf("jscpd failed: %w\n%s", rerr, strings.TrimSpace(string(out)))
		}
		if os.IsNotExist(readErr) {
			// jscpd exits 0 without writing jscpd-report.json when no files meet --min-lines.
			return []byte(`{"duplicates":[]}`), nil
		}
		return nil, fmt.Errorf("jscpd report missing at %s: %w", reportPath, readErr)
	}
	return raw, nil
}

func serviceScanTargets(repoRoot, serviceRelDir string) (string, string) {
	if serviceRelDir == "" || serviceRelDir == "." {
		return repoRoot, "/workspace"
	}
	return filepath.Join(repoRoot, filepath.FromSlash(serviceRelDir)), "/workspace/" + serviceRelDir
}

func buildJSCPDIgnoreGlobs(cfg *config.RepoConfig) []string {
	globs := []string{"**/.git/**", "**/evals/cases/**", "**/node_modules/**", "**/vendor/**"}
	for _, d := range cfg.Manifest.ExcludedBuildDirs {
		if d = strings.Trim(filepath.ToSlash(d), "/"); d != "" {
			globs = append(globs, "**/"+d+"/**")
		}
	}
	if cfg.Quality.Duplication.IgnoreTestPaths == nil || *cfg.Quality.Duplication.IgnoreTestPaths {
		globs = append(globs, cfg.TestPaths...)
	}
	return globs
}

// RunLizardComplexity runs `lizard -ENS --csv` against changed non-test code files and BASE_SHA baselines.
func RunLizardComplexity(ctx context.Context, scCtx ScannerContext, git *state.GitClient, baseSHA string, cfg *config.RepoConfig, addedLinesByFile map[string]map[int]bool) (*ComplexityResult, error) {
	if cfg.Quality.Complexity.Enabled != nil && !*cfg.Quality.Complexity.Enabled {
		return &ComplexityResult{Status: "SKIPPED"}, nil
	}
	files := ChangedNonTestCodeFiles(cfg.Stack, scCtx.ServiceRelDir, cfg.TestPaths, scCtx.Entries)
	if len(files) == 0 {
		return &ComplexityResult{Status: "PASS"}, nil
	}
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "lizard"}, scCtx.GateImage, scCtx.CIMode)
	if err != nil {
		return nil, err
	}
	curFuncs, err := runLizardOnFiles(ctx, resolved, git.RepoRoot, files)
	if err != nil {
		return nil, err
	}
	baseFuncs := collectBaseLizardFuncs(ctx, resolved, git, baseSHA, files)
	return EvaluateComplexity(baseFuncs, curFuncs, addedLinesByFile, cfg.Quality.Complexity), nil
}

func collectBaseLizardFuncs(ctx context.Context, resolved *ResolvedTool, git *state.GitClient, baseSHA string, files []string) []LizardFunction {
	tmpBase, err := state.MkdirTemp("rtam-lizard-base-*")
	if err != nil {
		return nil
	}
	defer func() { _ = os.RemoveAll(tmpBase) }()
	var baseTargets []string
	for _, f := range files {
		raw, berr := git.ShowFile(ctx, baseSHA, f)
		if berr != nil {
			continue
		}
		dst := filepath.Join(tmpBase, filepath.FromSlash(f))
		if os.MkdirAll(filepath.Dir(dst), state.DirPerm) == nil && os.WriteFile(dst, raw, state.FilePerm) == nil {
			baseTargets = append(baseTargets, f)
		}
	}
	if len(baseTargets) == 0 {
		return nil
	}
	parsed, berr := runLizardOnFiles(ctx, resolved, tmpBase, baseTargets)
	if berr != nil {
		return nil
	}
	return parsed
}

func runLizardOnFiles(ctx context.Context, resolved *ResolvedTool, rootDir string, relFiles []string) ([]LizardFunction, error) {
	hostArgs := append([]string{"-ENS", "--csv", "--"}, relFiles...)
	contArgs := []string{"lizard", "-ENS", "--csv", "--"}
	for _, f := range relFiles {
		contArgs = append(contArgs, "/workspace/"+f)
	}
	out, err := runResolvedTool(ctx, toolExecSpec{
		Resolved:      resolved,
		WorkDir:       containerWorkDir(resolved, rootDir),
		Mounts:        []containerMount{{rootDir, "/workspace", true}},
		HostArgs:      hostArgs,
		ContainerArgs: contArgs,
	})
	if err != nil {
		return nil, fmt.Errorf("lizard failed: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	funcs, perr := ParseLizardCSV(out)
	if perr != nil {
		return nil, perr
	}
	for i := range funcs {
		funcs[i].File = strings.TrimPrefix(funcs[i].File, "/workspace/")
	}
	return funcs, nil
}

// RunOSVAndLicenses runs osv-scanner (vulnerabilities + CycloneDX SBOM) and conftest licenses.rego.
func RunOSVAndLicenses(ctx context.Context, sc ScannerContext, tmpPolicyDir, reportsDir string, lockfileGlobs []string, onlyWhenLockfilesChanged bool) (string, error) {
	changedLocks := matchingLockfiles(sc.Entries, sc.ServiceRelDir, lockfileGlobs)
	if onlyWhenLockfilesChanged && len(changedLocks) == 0 {
		return "", nil
	}
	osvRes, err := ResolveTool(ctx, ToolSpec{Name: "osv-scanner"}, sc.GateImage, sc.CIMode)
	if err != nil {
		return "", err
	}
	confRes, err := ResolveTool(ctx, ToolSpec{Name: "conftest"}, sc.GateImage, sc.CIMode)
	if err != nil {
		return "", err
	}
	if err := policies.MaterializeEffective(tmpPolicyDir, sc.RepoRoot); err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpPolicyDir) }()

	lHost, lCont := buildOSVScopeArgs(sc.RepoRoot, sc.ServiceRelDir, changedLocks)
	if len(lHost) == 0 {
		return "", nil
	}
	return evalOSVAndSBOM(ctx, osvSBOMReq{
		OSVRes: osvRes, ConfRes: confRes, Scanner: sc,
		PolicyDir: tmpPolicyDir, ReportsDir: reportsDir, HostArgs: lHost, ContArgs: lCont,
	})
}

type osvSBOMReq struct {
	OSVRes     *ResolvedTool
	ConfRes    *ResolvedTool
	Scanner    ScannerContext
	PolicyDir  string
	ReportsDir string
	HostArgs   []string
	ContArgs   []string
}

func matchingChangedFiles(entries []state.ChangedEntry, serviceRelDir string, globs []string) []string {
	var out []string
	for _, e := range entries {
		if e.Status == "D" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(globs, rel) {
			out = append(out, e.Path)
		}
	}
	return out
}

func matchingLockfiles(entries []state.ChangedEntry, serviceRelDir string, globs []string) []string {
	return matchingChangedFiles(entries, serviceRelDir, globs)
}

func buildOSVScopeArgs(repoRoot, serviceRelDir string, changedLocks []string) ([]string, []string) {
	if len(changedLocks) > 0 {
		var h, c []string
		seen := make(map[string]bool, len(changedLocks))
		for _, lf := range changedLocks {
			target := normalizeOSVLockfile(repoRoot, lf)
			if target == "" || seen[target] {
				continue
			}
			seen[target] = true
			h = append(h, "-L", target)
			c = append(c, "-L", "/workspace/"+target)
		}
		return h, c
	}
	target := "."
	if serviceRelDir != "" && serviceRelDir != "." {
		target = serviceRelDir
	}
	return []string{"-r", target}, []string{"-r", "/workspace/" + target}
}

func normalizeOSVLockfile(repoRoot, relPath string) string {
	slash := filepath.ToSlash(relPath)
	if filepath.Base(slash) != "go.sum" {
		return slash
	}
	dir := filepath.ToSlash(filepath.Dir(slash))
	candidate := "go.mod"
	if dir != "." && dir != "" {
		candidate = dir + "/go.mod"
	}
	if repoRoot != "" {
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(candidate))); err != nil {
			return ""
		}
	}
	return candidate
}

func evalOSVAndSBOM(ctx context.Context, r osvSBOMReq) (string, error) {
	mounts := []containerMount{{r.Scanner.RepoRoot, "/workspace", true}}
	wd := containerWorkDir(r.OSVRes, r.Scanner.RepoRoot)
	var (
		wg         sync.WaitGroup
		vulnOut    []byte
		vulnStderr []byte
		vulnErr    error
		sbomOut    []byte
		sbomStderr []byte
		sbomErr    error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		vulnOut, vulnStderr, vulnErr = runResolvedToolSplit(ctx, toolExecSpec{
			Resolved: r.OSVRes, WorkDir: wd, Mounts: mounts,
			HostArgs:      append([]string{"scan", "--format", "json"}, r.HostArgs...),
			ContainerArgs: append([]string{"osv-scanner", "scan", "--format", "json"}, r.ContArgs...),
		})
	}()
	go func() {
		defer wg.Done()
		sbomOut, sbomStderr, sbomErr = runResolvedToolSplit(ctx, toolExecSpec{
			Resolved: r.OSVRes, WorkDir: wd, Mounts: mounts,
			HostArgs:      append([]string{"scan", "--format", "cyclonedx-1-5"}, r.HostArgs...),
			ContainerArgs: append([]string{"osv-scanner", "scan", "--format", "cyclonedx-1-5"}, r.ContArgs...),
		})
	}()
	wg.Wait()
	if r.ReportsDir != "" && len(bytes.TrimSpace(sbomOut)) > 0 {
		if werr := os.WriteFile(filepath.Join(r.ReportsDir, "sbom.cdx.json"), sbomOut, state.FilePerm); werr != nil {
			return "", werr
		}
	}
	if len(bytes.TrimSpace(sbomOut)) == 0 && sbomErr != nil && len(bytes.TrimSpace(sbomStderr)) > 0 {
		sbomErr = fmt.Errorf("%w: %s", sbomErr, strings.TrimSpace(string(sbomStderr)))
	}
	licErr := verifySBOMLicenses(ctx, r.ConfRes, r.PolicyDir, sbomOut, sbomErr)
	summary := fmt.Sprintf("osv_ok=%v license_ok=%v", vulnErr == nil, licErr == nil)
	if vulnErr != nil {
		var infraErr *InfraError
		if errors.As(vulnErr, &infraErr) {
			return summary, infraErr
		}
		msg := strings.TrimSpace(string(append(bytes.Clone(vulnOut), vulnStderr...)))
		if msg == "" {
			msg = vulnErr.Error()
		}
		return summary, fmt.Errorf("OSV_VULNERABILITY_FOUND: %s", msg)
	}
	if licErr != nil {
		return summary, licErr
	}
	return summary, nil
}

func verifySBOMLicenses(ctx context.Context, confRes *ResolvedTool, tmpPolicyDir string, sbomOut []byte, sbomErr error) error {
	if len(bytes.TrimSpace(sbomOut)) == 0 {
		if sbomErr != nil {
			var infraErr *InfraError
			if errors.As(sbomErr, &infraErr) {
				return infraErr
			}
			return fmt.Errorf("osv-scanner SBOM failed: %w", sbomErr)
		}
		return nil
	}
	cOut, cerr := runResolvedTool(ctx, toolExecSpec{
		Resolved:      confRes,
		Mounts:        []containerMount{{tmpPolicyDir, "/policies", true}},
		HostArgs:      []string{"test", "--parser", "json", "-p", tmpPolicyDir, "-"},
		ContainerArgs: []string{"conftest", "test", "--parser", "json", "-p", "/policies", "-"},
		Stdin:         sbomOut,
	})
	if cerr != nil {
		var infraErr *InfraError
		if errors.As(cerr, &infraErr) {
			return infraErr
		}
		return fmt.Errorf("OPA_POLICY_VIOLATION (licenses): %s", strings.TrimSpace(string(cOut)))
	}
	return nil
}

// RunInfraPolicy checks changed files matching infra_paths against materialized OPA/Conftest policies
// (k8s_terraform.rego, dockerfile.rego, and any repo policies/incident-rules/*.rego overlays).
func RunInfraPolicy(ctx context.Context, sc ScannerContext, tmpPolicyDir string, infraPaths []string) error {
	if len(infraPaths) == 0 {
		return nil
	}
	targets := matchingInfraFiles(sc.Entries, sc.ServiceRelDir, infraPaths)
	if len(targets) == 0 {
		return nil
	}
	resolved, err := ResolveTool(ctx, ToolSpec{Name: "conftest"}, sc.GateImage, sc.CIMode)
	if err != nil {
		return err
	}
	if err := policies.MaterializeEffective(tmpPolicyDir, sc.RepoRoot); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpPolicyDir) }()

	hclFiles, dfFiles, yamlFiles := classifyInfraTargets(targets)
	if len(hclFiles) > 0 {
		if err := evalConftestParserBatch(ctx, conftestBatchReq{Resolved: resolved, RepoRoot: sc.RepoRoot, PolicyDir: tmpPolicyDir, RelPaths: hclFiles, Parser: "hcl2", PolicyFile: "k8s_terraform.rego"}); err != nil {
			return err
		}
	}
	if len(dfFiles) > 0 {
		if err := evalConftestParserBatch(ctx, conftestBatchReq{Resolved: resolved, RepoRoot: sc.RepoRoot, PolicyDir: tmpPolicyDir, RelPaths: dfFiles, Parser: "dockerfile", PolicyFile: "dockerfile.rego"}); err != nil {
			return err
		}
	}
	for _, relPath := range yamlFiles {
		if err := evalYAMLInfraFile(ctx, resolved, sc.RepoRoot, tmpPolicyDir, relPath); err != nil {
			return err
		}
	}
	return nil
}

func classifyInfraTargets(targets []string) (hclFiles, dfFiles, yamlFiles []string) {
	for _, relPath := range targets {
		base := strings.ToLower(filepath.Base(relPath))
		ext := strings.ToLower(filepath.Ext(relPath))
		switch {
		case ext == ".tf" || ext == ".tfvars" || ext == ".hcl":
			hclFiles = append(hclFiles, relPath)
		case base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") || base == "containerfile" || strings.HasPrefix(base, "containerfile."):
			dfFiles = append(dfFiles, relPath)
		case ext == ".yaml" || ext == ".yml" || ext == ".json":
			yamlFiles = append(yamlFiles, relPath)
		}
	}
	return hclFiles, dfFiles, yamlFiles
}

func matchingInfraFiles(entries []state.ChangedEntry, serviceRelDir string, infraPaths []string) []string {
	return matchingChangedFiles(entries, serviceRelDir, infraPaths)
}

type conftestBatchReq struct {
	Resolved   *ResolvedTool
	RepoRoot   string
	PolicyDir  string
	RelPaths   []string
	Parser     string
	PolicyFile string
}

func evalConftestParserBatch(ctx context.Context, req conftestBatchReq) error {
	mounts := []containerMount{{req.RepoRoot, "/workspace", true}, {req.PolicyDir, "/policies", true}}
	hostArgs := []string{"test", "--parser", req.Parser, "-p", req.PolicyDir}
	contArgs := []string{"conftest", "test", "--parser", req.Parser, "-p", "/policies"}
	for _, rel := range req.RelPaths {
		hostArgs = append(hostArgs, filepath.Join(req.RepoRoot, filepath.FromSlash(rel)))
		contArgs = append(contArgs, "/workspace/"+filepath.ToSlash(rel))
	}
	out, rerr := runResolvedTool(ctx, toolExecSpec{
		Resolved:      req.Resolved,
		Mounts:        mounts,
		HostArgs:      hostArgs,
		ContainerArgs: contArgs,
	})
	if rerr != nil {
		var infraErr *InfraError
		if errors.As(rerr, &infraErr) {
			return infraErr
		}
		return fmt.Errorf("OPA_POLICY_VIOLATION (%s): %s", strings.Join(req.RelPaths, ","), strings.TrimSpace(string(out)))
	}
	return nil
}

func evalYAMLInfraFile(ctx context.Context, resolved *ResolvedTool, repoRoot, tmpPolicyDir, relPath string) error {
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	if err != nil {
		return err
	}
	docs, err := decodeInfraDocuments(raw)
	if err != nil {
		return fmt.Errorf("INFRA_PARSE_ERROR (%s): %w", relPath, err)
	}
	mounts := []containerMount{{tmpPolicyDir, "/policies", true}}
	for _, doc := range docs {
		jsonBytes, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		out, rerr := runResolvedTool(ctx, toolExecSpec{
			Resolved:      resolved,
			Mounts:        mounts,
			HostArgs:      []string{"test", "--parser", "json", "-p", tmpPolicyDir, "-"},
			ContainerArgs: []string{"conftest", "test", "--parser", "json", "-p", "/policies", "-"},
			Stdin:         jsonBytes,
		})
		if rerr != nil {
			var infraErr *InfraError
			if errors.As(rerr, &infraErr) {
				return infraErr
			}
			return fmt.Errorf("OPA_POLICY_VIOLATION (%s): %s", relPath, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func containerWorkDir(resolved *ResolvedTool, hostDir string) string {
	if resolved.Mode == ModeContainer {
		return "/workspace"
	}
	return hostDir
}

func decodeInfraDocuments(raw []byte) ([]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []any
	for {
		var doc any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc != nil {
			docs = append(docs, doc)
		}
	}
	return docs, nil
}
