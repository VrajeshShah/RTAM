package gates

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/containers"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
	"github.com/rtam-dev/rtam/policies"
	"gopkg.in/yaml.v3"
)

type containerMount struct {
	hostPath      string
	containerPath string
	readOnly      bool
}

// runResolvedTool runs a host binary or its container fallback uniformly with optional stdin.
func runResolvedTool(
	ctx context.Context,
	resolved *ResolvedTool,
	workDir string,
	mounts []containerMount,
	hostArgs []string,
	containerArgs []string,
	stdin []byte,
) ([]byte, error) {
	var cmd *exec.Cmd
	if resolved.Mode == ModeContainer {
		args := []string{"run", "--rm"}
		if stdin != nil {
			args = append(args, "-i")
		}
		if workDir != "" {
			args = append(args, "-w", workDir)
		}
		for _, m := range mounts {
			mode := ":rw"
			if m.readOnly {
				mode = ":ro"
			}
			args = append(args, "-v", fmt.Sprintf("%s:%s%s%s", m.hostPath, m.containerPath, mode, resolved.SELinuxSuffix))
		}
		args = append(args, resolved.GateImage)
		args = append(args, containerArgs...)
		cmd = exec.CommandContext(ctx, resolved.ContainerRuntime, args...)
	} else {
		cmd = exec.CommandContext(ctx, resolved.BinaryPath, hostArgs...)
		if workDir != "" {
			cmd.Dir = workDir
		}
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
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
func RunOpenGrep(
	ctx context.Context,
	repoRoot, tmpRulesDir, gateImage string,
	ciMode bool,
	entries []state.ChangedEntry,
) error {
	targets := nonDeletedRepoFiles(entries)
	if len(targets) == 0 {
		return nil
	}
	if err := containers.MaterializeOpenGrepRules(tmpRulesDir, repoRoot); err != nil {
		return err
	}
	defer os.RemoveAll(tmpRulesDir)

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "opengrep"}, gateImage, ciMode)
	if err != nil {
		return err
	}

	hostArgs := append([]string{"scan", "--config", tmpRulesDir, "--error", "--quiet", "--"}, targets...)
	containerArgs := []string{"opengrep", "scan", "--config", "/rules", "--error", "--quiet", "--"}
	for _, t := range targets {
		containerArgs = append(containerArgs, "/workspace/"+t)
	}
	mounts := []containerMount{
		{hostPath: repoRoot, containerPath: "/workspace", readOnly: true},
		{hostPath: tmpRulesDir, containerPath: "/rules", readOnly: true},
	}
	workDir := repoRoot
	if resolved.Mode == ModeContainer {
		workDir = "/workspace"
	}
	out, err := runResolvedTool(ctx, resolved, workDir, mounts, hostArgs, containerArgs, nil)
	if err != nil {
		return fmt.Errorf("OPENGREP_FINDING: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// RunJSCPD executes diff-scoped copy-paste duplication detection over changed non-test source files.
func RunJSCPD(
	ctx context.Context,
	repoRoot, serviceRelDir, reportsDir, gateImage string,
	ciMode bool,
	cfg *config.RepoConfig,
	entries []state.ChangedEntry,
	totalChangedNonTestLines int,
) (*DuplicationResult, error) {
	if cfg.Quality.Duplication.Enabled != nil && !*cfg.Quality.Duplication.Enabled {
		return &DuplicationResult{Status: "SKIPPED"}, nil
	}
	files := ChangedNonTestCodeFiles(cfg.Stack, serviceRelDir, cfg.TestPaths, entries)
	if len(files) == 0 {
		return &DuplicationResult{Status: "PASS"}, nil
	}

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "jscpd"}, gateImage, ciMode)
	if err != nil {
		return nil, err
	}

	outDir := filepath.Join(reportsDir, "jscpd")
	if err := os.MkdirAll(outDir, state.DirPerm); err != nil {
		return nil, err
	}

	scanTargetHost := repoRoot
	if serviceRelDir != "" && serviceRelDir != "." {
		scanTargetHost = filepath.Join(repoRoot, filepath.FromSlash(serviceRelDir))
	}
	scanTargetContainer := "/workspace"
	if serviceRelDir != "" && serviceRelDir != "." {
		scanTargetContainer = "/workspace/" + serviceRelDir
	}

	var ignoreGlobs []string
	for _, d := range cfg.Manifest.ExcludedBuildDirs {
		d = strings.Trim(filepath.ToSlash(d), "/")
		if d != "" {
			ignoreGlobs = append(ignoreGlobs, "**/"+d+"/**")
		}
	}
	if cfg.Quality.Duplication.IgnoreTestPaths == nil || *cfg.Quality.Duplication.IgnoreTestPaths {
		ignoreGlobs = append(ignoreGlobs, cfg.TestPaths...)
	}

	hostArgs := []string{"--silent", "--reporters", "json", "--output", outDir}
	containerArgs := []string{"jscpd", "--silent", "--reporters", "json", "--output", "/reports"}
	if len(ignoreGlobs) > 0 {
		joined := strings.Join(ignoreGlobs, ",")
		hostArgs = append(hostArgs, "--ignore", joined)
		containerArgs = append(containerArgs, "--ignore", joined)
	}
	hostArgs = append(hostArgs, scanTargetHost)
	containerArgs = append(containerArgs, scanTargetContainer)
	mounts := []containerMount{
		{hostPath: repoRoot, containerPath: "/workspace", readOnly: true},
		{hostPath: outDir, containerPath: "/reports", readOnly: false},
	}
	workDir := repoRoot
	if resolved.Mode == ModeContainer {
		workDir = "/workspace"
	}
	out, rerr := runResolvedTool(ctx, resolved, workDir, mounts, hostArgs, containerArgs, nil)
	reportPath := filepath.Join(outDir, "jscpd-report.json")
	raw, readErr := os.ReadFile(reportPath)
	if readErr != nil {
		if rerr != nil {
			return nil, fmt.Errorf("jscpd failed: %w\n%s", rerr, strings.TrimSpace(string(out)))
		}
		return nil, fmt.Errorf("jscpd report missing at %s: %w", reportPath, readErr)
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

// RunLizardComplexity runs `lizard -ENS --csv` against changed non-test code files and BASE_SHA baselines.
func RunLizardComplexity(
	ctx context.Context,
	git *state.GitClient,
	baseSHA, serviceRelDir, gateImage string,
	ciMode bool,
	cfg *config.RepoConfig,
	entries []state.ChangedEntry,
	addedLinesByFile map[string]map[int]bool,
) (*ComplexityResult, error) {
	if cfg.Quality.Complexity.Enabled != nil && !*cfg.Quality.Complexity.Enabled {
		return &ComplexityResult{Status: "SKIPPED"}, nil
	}
	files := ChangedNonTestCodeFiles(cfg.Stack, serviceRelDir, cfg.TestPaths, entries)
	if len(files) == 0 {
		return &ComplexityResult{Status: "PASS"}, nil
	}

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "lizard"}, gateImage, ciMode)
	if err != nil {
		return nil, err
	}

	curFuncs, err := runLizardOnFiles(ctx, resolved, git.RepoRoot, files)
	if err != nil {
		return nil, err
	}

	// Materialize BASE_SHA versions of modified files in a temp dir for Legacy Non-Regression.
	var baseFuncs []LizardFunction
	tmpBase, err := os.MkdirTemp("", "rtam-lizard-base-*")
	if err == nil {
		defer os.RemoveAll(tmpBase)
		var baseTargets []string
		for _, f := range files {
			raw, berr := git.ShowFile(ctx, baseSHA, f)
			if berr != nil {
				continue
			}
			dst := filepath.Join(tmpBase, filepath.FromSlash(f))
			if mkErr := os.MkdirAll(filepath.Dir(dst), state.DirPerm); mkErr == nil {
				if wErr := os.WriteFile(dst, raw, state.FilePerm); wErr == nil {
					baseTargets = append(baseTargets, f)
				}
			}
		}
		if len(baseTargets) > 0 {
			if parsed, berr := runLizardOnFiles(ctx, resolved, tmpBase, baseTargets); berr == nil {
				baseFuncs = parsed
			}
		}
	}

	return EvaluateComplexity(baseFuncs, curFuncs, addedLinesByFile, cfg.Quality.Complexity), nil
}

func runLizardOnFiles(ctx context.Context, resolved *ResolvedTool, rootDir string, relFiles []string) ([]LizardFunction, error) {
	hostArgs := append([]string{"-ENS", "--csv", "--"}, relFiles...)
	containerArgs := []string{"lizard", "-ENS", "--csv", "--"}
	for _, f := range relFiles {
		containerArgs = append(containerArgs, "/workspace/"+f)
	}
	mounts := []containerMount{{hostPath: rootDir, containerPath: "/workspace", readOnly: true}}
	workDir := rootDir
	if resolved.Mode == ModeContainer {
		workDir = "/workspace"
	}
	out, err := runResolvedTool(ctx, resolved, workDir, mounts, hostArgs, containerArgs, nil)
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
func RunOSVAndLicenses(
	ctx context.Context,
	repoRoot, serviceRelDir, tmpPolicyDir, reportsDir, gateImage string,
	ciMode bool,
	entries []state.ChangedEntry,
	lockfileGlobs []string,
	onlyWhenLockfilesChanged bool,
) (string, error) {
	var changedLocks []string
	for _, e := range entries {
		if e.Status == "D" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(lockfileGlobs, rel) {
			changedLocks = append(changedLocks, e.Path)
		}
	}
	if onlyWhenLockfilesChanged && len(changedLocks) == 0 {
		return "", nil
	}

	osvResolved, err := ResolveTool(ctx, ToolSpec{Name: "osv-scanner"}, gateImage, ciMode)
	if err != nil {
		return "", err
	}
	conftestResolved, err := ResolveTool(ctx, ToolSpec{Name: "conftest"}, gateImage, ciMode)
	if err != nil {
		return "", err
	}
	if err := policies.MaterializeEffective(tmpPolicyDir, repoRoot); err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpPolicyDir)

	var lockFlagsHost, lockFlagsContainer []string
	if len(changedLocks) > 0 {
		for _, lf := range changedLocks {
			lockFlagsHost = append(lockFlagsHost, "-L", lf)
			lockFlagsContainer = append(lockFlagsContainer, "-L", "/workspace/"+lf)
		}
	} else {
		target := "."
		if serviceRelDir != "" && serviceRelDir != "." {
			target = serviceRelDir
		}
		lockFlagsHost = []string{"-r", target}
		lockFlagsContainer = []string{"-r", "/workspace/" + target}
	}

	mounts := []containerMount{{hostPath: repoRoot, containerPath: "/workspace", readOnly: true}}
	workDir := repoRoot
	if osvResolved.Mode == ModeContainer {
		workDir = "/workspace"
	}

	// 1. Vulnerability check.
	vulnHost := append([]string{"scan", "--format", "json"}, lockFlagsHost...)
	vulnContainer := append([]string{"osv-scanner", "scan", "--format", "json"}, lockFlagsContainer...)
	vulnOut, vulnErr := runResolvedTool(ctx, osvResolved, workDir, mounts, vulnHost, vulnContainer, nil)

	// 2. CycloneDX 1.5 SBOM -> licenses.rego via Conftest.
	sbomHost := append([]string{"scan", "--format", "cyclonedx-1-5"}, lockFlagsHost...)
	sbomContainer := append([]string{"osv-scanner", "scan", "--format", "cyclonedx-1-5"}, lockFlagsContainer...)
	sbomOut, sbomErr := runResolvedTool(ctx, osvResolved, workDir, mounts, sbomHost, sbomContainer, nil)
	if reportsDir != "" && len(sbomOut) > 0 {
		_ = os.WriteFile(filepath.Join(reportsDir, "sbom.cdx.json"), sbomOut, state.FilePerm)
	}

	var licenseErr error
	if len(bytes.TrimSpace(sbomOut)) > 0 {
		polMounts := []containerMount{{hostPath: tmpPolicyDir, containerPath: "/policies", readOnly: true}}
		cOut, cerr := runResolvedTool(
			ctx,
			conftestResolved,
			"",
			polMounts,
			[]string{"test", "--parser", "json", "-p", filepath.Join(tmpPolicyDir, "licenses.rego"), "-"},
			[]string{"conftest", "test", "--parser", "json", "-p", "/policies/licenses.rego", "-"},
			sbomOut,
		)
		if cerr != nil {
			licenseErr = fmt.Errorf("OPA_POLICY_VIOLATION (licenses): %s", strings.TrimSpace(string(cOut)))
		}
	} else if sbomErr != nil {
		licenseErr = fmt.Errorf("osv-scanner SBOM failed: %w", sbomErr)
	}

	summary := fmt.Sprintf("osv_ok=%v license_ok=%v", vulnErr == nil, licenseErr == nil)
	if vulnErr != nil {
		return summary, fmt.Errorf("OSV_VULNERABILITY_FOUND: %s", strings.TrimSpace(string(vulnOut)))
	}
	if licenseErr != nil {
		return summary, licenseErr
	}
	return summary, nil
}

// RunInfraPolicy checks changed files matching infra_paths against k8s_terraform.rego via Conftest.
func RunInfraPolicy(
	ctx context.Context,
	repoRoot, serviceRelDir, tmpPolicyDir, gateImage string,
	ciMode bool,
	entries []state.ChangedEntry,
	infraPaths []string,
) error {
	if len(infraPaths) == 0 {
		return nil
	}
	var targets []string
	for _, e := range entries {
		if e.Status == "D" {
			continue
		}
		rel := e.Path
		if stripped, ok := config.StripServiceRelDir(e.Path, serviceRelDir); ok {
			rel = stripped
		}
		if config.MatchesAny(infraPaths, rel) {
			targets = append(targets, e.Path)
		}
	}
	if len(targets) == 0 {
		return nil
	}

	resolved, err := ResolveTool(ctx, ToolSpec{Name: "conftest"}, gateImage, ciMode)
	if err != nil {
		return err
	}
	if err := policies.MaterializeEffective(tmpPolicyDir, repoRoot); err != nil {
		return err
	}
	defer os.RemoveAll(tmpPolicyDir)

	mounts := []containerMount{{hostPath: tmpPolicyDir, containerPath: "/policies", readOnly: true}}
	for _, relPath := range targets {
		ext := strings.ToLower(filepath.Ext(relPath))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			// Skip non-YAML/JSON infra files (e.g. HCL .tf) rather than crashing YAML decode.
			continue
		}
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
		if err != nil {
			return err
		}
		docs, err := decodeInfraDocuments(raw)
		if err != nil {
			return fmt.Errorf("INFRA_PARSE_ERROR (%s): %w", relPath, err)
		}
		for _, doc := range docs {
			jsonBytes, err := json.Marshal(doc)
			if err != nil {
				return err
			}
			out, rerr := runResolvedTool(
				ctx,
				resolved,
				"",
				mounts,
				[]string{"test", "--parser", "json", "-p", filepath.Join(tmpPolicyDir, "k8s_terraform.rego"), "-"},
				[]string{"conftest", "test", "--parser", "json", "-p", "/policies/k8s_terraform.rego", "-"},
				jsonBytes,
			)
			if rerr != nil {
				return fmt.Errorf("OPA_POLICY_VIOLATION (%s): %s", relPath, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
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
