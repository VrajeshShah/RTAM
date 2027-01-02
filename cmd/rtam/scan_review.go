package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/engine"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/gates/stacks"
	"github.com/rtam-dev/rtam/internal/state"
)

func defaultGateImage() string {
	return gates.DefaultImageForRole(gates.ImageRoleCore, engine.RTAMVersion)
}

// ScanCheckResult holds the outcome of a single whole-repo read-only check.
type ScanCheckResult struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // PASS | FAIL | SKIPPED
	Summary string   `json:"summary,omitempty"`
	Details []string `json:"details,omitempty"`
}

// ScanReport summarizes a zero-diff, read-only whole-repo scan.
type ScanReport struct {
	Root   string            `json:"root"`
	Stack  string            `json:"stack,omitempty"`
	Status string            `json:"status"` // PASS | FAIL
	Checks []ScanCheckResult `json:"checks"`
}

type scanCLIOpts struct {
	Root             string
	StackOverride    string
	GateImage        string
	StrictComplexity bool
	IncludeTests     bool
	DebtOnly         bool
	JSONOut          bool
}

func cmdScan(ctx context.Context, args []string) error {
	opts, err := parseScanArgs(args)
	if err != nil {
		return err
	}
	absRoot, err := filepath.Abs(opts.Root)
	if err != nil {
		return err
	}
	if opts.DebtOnly {
		return runScanDebt(absRoot, opts.JSONOut)
	}
	cfg, serviceRelDir := loadScanConfig(ctx, absRoot, opts)
	if opts.StrictComplexity {
		cfg.Quality.Complexity.MaxFunctionNLOC = 60
	}
	tmpDir, err := state.MkdirTemp("rtam-scan-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	reportsDir := filepath.Join(tmpDir, "reports")
	if err := os.MkdirAll(reportsDir, state.DirPerm); err != nil {
		return err
	}

	report := runWholeRepoChecks(ctx, scanRunReq{
		Root: absRoot, ServiceRelDir: serviceRelDir, TmpDir: tmpDir, ReportsDir: reportsDir,
		Config: &cfg, IncludeTests: opts.IncludeTests,
	})
	if opts.JSONOut {
		if err := printJSON(report); err != nil {
			return err
		}
	} else {
		fmt.Print(renderScanMarkdown(report))
	}
	if report.Status != "PASS" {
		return errors.New("SCAN_FAILED: one or more whole-repo checks reported findings")
	}
	return nil
}

func parseScanArgs(args []string) (scanCLIOpts, error) {
	fsFlags := flag.NewFlagSet("scan", flag.ContinueOnError)
	root := fsFlags.String("root", ".", "repository or service directory to scan")
	stackFlag := fsFlags.String("stack", "", "override stack detection: go|python|dotnet|java|typescript")
	gateImage := fsFlags.String("gate-image", "", "override gate-runner container image")
	strictComp := fsFlags.Bool("strict-complexity", false, "enforce NASA-inspired 60 NLOC function ceiling")
	includeTests := fsFlags.Bool("include-tests", false, "include test_paths in whole-repo complexity checks")
	debtOnly := fsFlags.Bool("debt", false, "read-only scan for TODO/FIXME/HACK markers (no Docker required)")
	jsonOut := fsFlags.Bool("json", false, "emit JSON report")
	if err := fsFlags.Parse(args); err != nil {
		return scanCLIOpts{}, err
	}
	return scanCLIOpts{
		Root: *root, StackOverride: strings.TrimSpace(*stackFlag),
		GateImage: strings.TrimSpace(*gateImage), StrictComplexity: *strictComp,
		IncludeTests: *includeTests, DebtOnly: *debtOnly, JSONOut: *jsonOut,
	}, nil
}

func runScanDebt(absRoot string, jsonOut bool) error {
	items := gates.ScanDebt(absRoot)
	if jsonOut {
		return printJSON(map[string]any{"root": absRoot, "count": len(items), "items": items})
	}
	if len(items) == 0 {
		fmt.Printf("No TODO/FIXME/HACK markers found in %s\n", absRoot)
		return nil
	}
	fmt.Printf("Debt markers in %s (%d):\n", absRoot, len(items))
	for _, it := range items {
		fmt.Printf("  %s:%d [%s] %s\n", it.Path, it.Line, it.Marker, it.Text)
	}
	return nil
}

func loadScanConfig(ctx context.Context, absRoot string, opts scanCLIOpts) (config.RepoConfig, string) {
	repoRoot := absRoot
	if gc, err := state.NewGitClient(ctx, absRoot); err == nil {
		repoRoot = gc.RepoRoot
	}
	if loaded, err := config.DiscoverAndLoad(absRoot, absRoot, repoRoot); err == nil {
		cfg := loaded.Config
		if opts.StackOverride != "" {
			cfg.Stack = opts.StackOverride
		}
		if opts.GateImage != "" {
			cfg.GateImages.Core = opts.GateImage
		}
		if cfg.GateImages.Core == "" {
			cfg.GateImages.Core = defaultGateImage()
		}
		return cfg, loaded.ServiceRelDir
	}
	stack := opts.StackOverride
	if stack == "" {
		stack = detectStackFromDir(absRoot)
	}
	gateImg := opts.GateImage
	if gateImg == "" {
		gateImg = defaultGateImage()
	}
	enabled := true
	return config.RepoConfig{
		SchemaVersion: 1,
		Stack:         stack,
		GateImages:    config.GateImagesConfig{Core: gateImg},
		TestPaths:     defaultTestPathsForStack(stack),
		Manifest:      config.ManifestConfig{ExcludedBuildDirs: config.DefaultExcludedBuildDirs[stack]},
		Quality: config.QualityConfig{
			Duplication: config.DuplicationConfig{Enabled: &enabled, MaxCloneLines: 25, MaxDiffPercent: 5, IgnoreTestPaths: &enabled},
			Complexity:  config.ComplexityConfig{Enabled: &enabled, MaxCCN: 15, MaxNestingDepth: 4, MaxFunctionNLOC: 80, MaxParameters: 6},
		},
	}, "."
}

func detectStackFromDir(dir string) string {
	if hasAnyFile(dir, "go.mod") {
		return "go"
	}
	if hasAnyFile(dir, "pyproject.toml", "requirements.txt", "setup.py") {
		return "python"
	}
	if hasAnyFile(dir, "pom.xml", "build.gradle", "build.gradle.kts") {
		return "java"
	}
	if hasGlobMatch(dir, "*.csproj") || hasGlobMatch(dir, "*.sln") {
		return "dotnet"
	}
	if hasAnyFile(dir, "tsconfig.json", "package.json") {
		return "typescript"
	}
	return ""
}

func hasAnyFile(dir string, names ...string) bool {
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

func hasGlobMatch(dir, pattern string) bool {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	return err == nil && len(matches) > 0
}

func defaultTestPathsForStack(stack string) []string {
	switch stack {
	case "go":
		return []string{"**/*_test.go"}
	case "python":
		return []string{"tests/**", "**/test_*.py"}
	case "dotnet":
		return []string{"**/*.Tests/**"}
	case "java":
		return []string{"**/src/test/**"}
	case "typescript":
		return []string{"**/*.test.ts", "**/*.spec.ts", "**/*.test.tsx", "**/*.spec.tsx", "**/*.test.js", "**/*.spec.js", "**/__tests__/**"}
	default:
		return nil
	}
}

type scanRunReq struct {
	Root          string
	ServiceRelDir string
	TmpDir        string
	ReportsDir    string
	Config        *config.RepoConfig
	IncludeTests  bool
}

func runWholeRepoChecks(ctx context.Context, req scanRunReq) ScanReport {
	sc := gates.ScannerContext{
		RepoRoot: req.Root, ServiceRelDir: req.ServiceRelDir, ReportsDir: req.ReportsDir, GateImage: req.Config.CoreImage(),
	}
	results := make([]ScanCheckResult, 5)
	var stackResults []ScanCheckResult
	var wg sync.WaitGroup
	wg.Add(6)
	go func() { defer wg.Done(); results[0] = runScanGitleaks(ctx, req.Root, req.Config.CoreImage()) }()
	go func() {
		defer wg.Done()
		results[1] = runScanOpenGrep(ctx, req.Root, filepath.Join(req.TmpDir, "og-rules"), req.Config.CoreImage())
	}()
	go func() {
		defer wg.Done()
		results[2] = runScanOSV(ctx, sc, filepath.Join(req.TmpDir, "lic-pol"), req.ReportsDir, req.Config.RiskTriggers.Lockfiles)
	}()
	go func() { defer wg.Done(); results[3] = runScanJSCPD(ctx, sc, req.Config) }()
	go func() { defer wg.Done(); results[4] = runScanLizard(ctx, sc, req.Config, req.IncludeTests) }()
	go func() {
		defer wg.Done()
		stackResults = runScanStackAnalyzers(ctx, req.Root, req.ServiceRelDir, req.ReportsDir, req.Config)
	}()
	wg.Wait()

	report := ScanReport{Root: req.Root, Stack: req.Config.Stack, Status: "PASS"}
	for _, res := range results {
		appendScanCheck(&report, res)
	}
	for _, res := range stackResults {
		appendScanCheck(&report, res)
	}
	return report
}

func appendScanCheck(report *ScanReport, res ScanCheckResult) {
	report.Checks = append(report.Checks, res)
	if res.Status == "FAIL" {
		report.Status = "FAIL"
	}
}

func runScanGitleaks(ctx context.Context, absRoot, gateImage string) ScanCheckResult {
	if err := gates.RunWholeTreeGitleaks(ctx, absRoot, gateImage, false); err != nil {
		return ScanCheckResult{Name: "gitleaks", Status: "FAIL", Details: splitNonEmptyLines(err.Error(), 20)}
	}
	return ScanCheckResult{Name: "gitleaks", Status: "PASS", Summary: "no secrets detected"}
}

func runScanOpenGrep(ctx context.Context, absRoot, tmpRulesDir, gateImage string) ScanCheckResult {
	if err := gates.RunWholeTreeOpenGrep(ctx, absRoot, tmpRulesDir, gateImage, false); err != nil {
		return ScanCheckResult{Name: "opengrep", Status: "FAIL", Details: splitNonEmptyLines(err.Error(), 30)}
	}
	return ScanCheckResult{Name: "opengrep", Status: "PASS", Summary: "0 findings"}
}

func runScanOSV(ctx context.Context, sc gates.ScannerContext, polDir, reportsDir string, lockGlobs []string) ScanCheckResult {
	summary, err := gates.RunOSVAndLicenses(ctx, sc, polDir, reportsDir, lockGlobs, false)
	if err != nil {
		return ScanCheckResult{Name: "osv_licenses", Status: "FAIL", Summary: summary, Details: splitNonEmptyLines(err.Error(), 20)}
	}
	return ScanCheckResult{Name: "osv_licenses", Status: "PASS", Summary: summary}
}

func runScanJSCPD(ctx context.Context, sc gates.ScannerContext, cfg *config.RepoConfig) ScanCheckResult {
	if cfg.Quality.Duplication.Enabled != nil && !*cfg.Quality.Duplication.Enabled {
		return ScanCheckResult{Name: "jscpd", Status: "SKIPPED", Summary: "disabled in config"}
	}
	dups, err := gates.RunWholeTreeJSCPD(ctx, sc, cfg)
	if err != nil {
		return ScanCheckResult{Name: "jscpd", Status: "FAIL", Details: splitNonEmptyLines(err.Error(), 15)}
	}
	status := "PASS"
	if dups > 0 {
		status = "FAIL"
	}
	return ScanCheckResult{Name: "jscpd", Status: status, Summary: fmt.Sprintf("%d duplicate blocks", dups)}
}

func runScanLizard(ctx context.Context, sc gates.ScannerContext, cfg *config.RepoConfig, includeTests bool) ScanCheckResult {
	if cfg.Quality.Complexity.Enabled != nil && !*cfg.Quality.Complexity.Enabled {
		return ScanCheckResult{Name: "lizard", Status: "SKIPPED", Summary: "disabled in config"}
	}
	violations, err := gates.RunWholeTreeLizard(ctx, sc, cfg, includeTests)
	if err != nil {
		return ScanCheckResult{Name: "lizard", Status: "FAIL", Details: splitNonEmptyLines(err.Error(), 20)}
	}
	if len(violations) > 0 {
		return ScanCheckResult{Name: "lizard", Status: "FAIL", Summary: fmt.Sprintf("%d violations", len(violations)), Details: capStrings(violations, 30)}
	}
	return ScanCheckResult{Name: "lizard", Status: "PASS", Summary: fmt.Sprintf("max NLOC=%d CCN=%d nesting=%d params=%d",
		cfg.Quality.Complexity.MaxFunctionNLOC, cfg.Quality.Complexity.MaxCCN, cfg.Quality.Complexity.MaxNestingDepth, cfg.Quality.Complexity.MaxParameters)}
}

func runScanStackAnalyzers(ctx context.Context, absRoot, serviceRelDir, reportsDir string, cfg *config.RepoConfig) []ScanCheckResult {
	if cfg.Stack == "" {
		return []ScanCheckResult{{Name: "stack_analyzers", Status: "SKIPPED", Summary: "no supported stack detected"}}
	}
	plugin, err := stacks.ForStack(cfg.Stack)
	if err != nil {
		return []ScanCheckResult{{Name: "stack_analyzers", Status: "SKIPPED", Summary: err.Error()}}
	}
	sc := stacks.StackContext{RepoRoot: absRoot, ServiceDir: absRoot, ServiceRelDir: serviceRelDir, ReportsDir: reportsDir, Config: cfg}
	return []ScanCheckResult{
		wrapStackScanCheck("lint", func() error { _, e := plugin.Lint(ctx, sc); return e }),
		wrapStackScanCheck("static_analyze", func() error { _, e := plugin.StaticAnalyze(ctx, sc); return e }),
		wrapStackScanCheck("native_sca", func() error { _, e := plugin.NativeSCA(ctx, sc); return e }),
	}
}

func wrapStackScanCheck(name string, fn func() error) ScanCheckResult {
	if err := fn(); err != nil {
		return ScanCheckResult{Name: name, Status: "FAIL", Details: splitNonEmptyLines(err.Error(), 25)}
	}
	return ScanCheckResult{Name: name, Status: "PASS"}
}

func renderScanMarkdown(r ScanReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# RTAM Whole-Repo Scan (%s)\n\n", r.Status)
	fmt.Fprintf(&b, "- **Root:** `%s`\n- **Stack:** `%s`\n\n", r.Root, r.Stack)
	b.WriteString("| Check | Status | Summary |\n| :--- | :--- | :--- |\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Name, c.Status, c.Summary)
	}
	for _, c := range r.Checks {
		if len(c.Details) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n### %s\n", c.Name)
		for _, d := range c.Details {
			fmt.Fprintf(&b, "- %s\n", d)
		}
	}
	return b.String()
}

// ReviewReport summarizes a read-only PR / branch review combining deterministic gates and optional AI audit verdicts.
type ReviewReport struct {
	BaseSHA       string                       `json:"base_sha"`
	HeadSHA       string                       `json:"head_sha"`
	Tier          int                          `json:"tier"`
	Status        string                       `json:"status"` // APPROVE | CHANGES_REQUESTED | AWAITING_AUDITS
	ReviewDir     string                       `json:"review_dir"`
	VerifiedFiles []string                     `json:"verified_files,omitempty"`
	GateResults   map[string]string            `json:"gate_results"`
	PendingAudits []string                     `json:"pending_audits,omitempty"`
	Blockers      []state.FingerprintedFinding `json:"blockers,omitempty"`
	NITs          []state.FingerprintedFinding `json:"nits,omitempty"`
	GateError     string                       `json:"gate_error,omitempty"`
}

type reviewCLIOpts struct {
	BaseFlag    string
	HeadRef     string
	Root        string
	Full        bool
	AllowPolicy bool
	VerdictsDir string
	Output      string
	JSONOut     bool
}

func cmdReview(ctx context.Context, args []string) error {
	opts, err := parseReviewArgs(args)
	if err != nil {
		return err
	}
	eng, err := loadEngine(ctx, opts.Root, false)
	if err != nil {
		return err
	}
	baseSHA, err := resolveCIBaseSHA(ctx, eng.Git, opts.BaseFlag)
	if err != nil {
		return err
	}
	headSHA, err := eng.Git.RevParse(ctx, opts.HeadRef)
	if err != nil {
		return err
	}
	report, err := executeReview(ctx, eng, baseSHA, headSHA, opts)
	if err != nil {
		return err
	}
	return finalizeReviewOutput(report, opts)
}

func parseReviewArgs(args []string) (reviewCLIOpts, error) {
	fsFlags := flag.NewFlagSet("review", flag.ContinueOnError)
	baseFlag := fsFlags.String("base", "", "base branch or commit SHA")
	headRef := fsFlags.String("head", "HEAD", "head commit or ref to review")
	root := fsFlags.String("root", "", "service root")
	fullFlag := fsFlags.Bool("full", false, "include full verification gates")
	allowPolicy := fsFlags.Bool("allow-policy-change", false, "allow policy change in review diff")
	verdictsDir := fsFlags.String("verdicts-dir", "", "directory containing spec-verdict.json (and security-verdict.json)")
	output := fsFlags.String("output", "", "optional path to write markdown review report")
	jsonOut := fsFlags.Bool("json", false, "emit JSON report")
	if err := fsFlags.Parse(args); err != nil {
		return reviewCLIOpts{}, err
	}
	return reviewCLIOpts{
		BaseFlag: *baseFlag, HeadRef: *headRef, Root: *root, Full: *fullFlag,
		AllowPolicy: *allowPolicy, VerdictsDir: *verdictsDir, Output: *output, JSONOut: *jsonOut,
	}, nil
}

func executeReview(ctx context.Context, eng *engine.Engine, baseSHA, headSHA string, opts reviewCLIOpts) (*ReviewReport, error) {
	vopts := verifyCLIOpts{FastOnly: !opts.Full, BaseFlag: opts.BaseFlag, AllowPolicy: opts.AllowPolicy, Root: opts.Root}
	cfg := eng.Loaded.Config
	allowedGlobs := config.ResolveAllowedRepoGlobs(eng.Loaded.ServiceRelDir, cfg.AllowedPaths, nil)
	vctx := &verifyExecCtx{Eng: eng, BaseSHA: baseSHA, HeadSHA: headSHA, AllowedGlobs: allowedGlobs, Config: &cfg, Opts: vopts}

	reviewDir, err := prepareReviewDir(eng.Git.RepoRoot, baseSHA, headSHA)
	if err != nil {
		return nil, err
	}
	report := &ReviewReport{BaseSHA: baseSHA, HeadSHA: headSHA, ReviewDir: reviewDir, GateResults: map[string]string{}}
	if err := runVerifyPrelims(ctx, vctx); err != nil {
		report.Status = "CHANGES_REQUESTED"
		report.GateError = err.Error()
		report.GateResults["prelims"] = "FAIL"
		return report, writeReviewArtifacts(report)
	}
	if !opts.AllowPolicy {
		if issues := checkReviewConfigDowngrades(ctx, vctx); len(issues) > 0 {
			report.Status = "CHANGES_REQUESTED"
			report.GateResults["policy_downgrade"] = "FAIL"
			for _, issue := range issues {
				report.Blockers = append(report.Blockers, state.FingerprintedFinding{
					Category: "POLICY_DOWNGRADE", Severity: "BLOCKER", File: "rtam.yaml",
					InvariantOrExploit: issue + " (pass --allow-policy-change after explicit human approval)",
				})
			}
			return report, writeReviewArtifacts(report)
		}
	}
	if vctx.Net != nil {
		symlinkSkill := map[string]bool{}
		for _, rec := range vctx.Net.Records {
			if rec.FileMode == "120000" && strings.HasPrefix(filepath.ToSlash(filepath.Clean(rec.Path)), "templates/skills/rtam/") {
				symlinkSkill[filepath.ToSlash(filepath.Clean(rec.Path))] = true
			}
		}
		guardIssues := engine.CheckSkillGuardrailsWithReader(vctx.Net.Entries, func(rel string) ([]byte, error) {
			if symlinkSkill[filepath.ToSlash(filepath.Clean(rel))] {
				return nil, os.ErrInvalid
			}
			return vctx.Eng.Git.ShowFile(ctx, vctx.HeadSHA, rel)
		})
		if len(guardIssues) > 0 {
			report.Status = "CHANGES_REQUESTED"
			report.GateResults["skill_guardrails"] = "FAIL"
			for _, issue := range guardIssues {
				report.Blockers = append(report.Blockers, state.FingerprintedFinding{
					Category: "SKILL_GUARDRAIL", Severity: "BLOCKER", File: "templates/skills/rtam/",
					InvariantOrExploit: issue,
				})
			}
			return report, writeReviewArtifacts(report)
		}
	}
	report.Tier = vctx.EffTier
	report.VerifiedFiles = vctx.Net.VerifiedFiles
	gateResults, gerr := executeVerifyGatePipeline(ctx, vctx)
	for k, v := range gateResults {
		report.GateResults[k] = v
	}
	if gerr != nil {
		report.Status = "CHANGES_REQUESTED"
		report.GateError = gerr.Error()
		return report, writeReviewArtifacts(report)
	}
	if err := applyReviewVerdicts(report, opts.VerdictsDir); err != nil {
		return nil, err
	}
	return report, writeReviewArtifacts(report)
}

func checkReviewConfigDowngrades(ctx context.Context, vctx *verifyExecCtx) []string {
	relCfg := "rtam.yaml"
	if svc := strings.Trim(filepath.ToSlash(vctx.Eng.Loaded.ServiceRelDir), "/"); svc != "" && svc != "." {
		relCfg = svc + "/rtam.yaml"
	}
	baseRaw, berr := vctx.Eng.Git.ShowFile(ctx, vctx.BaseSHA, relCfg)
	if berr != nil {
		return nil
	}
	headRaw, herr := vctx.Eng.Git.ShowFile(ctx, vctx.HeadSHA, relCfg)
	if herr != nil {
		return []string{relCfg + " deleted"}
	}
	baseCfg, bperr := config.ParseAndValidate(baseRaw)
	if bperr != nil {
		return nil
	}
	headCfg, hperr := config.ParseAndValidate(headRaw)
	if hperr != nil {
		return []string{relCfg + " failed validation on HEAD: " + hperr.Error()}
	}
	return config.DetectPolicyDowngrades(baseCfg, headCfg)
}

func prepareReviewDir(repoRoot, baseSHA, headSHA string) (string, error) {
	_, projDir, err := config.ProjectDir(context.Background(), repoRoot)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(projDir, "reviews", shortPrefix(baseSHA, 8)+".."+shortPrefix(headSHA, 8))
	if err := os.MkdirAll(dir, state.DirPerm); err != nil {
		return "", err
	}
	return dir, nil
}

func applyReviewVerdicts(report *ReviewReport, verdictsDir string) error {
	pending := []string{"steps/04-spec-audit.md"}
	verdictFiles := []string{"spec-verdict.json"}
	if report.Tier > 0 {
		pending = append(pending, "steps/05-security-audit.md")
		verdictFiles = append(verdictFiles, "security-verdict.json")
	}
	if strings.TrimSpace(verdictsDir) == "" {
		report.Status = "AWAITING_AUDITS"
		report.PendingAudits = pending
		return nil
	}
	var all []state.FingerprintedFinding
	for _, vf := range verdictFiles {
		raw, err := os.ReadFile(filepath.Join(verdictsDir, vf))
		if err != nil {
			return fmt.Errorf("read %s: %w", vf, err)
		}
		if err := config.ValidateJSON("verdict.schema.json", raw); err != nil {
			return fmt.Errorf("%s schema invalid: %w", vf, err)
		}
		var doc struct {
			Status   string                       `json:"status"`
			Findings []state.FingerprintedFinding `json:"findings"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		all = append(all, doc.Findings...)
		if doc.Status != "APPROVED" && !containsBlocker(doc.Findings) {
			all = append(all, state.FingerprintedFinding{
				Category: "AUDIT_VERDICT", Severity: "BLOCKER", File: vf,
				InvariantOrExploit: fmt.Sprintf("%s returned status %q with no BLOCKER findings", vf, doc.Status),
			})
		}
	}
	blockers, nits := engine.SplitAndSortFindings(all)
	report.Blockers = blockers
	report.NITs = nits
	if len(blockers) > 0 {
		report.Status = "CHANGES_REQUESTED"
		return nil
	}
	report.Status = "APPROVE"
	return nil
}

func containsBlocker(findings []state.FingerprintedFinding) bool {
	for _, f := range findings {
		if f.Severity == "BLOCKER" {
			return true
		}
	}
	return false
}

func writeReviewArtifacts(report *ReviewReport) error {
	ctxJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(report.ReviewDir, "review-context.json"), append(ctxJSON, '\n'), state.FilePerm); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(report.ReviewDir, "review.md"), []byte(renderReviewMarkdown(report)), state.FilePerm)
}

func renderReviewMarkdown(r *ReviewReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# RTAM PR Review (%s)\n\n", r.Status)
	fmt.Fprintf(&b, "- **Range:** `%s..%s`\n- **Tier:** %d\n- **Files:** %d\n", shortPrefix(r.BaseSHA, 8), shortPrefix(r.HeadSHA, 8), r.Tier, len(r.VerifiedFiles))
	if r.GateError != "" {
		fmt.Fprintf(&b, "\n## Deterministic Gate Failure\n\n%s\n", r.GateError)
	}
	if len(r.PendingAudits) > 0 {
		b.WriteString("\n## Pending AI Audits (Read-Only)\n")
		for _, p := range r.PendingAudits {
			fmt.Fprintf(&b, "- `%s`\n", p)
		}
	}
	if len(r.Blockers) > 0 {
		b.WriteString("\n## Blockers\n")
		for _, f := range r.Blockers {
			fmt.Fprintf(&b, "- `%s:%d` [%s] %s\n", f.File, f.Line, f.Category, f.InvariantOrExploit)
		}
	}
	if len(r.NITs) > 0 {
		b.WriteString("\n## NITs\n")
		for _, f := range r.NITs {
			fmt.Fprintf(&b, "- `%s:%d` [%s] %s\n", f.File, f.Line, f.Category, f.InvariantOrExploit)
		}
	}
	return b.String()
}

func finalizeReviewOutput(report *ReviewReport, opts reviewCLIOpts) error {
	md := renderReviewMarkdown(report)
	if opts.Output != "" {
		if err := os.WriteFile(opts.Output, []byte(md), 0o644); err != nil {
			return err
		}
	}
	if opts.JSONOut {
		if err := printJSON(report); err != nil {
			return err
		}
	} else {
		fmt.Print(md)
	}
	if report.Status == "CHANGES_REQUESTED" {
		return errors.New("REVIEW_CHANGES_REQUESTED: review reported deterministic failures or BLOCKER findings")
	}
	return nil
}

func splitNonEmptyLines(s string, maxLines int) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return capStrings(out, maxLines)
}

func capStrings(in []string, max int) []string {
	if max <= 0 || len(in) <= max {
		return in
	}
	return append(in[:max], fmt.Sprintf("... (%d more)", len(in)-max))
}

func cmdUpgrade(ctx context.Context, args []string) error {
	fsFlags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	targetVer := fsFlags.String("version", "", "target release version tag (defaults to latest)")
	baseURL := fsFlags.String("base-url", engine.DefaultReleaseBaseURL, "release base URL")
	force := fsFlags.Bool("force", false, "re-install even if already on target version")
	dryRun := fsFlags.Bool("dry-run", false, "resolve version and SHA-256 without writing files")
	skipSkills := fsFlags.Bool("skip-skills", false, "skip refreshing installed user-level AI skills")
	skipImage := fsFlags.Bool("skip-image", false, "skip pulling updated container image")
	syncOnly := fsFlags.Bool("sync-skills-only", false, "refresh installed user-level AI skills from this binary")
	jsonOut := fsFlags.Bool("json", false, "emit JSON")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	res, err := engine.PerformUpgrade(ctx, engine.UpgradeOptions{
		Version: *targetVer, BaseURL: *baseURL, Force: *force, DryRun: *dryRun,
		SkipSkills: *skipSkills, SkipImage: *skipImage, SyncSkillsOnly: *syncOnly,
		CurrentVersion: version,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	printUpgradeSummary(res)
	return nil
}

func printUpgradeSummary(res *engine.UpgradeResult) {
	fmt.Printf("rtam %s (%s -> %s)\n", res.Status, res.PreviousVersion, res.TargetVersion)
	if res.BinaryPath != "" {
		fmt.Printf("  binary: %s\n", res.BinaryPath)
	}
	for _, s := range res.UpdatedSkills {
		fmt.Printf("  synced skill: %s\n", s)
	}
	for _, img := range res.UpdatedImages {
		fmt.Printf("  updated image: %s\n", img)
	}
	for _, n := range res.Notes {
		fmt.Printf("  note: %s\n", n)
	}
}
