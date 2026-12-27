package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/engine"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func installFakeScript(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestDetectStackAndZeroConfigScan(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	binDir := t.TempDir()
	setupFakeCLITools(t, binDir)
	installFakeScript(t, binDir, "golangci-lint", "exit 0")
	installFakeScript(t, binDir, "staticcheck", "exit 0")
	installFakeScript(t, binDir, "govulncheck", "exit 0")
	installFakeScript(t, binDir, "gofmt", "exit 0")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")

	// Stack detection markers.
	for name, file := range map[string]string{
		"go":         "go.mod",
		"python":     "pyproject.toml",
		"java":       "pom.xml",
		"dotnet":     "App.csproj",
		"typescript": "package.json",
	} {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, file), []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := detectStackFromDir(d); got != name {
			t.Fatalf("detectStackFromDir(%s): got %q want %q", file, got, name)
		}
	}
	if got := detectStackFromDir(t.TempDir()); got != "" {
		t.Fatalf("expected empty stack, got %q", got)
	}

	// Zero-config, non-git directory scan passes cleanly.
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/scan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdScan(ctx, []string{"--root", repo, "--strict-complexity", "--json"}); err != nil {
		t.Fatalf("expected zero-config cmdScan PASS, got %v", err)
	}

	// Strict complexity catches 65-line function while still running remaining checks.
	installFakeScript(t, binDir, "lizard", `echo '65,1,100,1,65,Big@1-65,main.go,Big,Big,1,65,1'`)
	installFakeScript(t, binDir, "gitleaks", "echo leak; exit 1")
	strictCfg, strictRel := loadScanConfig(ctx, repo, scanCLIOpts{Root: repo})
	strictCfg.Quality.Complexity.MaxFunctionNLOC = 60
	tmpStrict := t.TempDir()
	repStrict := filepath.Join(tmpStrict, "reports")
	if err := os.MkdirAll(repStrict, 0o700); err != nil {
		t.Fatal(err)
	}
	strictReport := runWholeRepoChecks(ctx, scanRunReq{
		Root: repo, ServiceRelDir: strictRel, TmpDir: tmpStrict, ReportsDir: repStrict, Config: &strictCfg,
	})
	foundLizardFail := false
	for _, c := range strictReport.Checks {
		if c.Name == "lizard" && c.Status == "FAIL" {
			foundLizardFail = true
		}
	}
	if !foundLizardFail {
		t.Fatalf("expected lizard FAIL under strict 60 NLOC, got %+v", strictReport.Checks)
	}
	err := cmdScan(ctx, []string{"--root", repo, "--strict-complexity"})
	if err == nil || !strings.Contains(err.Error(), "SCAN_FAILED") {
		t.Fatalf("expected SCAN_FAILED, got %v", err)
	}
}

func TestScanCollectsAllFailuresAndSkipsUnknownStack(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	binDir := t.TempDir()
	setupFakeCLITools(t, binDir)
	installFakeScript(t, binDir, "opengrep", "echo og-bad; exit 1")
	installFakeScript(t, binDir, "jscpd", `for a in "$@"; do if [ "$prev" = "--output" ]; then mkdir -p "$a" && echo '{"duplicates":[{}]}' > "$a/jscpd-report.json"; fi; prev="$a"; done`)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")

	dir := t.TempDir()
	cfg, rel := loadScanConfig(ctx, dir, scanCLIOpts{Root: dir})
	if cfg.Stack != "" || rel != "." {
		t.Fatalf("expected empty stack config, got %q %q", cfg.Stack, rel)
	}
	tmpDir := t.TempDir()
	reportsDir := filepath.Join(tmpDir, "reports")
	if err := os.MkdirAll(reportsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	report := runWholeRepoChecks(ctx, scanRunReq{
		Root: dir, ServiceRelDir: rel, TmpDir: tmpDir, ReportsDir: reportsDir, Config: &cfg,
	})
	if report.Status != "FAIL" {
		t.Fatalf("expected FAIL report, got %+v", report)
	}
	statusByName := map[string]string{}
	for _, c := range report.Checks {
		statusByName[c.Name] = c.Status
	}
	if statusByName["opengrep"] != "FAIL" || statusByName["jscpd"] != "FAIL" || statusByName["stack_analyzers"] != "SKIPPED" {
		t.Fatalf("unexpected check statuses: %+v", statusByName)
	}
}

func TestCmdReviewLifecycleAndVerdicts(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())

	binDir := t.TempDir()
	setupFakeCLITools(t, binDir)
	installFakeScript(t, binDir, "golangci-lint", "exit 0")
	installFakeScript(t, binDir, "staticcheck", "exit 0")
	installFakeScript(t, binDir, "govulncheck", "exit 0")
	installFakeScript(t, binDir, "gofmt", "exit 0")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")

	repo, cleanup := setupTempCLIRepo(t)
	defer cleanup()
	gc, err := state.NewGitClient(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	baseSHA, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "feat.go"), []byte("package demo\nfunc Feat() int { return 42 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "feat_test.go"), []byte("package demo\nimport \"testing\"\nfunc TestFeat(t *testing.T){ if Feat() != 42 { t.Fatal() } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "add", "feat.go", "feat_test.go")
	runGitCmd(t, repo, "commit", "-m", "feat: add Feat")

	// Without verdicts-dir -> AWAITING_AUDITS.
	outMD := filepath.Join(t.TempDir(), "review.md")
	if err := cmdReview(ctx, []string{"--root", repo, "--base", baseSHA, "--output", outMD, "--json"}); err != nil {
		t.Fatalf("cmdReview awaiting audits failed: %v", err)
	}
	mdBytes, err := os.ReadFile(outMD)
	if err != nil || !strings.Contains(string(mdBytes), "AWAITING_AUDITS") {
		t.Fatalf("expected AWAITING_AUDITS markdown, got %q err=%v", string(mdBytes), err)
	}

	// Approved verdicts -> APPROVE.
	verdictDir := t.TempDir()
	approved := mustMarshalJSON(t, map[string]any{"schema_version": 1, "auditor": "spec-auditor", "status": "APPROVED", "findings": []any{}})
	approvedSec := mustMarshalJSON(t, map[string]any{"schema_version": 1, "auditor": "security-redteamer", "status": "APPROVED", "findings": []any{}})
	if err := os.WriteFile(filepath.Join(verdictDir, "spec-verdict.json"), approved, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(verdictDir, "security-verdict.json"), approvedSec, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdReview(ctx, []string{"--root", repo, "--base", baseSHA, "--verdicts-dir", verdictDir}); err != nil {
		t.Fatalf("expected APPROVE review, got %v", err)
	}

	// Non-APPROVED status without explicit BLOCKER still synthesizes a BLOCKER and rejects.
	rejected := mustMarshalJSON(t, map[string]any{"schema_version": 1, "auditor": "spec-auditor", "status": "CHANGES_REQUESTED", "findings": []any{}})
	if err := os.WriteFile(filepath.Join(verdictDir, "spec-verdict.json"), rejected, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdReview(ctx, []string{"--root", repo, "--base", baseSHA, "--verdicts-dir", verdictDir}); err == nil || !strings.Contains(err.Error(), "REVIEW_CHANGES_REQUESTED") {
		t.Fatalf("expected REVIEW_CHANGES_REQUESTED, got %v", err)
	}
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestScanAndReviewHelpers(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if got := defaultTestPathsForStack("python"); len(got) == 0 {
		t.Fatal("expected python test paths")
	}
	if got := defaultTestPathsForStack("dotnet"); len(got) == 0 {
		t.Fatal("expected dotnet test paths")
	}
	if got := defaultTestPathsForStack("java"); len(got) == 0 {
		t.Fatal("expected java test paths")
	}
	if got := defaultTestPathsForStack("typescript"); len(got) == 0 {
		t.Fatal("expected typescript test paths")
	}
	if got := defaultTestPathsForStack("unknown"); got != nil {
		t.Fatalf("expected nil test paths, got %v", got)
	}
	if got := capStrings([]string{"a", "b", "c"}, 2); len(got) != 3 || !strings.Contains(got[2], "1 more") {
		t.Fatalf("unexpected capStrings: %v", got)
	}
	md := renderReviewMarkdown(&ReviewReport{
		BaseSHA: "1234567890", HeadSHA: "abcdef1234", Tier: 2, Status: "CHANGES_REQUESTED",
		GateError: "boom", PendingAudits: []string{"steps/04-spec-audit.md"},
		Blockers: []state.FingerprintedFinding{{File: "a.go", Line: 1, Category: "Style", InvariantOrExploit: "b"}},
		NITs:     []state.FingerprintedFinding{{File: "a.go", Line: 2, Category: "Style", InvariantOrExploit: "n"}},
	})
	if !strings.Contains(md, "boom") || !strings.Contains(md, "## Blockers") || !strings.Contains(md, "## NITs") {
		t.Fatalf("unexpected review markdown: %s", md)
	}
	disabled := false
	cfgOff := &config.RepoConfig{
		Stack:   "ruby",
		Quality: config.QualityConfig{Duplication: config.DuplicationConfig{Enabled: &disabled}, Complexity: config.ComplexityConfig{Enabled: &disabled}},
	}
	if r := runScanJSCPD(context.Background(), gates.ScannerContext{}, cfgOff); r.Status != "SKIPPED" {
		t.Fatalf("expected jscpd SKIPPED, got %+v", r)
	}
	if r := runScanLizard(context.Background(), gates.ScannerContext{}, cfgOff, false); r.Status != "SKIPPED" {
		t.Fatalf("expected lizard SKIPPED, got %+v", r)
	}
	if rs := runScanStackAnalyzers(context.Background(), t.TempDir(), ".", t.TempDir(), cfgOff); len(rs) != 1 || rs[0].Status != "SKIPPED" {
		t.Fatalf("expected stack_analyzers SKIPPED, got %+v", rs)
	}
	if err := cmdScan(context.Background(), []string{"--unknown-flag"}); err == nil {
		t.Fatal("expected parseScanArgs error")
	}
	if err := cmdReview(context.Background(), []string{"--unknown-flag"}); err == nil {
		t.Fatal("expected parseReviewArgs error")
	}
	blockerDir := t.TempDir()
	bf := mustMarshalJSON(t, map[string]any{
		"schema_version": 1, "auditor": "spec-auditor", "status": "CHANGES_REQUESTED",
		"findings": []any{map[string]any{
			"severity": "BLOCKER", "category": "Spec / Contract", "file": "a.go", "line": 10,
			"invariant_or_exploit": "missing check", "caller_mitigation_proof": "none",
		}},
	})
	if err := os.WriteFile(filepath.Join(blockerDir, "spec-verdict.json"), bf, 0o644); err != nil {
		t.Fatal(err)
	}
	rep := &ReviewReport{Tier: 0, GateResults: map[string]string{}}
	if err := applyReviewVerdicts(rep, blockerDir); err != nil || rep.Status != "CHANGES_REQUESTED" || len(rep.Blockers) != 1 {
		t.Fatalf("unexpected blocker verdict result: %+v err=%v", rep, err)
	}
	if err := finalizeReviewOutput(rep, reviewCLIOpts{Output: filepath.Join(t.TempDir(), "r.md")}); err == nil {
		t.Fatal("expected finalizeReviewOutput error on CHANGES_REQUESTED")
	}
	// Missing verdict file returns error.
	if err := applyReviewVerdicts(&ReviewReport{Tier: 0}, t.TempDir()); err == nil {
		t.Fatal("expected missing verdict error")
	}
	// Bad schema returns error.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "spec-verdict.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := applyReviewVerdicts(&ReviewReport{Tier: 0}, badDir); err == nil {
		t.Fatal("expected schema validation error")
	}
	if !hasGlobMatch(badDir, "*.json") || hasGlobMatch(badDir, "*.nope") {
		t.Fatal("unexpected hasGlobMatch result")
	}
	if err := cmdUpgrade(context.Background(), []string{"--sync-skills-only", "--json"}); err != nil {
		t.Fatalf("cmdUpgrade sync-skills-only json failed: %v", err)
	}
	if err := cmdUpgrade(context.Background(), []string{"--sync-skills-only"}); err != nil {
		t.Fatalf("cmdUpgrade sync-skills-only text failed: %v", err)
	}
	if err := cmdUpgrade(context.Background(), []string{"--unknown-flag"}); err == nil {
		t.Fatal("expected cmdUpgrade flag error")
	}
	printUpgradeSummary(&engine.UpgradeResult{
		Status: "UPGRADED", PreviousVersion: "1.0.0", TargetVersion: "1.0.1",
		BinaryPath: "/bin/rtam", UpdatedSkills: []string{"~/.claude/skills/rtam"},
		UpdatedImages: []string{"ghcr.io/vrajeshshah/rtam-gates-core:1.4.0"}, Notes: []string{"done"},
	})
	if err := dispatchSubcommand(context.Background(), "run", nil); err != nil {
		t.Fatalf("dispatch run help failed: %v", err)
	}
	if err := dispatchSubcommand(context.Background(), "run", []string{"unknown-step"}); err == nil {
		t.Fatal("expected unknown run step error")
	}
	if err := dispatchSubcommand(context.Background(), "run", []string{"eval", "--cases", filepath.Join("..", "..", "evals", "cases"), "--json"}); err != nil {
		t.Fatalf("dispatch run eval failed: %v", err)
	}
}
