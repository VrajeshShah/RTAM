package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/engine"
	"github.com/rtam-dev/rtam/internal/epic"
	"github.com/rtam-dev/rtam/internal/gates"
	gateStacks "github.com/rtam-dev/rtam/internal/gates/stacks"
	"github.com/rtam-dev/rtam/internal/state"
	"github.com/rtam-dev/rtam/templates"
)

func setupFakeCLITools(t *testing.T, dir string) {
	t.Helper()
	tools := map[string]string{
		"gitleaks":      "exit 0",
		"opengrep":      "exit 0",
		"osv-scanner":   `case "$*" in *cyclonedx*) echo '{"components":[]}';; *) echo '{"results":[]}';; esac`,
		"conftest":      "cat >/dev/null; exit 0",
		"jscpd":         `for a in "$@"; do if [ "$prev" = "--output" ]; then mkdir -p "$a" && echo '{"duplicates":[]}' > "$a/jscpd-report.json"; fi; prev="$a"; done`,
		"lizard":        `echo '4,1,10,2,5,1,Add@1-5,add.go'`,
		"oasdiff":       "exit 0",
		"buf":           "exit 0",
		"docker":        "exit 0",
		"golangci-lint": "exit 0",
		"staticcheck":   "exit 0",
		"govulncheck":   "exit 0",
		"gremlins":      "exit 0",
	}
	for name, body := range tools {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func setupTempCLIRepo(t *testing.T) (string, func()) {
	t.Helper()
	repo := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(repo); err == nil {
		repo = resolved
	}
	runGitCmd(t, repo, "init")
	runGitCmd(t, repo, "config", "user.email", "test@rtam.dev")
	runGitCmd(t, repo, "config", "user.name", "RTAM Test")

	writeCLIFile(t, filepath.Join(repo, "go.mod"), "module demo\n")
	writeCLIFile(t, filepath.Join(repo, "add.go"), "package demo\nfunc Add(a, b int) int { return a + b }\n")
	writeCLIFile(t, filepath.Join(repo, "add_test.go"), "package demo\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1,2)!=3 { t.Fatal() } }\n")
	writeCLIFile(t, filepath.Join(repo, "rtam.yaml"), strings.Join([]string{
		"schema_version: 1",
		"stack: go",
		"gate_images:\n  core: \"rtam-gates-core:local\"\n  dast: \"rtam-gates-dast:local\"",
		"service:",
		"  type: cli",
		"  exposed_surfaces: [\"none\"]",
		"allowed_paths: [\"**\"]",
		"test_paths: [\"**/*_test.go\"]",
		"commands:",
		"  lint: \"true\"",
		"  static_analyze: \"true\"",
		"  native_sca: \"true\"",
		"  unit: 'go test -json -coverprofile=\"$RTAM_REPORTS_DIR/coverage.out\" ./...'",
		"  unit_report_format: \"go-json\"",
		"  coverage_report_path: \"coverage.out\"",
		"  integration: \"true\"",
		"  mutate: \"true\"",
		"quality:",
		"  diff_coverage:",
		"    enabled: false",
	}, "\n")+"\n")

	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "base")

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	return repo, func() { _ = os.Chdir(orig) }
}

func writeCLIFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDispatchBasicCommandsAndResolveBase(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	binDir := t.TempDir()
	setupFakeCLITools(t, binDir)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")

	for _, tc := range [][]string{{"version"}, {"help"}} {
		if err := dispatchSubcommand(ctx, tc[0], nil); err != nil {
			t.Fatalf("%s failed: %v", tc[0], err)
		}
	}
	if err := dispatchSubcommand(ctx, "nope", nil); err == nil {
		t.Fatal("expected error for unknown subcommand")
	}

	repo, cleanup := setupTempCLIRepo(t)
	defer cleanup()

	// detectStack variants.
	pyDir := t.TempDir()
	writeCLIFile(t, filepath.Join(pyDir, "pyproject.toml"), "[project]\nname='p'\n")
	if detectStack(pyDir) != "python" {
		t.Fatal("expected python detectStack")
	}
	javaDir := t.TempDir()
	writeCLIFile(t, filepath.Join(javaDir, "pom.xml"), "<project/>")
	if detectStack(javaDir) != "java" {
		t.Fatal("expected java detectStack")
	}
	csDir := t.TempDir()
	writeCLIFile(t, filepath.Join(csDir, "App.csproj"), "<Project/>")
	if detectStack(csDir) != "dotnet" {
		t.Fatal("expected dotnet detectStack")
	}

	// cmdInit personal + team + setup json + doctor json + uninstall.
	if err := dispatchSubcommand(ctx, "init", []string{"--root", pyDir}); err != nil {
		t.Fatalf("init personal failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "init", []string{"--root", pyDir, "--with-skill"}); err == nil {
		t.Fatal("expected removed --with-skill flag to be rejected")
	}
	if err := dispatchSubcommand(ctx, "init", []string{"--team", "--root", csDir}); err != nil {
		t.Fatalf("init team failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "setup", []string{"--stack", "go", "--mode", "host", "--json"}); err != nil {
		t.Fatalf("setup json failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"doctor", "--root", repo, "--json"}); err != nil {
		t.Fatalf("doctor json failed: %v", err)
	}

	// bootstrap --manifest test.
	toolSrc := []byte("#!/bin/sh\necho ok\n")
	sum := sha256.Sum256(toolSrc)
	srcPath := filepath.Join(t.TempDir(), "mybin")
	writeCLIFile(t, srcPath, string(toolSrc))
	manPath := filepath.Join(t.TempDir(), "man.json")
	manJSON, err := json.Marshal([]engine.BootstrapTool{{Name: "mybin", URL: "file://" + srcPath, SHA256: hex.EncodeToString(sum[:])}})
	if err != nil {
		t.Fatal(err)
	}
	writeCLIFile(t, manPath, string(manJSON))
	if err := dispatchSubcommand(ctx, "run", []string{"bootstrap", "--manifest", manPath, "--json"}); err != nil {
		t.Fatalf("bootstrap manifest failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "uninstall", []string{"--yes", "--json"}); err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}

	// resolveCIBaseSHA via GITHUB_EVENT_PATH.
	gc, err := state.NewGitClient(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	evPath := filepath.Join(t.TempDir(), "gh.json")
	writeCLIFile(t, evPath, `{"pull_request":{"base":{"sha":"abc1234"}}}`)
	t.Setenv("GITHUB_EVENT_PATH", evPath)
	if sha, err := resolveCIBaseSHA(ctx, gc, ""); err != nil || sha != "abc1234" {
		t.Fatalf("resolveCIBaseSHA failed: %q %v", sha, err)
	}
}

func TestFullCLILifecycleAndVerifyCommands(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	binDir := t.TempDir()
	setupFakeCLITools(t, binDir)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")

	repo, cleanup := setupTempCLIRepo(t)
	defer cleanup()

	eng, err := loadEngine(ctx, repo, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"start", "--slug", "cmd-start-smoke", "--keywords", "api,cli", "--root", repo, "--json"}); err != nil {
		t.Fatalf("cmdStart dispatch failed: %v", err)
	}
	stResp, err := eng.Start(ctx, engine.StartOptions{Slug: "cli-e2e", RequestedTier: 1, HasRequestedTier: true})
	if err != nil {
		t.Fatal(err)
	}
	runID := stResp.RunID

	imPath := filepath.Join(stResp.RunDir, "impact-map.json")
	writeCLIFile(t, imPath, `{"schema_version":1,"target_files":["add.go"],"contracts_touched":[],"downstream_callers":[],"n1_deploy_invariants":[],"non_functional_budgets":{"max_query_count":1},"behavioral_acceptance_criteria":[{"given":"a","when":"b","then":"c"},{"given":"d","when":"e","then":"f"},{"given":"g","when":"h","then":"i"}],"blocking_ambiguities":[{"id":"q1","question":"keep?"}]}`)
	if err := dispatchSubcommand(ctx, "run", []string{"architect", "--run-id", runID, "--root", repo, "--json"}); err != nil {
		t.Fatalf("architect failed: %v", err)
	}
	ansPath := filepath.Join(t.TempDir(), "answers.json")
	writeCLIFile(t, ansPath, `{"schema_version":1,"answers":[{"id":"q1","answer":"yes"}]}`)
	if err := dispatchSubcommand(ctx, "run", []string{"answers", "--run-id", runID, "--file", ansPath, "--root", repo, "--json"}); err != nil {
		t.Fatalf("answers failed: %v", err)
	}

	writeCLIFile(t, filepath.Join(repo, "add.go"), "package demo\nfunc Add(a, b int) int { return a + b + 0 }\n")
	// approve-deps removed in v1.8.0 in favor of unified `rtam run approve`.
	if err := dispatchSubcommand(ctx, "run", []string{"fast", "--run-id", runID, "--root", repo, "--json"}); err != nil {
		t.Fatalf("fast failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"full", "--run-id", runID, "--tier", "1", "--root", repo, "--json"}); err != nil {
		t.Fatalf("full failed: %v", err)
	}
	writeCLIFile(t, filepath.Join(stResp.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"APPROVED","findings":[]}`)
	writeCLIFile(t, filepath.Join(stResp.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if err := dispatchSubcommand(ctx, "run", []string{"audit", "--run-id", runID, "--root", repo, "--json"}); err != nil {
		t.Fatalf("audit failed: %v", err)
	}

	runGitCmd(t, repo, "add", "add.go")
	runGitCmd(t, repo, "commit", "-m", "feat: add change")
	if err := dispatchSubcommand(ctx, "run", []string{"commit", "--run-id", runID, "--root", repo, "--json"}); err != nil {
		t.Fatalf("commit failed: %v", err)
	}

	evOut := filepath.Join(t.TempDir(), "ev.md")
	if err := dispatchSubcommand(ctx, "run", []string{"evidence", "export", "--run-id", runID, "--format", "md", "--output", evOut, "--root", repo}); err != nil {
		t.Fatalf("evidence export failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "verify", []string{"--base", "HEAD~1", "--allow-policy-change", "--root", repo, "--json"}); err != nil {
		t.Fatalf("cmdVerify failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"clean", "--all", "--root", repo, "--json"}); err != nil {
		t.Fatalf("cmdClean failed: %v", err)
	}

	// CaptureRule + eval commands on isolated copies.
	plat := t.TempDir()
	for _, d := range []string{
		filepath.Join(plat, "policies", "incident-rules"),
		filepath.Join(plat, "containers", "gate-runner", "rules", "opengrep"),
		filepath.Join(plat, "evals", "cases"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := dispatchSubcommand(ctx, "run", []string{"capture-rule", "--id", "sql-check", "--type", "rego", "--incident", "INC-1", "--platform-root", plat, "--json"}); err != nil {
		t.Fatalf("capture-rule failed: %v", err)
	}
	evalDir := t.TempDir()
	writeCLIFile(t, filepath.Join(evalDir, "c1", "case.yaml"), "name: c1\nstack: go\nkind: negative_control\nexpected_tier: 1\nexpected_outcome: PASS\n")
	writeCLIFile(t, filepath.Join(evalDir, "c1", "base", "rtam.yaml"), "schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"**/*_test.go\"]\n")
	writeCLIFile(t, filepath.Join(evalDir, "c1", "base", "go.mod"), "module e\n")
	writeCLIFile(t, filepath.Join(evalDir, "c1", "after", "a.go"), "package e\n")
	if err := dispatchSubcommand(ctx, "run", []string{"eval", "--cases", evalDir, "--json"}); err != nil {
		t.Fatalf("eval failed: %v", err)
	}
}

func TestTier2VerifyAndErrorBranches(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	binDir := t.TempDir()
	setupFakeCLITools(t, binDir)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")

	repo, cleanup := setupTempCLIRepo(t)
	defer cleanup()

	writeCLIFile(t, filepath.Join(repo, "rtam.yaml"), strings.Join([]string{
		"schema_version: 1",
		"stack: go",
		"gate_images:\n  core: \"rtam-gates-core:local@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"",
		"service:",
		"  type: cli",
		"  exposed_surfaces: [\"none\"]",
		"allowed_paths: [\"**\"]",
		"test_paths: [\"**/*_test.go\"]",
		"commands:",
		"  lint: \"true\"",
		"  static_analyze: \"true\"",
		"  native_sca: \"true\"",
		"  unit: 'go test -json -coverprofile=\"$RTAM_REPORTS_DIR/coverage.out\" ./...'",
		"  unit_report_format: \"go-json\"",
		"  coverage_report_path: \"coverage.out\"",
		"  integration: \"true\"",
		"  mutate: \"true\"",
		"  arch_fitness: \"true\"",
		"quality:",
		"  diff_coverage:",
		"    enabled: true",
		"    min_line_percent: 50",
	}, "\n")+"\n")
	runGitCmd(t, repo, "add", "rtam.yaml")
	runGitCmd(t, repo, "commit", "-m", "chore: enable diff cov")

	writeCLIFile(t, filepath.Join(repo, "add.go"), "package demo\nfunc Add(a, b int) int { return a + b }\nfunc Mul(a, b int) int { return a * b }\n")
	writeCLIFile(t, filepath.Join(repo, "add_test.go"), "package demo\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1,2)!=3 || Mul(2,3)!=6 { t.Fatal() } }\n")
	runGitCmd(t, repo, "add", "add.go", "add_test.go")
	runGitCmd(t, repo, "commit", "-m", "feat: add mul")

	if err := dispatchSubcommand(ctx, "verify", []string{"--ci", "--base", "HEAD~1", "--baseline-tests", "1", "--tier", "2", "--root", repo}); err != nil {
		t.Fatalf("verify --ci tier 2 failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"evidence", "bad"}); err == nil {
		t.Fatal("expected usage error for evidence bad")
	}
	if err := dispatchSubcommand(ctx, "verify", []string{"--base", "HEAD~1", "--fast", "--root", repo, "--json"}); err != nil {
		t.Fatalf("verify --fast failed: %v", err)
	}

	// Non-JSON setup with --skip-skill --yes + multiStringFlag Set/String + clean error path.
	if err := dispatchSubcommand(ctx, "setup", []string{"--stack", "go", "--mode", "host", "--skip-skill", "--yes"}); err != nil {
		t.Fatalf("setup non-json failed: %v", err)
	}
	var m multiStringFlag
	_ = m.Set("a/**")
	_ = m.Set("b/**")
	if m.String() != "a/**,b/**" {
		t.Fatalf("unexpected multiStringFlag: %q", m.String())
	}
	if err := dispatchSubcommand(ctx, "run", []string{"clean"}); err == nil {
		t.Fatal("expected clean error without flags")
	}

	if err := dispatchSubcommand(ctx, "setup", []string{"--stack", "go", "--mode", "container", "--skill-target", "claude", "--yes"}); err != nil {
		t.Fatalf("setup container go failed: %v", err)
	}
	if err := runSetupCommands(ctx, []string{"true"}, nil, "docker --version", "", true); err != nil {
		t.Fatalf("runSetupCommands local pass failed: %v", err)
	}

	// Cover resolveCIBaseSHA env branches, printResponse text mode, cmdInit team note, cmdCaptureRule error.
	gc, err := state.NewGitClient(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_EVENT_PATH", "")
	t.Setenv("CI_MERGE_REQUEST_DIFF_BASE_SHA", "HEAD")
	if sha, err := resolveCIBaseSHA(ctx, gc, ""); err != nil || sha == "" {
		t.Fatalf("CI_MERGE_REQUEST_DIFF_BASE_SHA failed: %q %v", sha, err)
	}
	t.Setenv("CI_MERGE_REQUEST_DIFF_BASE_SHA", "")
	if _, err := resolveCIBaseSHA(ctx, gc, ""); err == nil {
		t.Fatal("expected missing BASE_SHA error")
	}
	if err := printResponse(&engine.Response{Stage: "verify-fast", Status: "FAIL", RunID: "r1", Tier: 1, Attempt: 1, MaxAttempts: 3, DistilledErrors: []string{"boom"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := dispatchSubcommand(ctx, "init", []string{"--root", repo}); err != nil {
		t.Fatalf("init with existing team config failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"capture-rule"}); err == nil {
		t.Fatal("expected capture-rule missing id error")
	}
	if err := dispatchSubcommand(ctx, "uninstall", []string{"--yes"}); err != nil {
		t.Fatalf("uninstall text mode failed: %v", err)
	}

	// Cover resolveSetupInputs, cleanRuns, flag errors, and RunDependencyScan.
	origStdin := os.Stdin
	rPipe, wPipe, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	_, _ = wPipe.WriteString("go\nhost\n")
	_ = wPipe.Close()
	os.Stdin = rPipe
	stacks, mode, serr := resolveSetupInputs(repo, "", "", false)
	os.Stdin = origStdin
	_ = rPipe.Close()
	if serr != nil || len(stacks) != 1 || stacks[0] != "go" || (mode != "host" && mode != "container") {
		t.Fatalf("resolveSetupInputs interactive failed: %v %q %v", stacks, mode, serr)
	}
	if _, err := cleanRuns(repo, "missing-run-id"); err == nil {
		t.Fatal("expected cleanRuns error on missing run")
	}
	for _, tc := range [][]string{
		{"approve-deps"}, {"architect"}, {"answers"}, {"fast"},
		{"full"}, {"audit"}, {"commit"},
		{"evidence", "export", "--run-id", "r1", "--output", "/tmp/x", "--format", "xml"},
	} {
		if err := dispatchSubcommand(ctx, tc[0], tc[1:]); err == nil {
			t.Fatalf("expected error for missing/bad flags on %v", tc)
		}
	}
	eng2, err := loadEngine(ctx, repo, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng2.Hooks.RunDependencyScan(ctx, []state.ChangedEntry{{Path: "go.mod", Status: "M"}}); err != nil {
		t.Fatalf("RunDependencyScan failed: %v", err)
	}

	// Cover text output modes, gradle detectStack, merge_group/before events, bootstrap default manifest, and break-glass CI check.
	gDir := t.TempDir()
	writeCLIFile(t, filepath.Join(gDir, "build.gradle"), "")
	if detectStack(gDir) != "java" {
		t.Fatal("expected java for build.gradle")
	}
	gkDir := t.TempDir()
	writeCLIFile(t, filepath.Join(gkDir, "build.gradle.kts"), "")
	if detectStack(gkDir) != "java" {
		t.Fatal("expected java for build.gradle.kts")
	}
	if detectStack(t.TempDir()) != "go" {
		t.Fatal("expected go fallback")
	}
	if err := dispatchSubcommand(ctx, "run", []string{"doctor", "--root", repo}); err != nil {
		t.Fatalf("doctor text mode failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"bootstrap"}); err == nil {
		t.Fatal("expected bootstrap default manifest error")
	}
	evMG := filepath.Join(t.TempDir(), "mg.json")
	writeCLIFile(t, evMG, `{"merge_group":{"base_sha":"deadbeef"}}`)
	t.Setenv("GITHUB_EVENT_PATH", evMG)
	if sha, err := resolveCIBaseSHA(ctx, gc, ""); err != nil || sha != "deadbeef" {
		t.Fatalf("merge_group base_sha failed: %q %v", sha, err)
	}
	evBef := filepath.Join(t.TempDir(), "bef.json")
	writeCLIFile(t, evBef, `{"before":"cafebabe"}`)
	t.Setenv("GITHUB_EVENT_PATH", evBef)
	if sha, err := resolveCIBaseSHA(ctx, gc, ""); err != nil || sha != "cafebabe" {
		t.Fatalf("before base_sha failed: %q %v", sha, err)
	}
	t.Setenv("GITHUB_EVENT_PATH", "")
	t.Setenv("GITHUB_BASE_REF", "missing-branch")
	if _, err := resolveCIBaseSHA(ctx, gc, ""); err == nil {
		t.Fatal("expected missing GITHUB_BASE_REF error")
	}
	writeCLIFile(t, filepath.Join(repo, "bg.go"), "package demo\nfunc BG() int { return 1 }\n")
	writeCLIFile(t, filepath.Join(repo, "bg_test.go"), "package demo\nimport \"testing\"\nfunc TestBG(t *testing.T) { if BG()!=1 { t.Fatal() } }\n")
	runGitCmd(t, repo, "add", "bg.go", "bg_test.go")
	runGitCmd(t, repo, "commit", "-m", "fix: hotfix\n\nRtam-Break-Glass: INC-7\nRtam-Break-Glass-Reason: Emergency")
	if err := dispatchSubcommand(ctx, "verify", []string{"--ci", "--base", "HEAD~1", "--root", repo}); err == nil || !strings.Contains(err.Error(), "BREAK_GLASS_UNAPPROVED") {
		t.Fatalf("expected BREAK_GLASS_UNAPPROVED, got %v", err)
	}
	t.Setenv("RTAM_BREAK_GLASS_APPROVED", "true")
	if err := dispatchSubcommand(ctx, "verify", []string{"--ci", "--fast", "--base", "HEAD~1", "--root", repo}); err != nil {
		t.Fatalf("expected approved break-glass verify pass, got %v", err)
	}

	// Cover text modes for capture-rule, eval, clean, evidence json + missing, and full hooks with contracts/migrations/infra.
	plat := t.TempDir()
	for _, d := range []string{
		filepath.Join(plat, "policies", "incident-rules"),
		filepath.Join(plat, "containers", "gate-runner", "rules", "opengrep"),
		filepath.Join(plat, "evals", "cases"),
	} {
		_ = os.MkdirAll(d, 0o755)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"capture-rule", "--name", "txt-rule", "--type", "opengrep", "--platform-root", plat}); err != nil {
		t.Fatalf("capture-rule text mode failed: %v", err)
	}
	evalDir := t.TempDir()
	writeCLIFile(t, filepath.Join(evalDir, "c1", "case.yaml"), "name: c1\nstack: go\nkind: negative_control\nexpected_tier: 1\nexpected_outcome: PASS\n")
	writeCLIFile(t, filepath.Join(evalDir, "c1", "base", "rtam.yaml"), "schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"**/*_test.go\"]\n")
	writeCLIFile(t, filepath.Join(evalDir, "c1", "base", "go.mod"), "module e\n")
	writeCLIFile(t, filepath.Join(evalDir, "c1", "after", "a.go"), "package e\n")
	if err := dispatchSubcommand(ctx, "run", []string{"eval", "--cases", evalDir}); err != nil {
		t.Fatalf("eval text mode failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"start", "--slug", "clean-txt", "--allow-path", "docs/**", "--baseline-tests", "1", "--root", repo}); err != nil {
		t.Fatalf("start text mode failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"clean", "--all", "--root", repo}); err != nil {
		t.Fatalf("clean text mode failed: %v", err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"evidence", "export", "--run-id", "missing", "--output", filepath.Join(t.TempDir(), "e.json"), "--format", "json", "--root", repo}); err == nil {
		t.Fatal("expected missing evidence error")
	}
	// Personal-only config in --ci mode must fail closed.
	persRepo := t.TempDir()
	runGitCmd(t, persRepo, "init")
	runGitCmd(t, persRepo, "config", "user.email", "t@r.dev")
	runGitCmd(t, persRepo, "config", "user.name", "T")
	writeCLIFile(t, filepath.Join(persRepo, "go.mod"), "module p\n")
	runGitCmd(t, persRepo, "add", "-A")
	runGitCmd(t, persRepo, "commit", "-m", "init")
	_ = dispatchSubcommand(ctx, "init", []string{"--root", persRepo})
	if err := dispatchSubcommand(ctx, "verify", []string{"--ci", "--base", "HEAD", "--root", persRepo}); err == nil {
		t.Fatal("expected CI rejection for personal-only config")
	}

	// Exercise executeFullStack with OpenAPI, ProtoDir, EventsDir, Migrations, and InfraPaths.
	writeCLIFile(t, filepath.Join(repo, "api", "openapi.yaml"), "openapi: 3.0.3\ninfo:\n  title: t\n  version: \"1\"\npaths: {}\n")
	writeCLIFile(t, filepath.Join(repo, "db", "migrations", "001.sql"), "CREATE TABLE t (id INT);\n")
	writeCLIFile(t, filepath.Join(repo, "infra", "deploy.yaml"), "kind: Deployment\n")
	writeCLIFile(t, filepath.Join(repo, "events", "e.json"), `{"type":"object","properties":{"id":{"type":"integer"}}}`)
	writeCLIFile(t, filepath.Join(repo, "rtam.yaml"), strings.Join([]string{
		"schema_version: 1",
		"stack: go",
		"gate_images:\n  core: \"rtam-gates-core:local@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"",
		"service:",
		"  type: cli",
		"  exposed_surfaces: [\"none\"]",
		"allowed_paths: [\"**\"]",
		"test_paths: [\"**/*_test.go\"]",
		"infra_paths: [\"infra/*.yaml\"]",
		"contracts:",
		"  openapi: \"api/openapi.yaml\"",
		"  events_dir: \"events\"",
		"  migrations: \"db/migrations\"",
		"commands:",
		"  lint: \"true\"",
		"  static_analyze: \"true\"",
		"  native_sca: \"true\"",
		"  unit: 'go test -json -coverprofile=\"$RTAM_REPORTS_DIR/coverage.out\" ./...'",
		"  unit_report_format: \"go-json\"",
		"  coverage_report_path: \"coverage.out\"",
		"  integration: \"true\"",
		"  mutate: \"true\"",
		"  arch_fitness: \"true\"",
		"quality:",
		"  diff_coverage:",
		"    enabled: false",
	}, "\n")+"\n")
	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "feat: add contracts")
	if err := dispatchSubcommand(ctx, "verify", []string{"--base", "HEAD~1", "--allow-policy-change", "--root", repo, "--json"}); err != nil {
		t.Fatalf("verify with contracts/migrations/infra failed: %v", err)
	}

	// Exercise executeFullStack with Tier 2 DAST (mocked docker) + craftsmanship error paths in hooks.go.
	writeCLIFile(t, filepath.Join(repo, "rtam.yaml"), strings.Join([]string{
		"schema_version: 1",
		"stack: go",
		"gate_images:\n  core: \"rtam-gates-core:local\"\n  dast: \"rtam-gates-dast:local\"",
		"service:",
		"  type: http-api",
		"  exposed_surfaces: [\"http\"]",
		"allowed_paths: [\"**\"]",
		"test_paths: [\"**/*_test.go\"]",
		"risk_triggers:",
		"  lockfiles: [\"go.mod\"]",
		"dast:",
		"  dockerfile: \"Dockerfile\"",
		"  health_url: \"http://app:8080/health\"",
		"commands:",
		"  lint: \"true\"",
		"  static_analyze: \"true\"",
		"  native_sca: \"true\"",
		"  unit: 'go test -json -coverprofile=\"$RTAM_REPORTS_DIR/coverage.out\" ./...'",
		"  unit_report_format: \"go-json\"",
		"  coverage_report_path: \"coverage.out\"",
		"  integration: \"true\"",
		"  mutate: \"true\"",
		"quality:",
		"  diff_coverage:",
		"    enabled: true",
		"    min_line_percent: 10",
	}, "\n")+"\n")
	writeCLIFile(t, filepath.Join(repo, "Dockerfile"), "FROM scratch\n")
	runGitCmd(t, repo, "add", "rtam.yaml", "Dockerfile")
	runGitCmd(t, repo, "commit", "-m", "chore: enable dast")
	if err := dispatchSubcommand(ctx, "verify", []string{"--base", "HEAD~1", "--tier", "2", "--allow-policy-change", "--root", repo, "--json"}); err != nil {
		t.Fatalf("verify tier 2 dast failed: %v", err)
	}

	// Cover craftsmanship error branches (COVERAGE_REPORT_MISSING, DIFF_COVERAGE_BELOW_THRESHOLD, DUPLICATION, COMPLEXITY) & unified approve with changed lockfile.
	engHooks, err := loadEngine(ctx, repo, false)
	if err != nil {
		t.Fatal(err)
	}
	optsH := liveHooksOptions{Git: engHooks.Git, Loaded: engHooks.Loaded, BaseSHA: "HEAD~1", AllowedGlobs: []string{"**"}, UseStatic: true, StaticEntries: []state.ChangedEntry{{Path: "add.go", Status: "U"}}}
	cfgCov := engHooks.Loaded.Config
	covOn := true
	cfgCov.Quality.DiffCoverage.Enabled = &covOn
	cfgCov.Quality.DiffCoverage.MinLinePercent = 80
	diffLinesH, err := computeDiffAddedLines(ctx, optsH, optsH.StaticEntries)
	if err != nil {
		t.Fatal(err)
	}
	if err := runDiffCoverageGate(ctx, optsH, &cfgCov, optsH.StaticEntries, gateStacks.UnitOutcome{HasCoverage: false}, diffLinesH); err == nil {
		t.Fatal("expected COVERAGE_REPORT_MISSING")
	}
	if err := runDiffCoverageGate(ctx, optsH, &cfgCov, optsH.StaticEntries, gateStacks.UnitOutcome{
		HasCoverage: true,
		Coverage:    map[string]*gates.FileCoverage{"add.go": {Lines: map[int]bool{2: false}}},
	}, diffLinesH); err == nil {
		t.Fatal("expected DIFF_COVERAGE_BELOW_THRESHOLD")
	}
	warnRec := gates.NewWarningRecorder()
	ctxWarn := gates.WithWarningRecorder(ctx, warnRec)
	var progBuf strings.Builder
	ctxWarn = gates.WithProgressWriter(ctxWarn, &progBuf)
	optsSkip := optsH
	optsSkip.StaticEntries = []state.ChangedEntry{{Path: "frontend/app.go", Status: "U"}, {Path: "add.go", Status: "U"}}
	writeCLIFile(t, filepath.Join(repo, "frontend", "app.go"), "package frontend\nfunc X() {}\n")
	diffLinesSkip, err := computeDiffAddedLines(ctxWarn, optsSkip, optsSkip.StaticEntries)
	if err != nil {
		t.Fatal(err)
	}
	if err := runDiffCoverageGate(ctxWarn, optsSkip, &cfgCov, optsSkip.StaticEntries, gateStacks.UnitOutcome{
		HasCoverage: true,
		Coverage:    map[string]*gates.FileCoverage{"add.go": {Lines: map[int]bool{2: false}}},
	}, diffLinesSkip); err == nil || !strings.Contains(err.Error(), "DIFF_COVERAGE_BELOW_THRESHOLD") {
		t.Fatalf("expected DIFF_COVERAGE_BELOW_THRESHOLD with skipped warning, got %v", err)
	}
	if ws := warnRec.Snapshot(); len(ws) != 1 || !strings.Contains(ws[0], "frontend") {
		t.Fatalf("expected WarningRecorder to capture frontend skip warning, got %+v", ws)
	}
	if !strings.Contains(progBuf.String(), "frontend") {
		t.Fatalf("expected progress writer to emit frontend skip warning, got %q", progBuf.String())
	}
	covOff := false
	cfgCov.Quality.DiffCoverage.Enabled = &covOff
	writeCLIFile(t, filepath.Join(binDir, "jscpd"), "#!/bin/sh\n"+`for a in "$@"; do if [ "$prev" = "--output" ]; then mkdir -p "$a" && echo '{"duplicates":[{"lines":30,"firstFile":{"name":"add.go","start":1},"secondFile":{"name":"bg.go","start":1}}]}' > "$a/jscpd-report.json"; fi; prev="$a"; done`+"\n")
	if _, err := executeFastStack(ctx, optsH, repo, t.TempDir(), &cfgCov); err == nil {
		t.Fatal("expected DUPLICATION_THRESHOLD_EXCEEDED")
	}
	writeCLIFile(t, filepath.Join(binDir, "jscpd"), "#!/bin/sh\n"+`for a in "$@"; do if [ "$prev" = "--output" ]; then mkdir -p "$a" && echo '{"duplicates":[]}' > "$a/jscpd-report.json"; fi; prev="$a"; done`+"\n")
	writeCLIFile(t, filepath.Join(binDir, "lizard"), "#!/bin/sh\ncase \"$PWD\" in *rtam-lizard-base*) echo '4,1,10,2,5,Add@1-5@add.go,add.go,Add,Add(),1,5,1';; *) echo '120,25,200,9,130,Add@1-120@add.go,add.go,Add,Add(),1,120,8';; esac\n")
	if _, err := executeFastStack(ctx, optsH, repo, t.TempDir(), &cfgCov); err == nil {
		t.Fatal("expected COMPLEXITY_THRESHOLD_EXCEEDED")
	}
	writeCLIFile(t, filepath.Join(binDir, "lizard"), "#!/bin/sh\necho '4,1,10,2,5,1,Add@1-5,add.go'\n")
	// Changed lockfile triggers unified approval card and NON_INTERACTIVE_TTY guard.
	cfgLintFail := engHooks.Loaded.Config
	cfgLintFail.Commands.Lint = "exit 1"
	if _, err := executeFastStack(ctx, optsH, repo, t.TempDir(), &cfgLintFail); err == nil {
		t.Fatal("expected executeFastStack lint error")
	}
	cfgStaticFail := engHooks.Loaded.Config
	cfgStaticFail.Commands.StaticAnalyze = "exit 1"
	if _, err := executeFastStack(ctx, optsH, repo, t.TempDir(), &cfgStaticFail); err == nil {
		t.Fatal("expected executeFastStack static error")
	}
	writeCLIFile(t, filepath.Join(binDir, "opengrep"), "#!/bin/sh\necho og-err; exit 1\n")
	if _, err := executeFastStack(ctx, optsH, repo, t.TempDir(), &engHooks.Loaded.Config); err == nil {
		t.Fatal("expected executeFastStack opengrep error")
	}
	writeCLIFile(t, filepath.Join(binDir, "opengrep"), "#!/bin/sh\nexit 0\n")
	// Full hooks with contracts/migrations/infra.
	cfgFull := engHooks.Loaded.Config
	cfgFull.Contracts.OpenAPI = "api/openapi.yaml"
	cfgFull.Contracts.Migrations = "db/migrations"
	cfgFull.Contracts.EventsDir = "events"
	cfgFull.InfraPaths = []string{"infra/*.yaml"}
	optsFull := liveHooksOptions{Git: engHooks.Git, Loaded: engHooks.Loaded, BaseSHA: "HEAD~2", AllowedGlobs: []string{"**"}, UseStatic: true, StaticEntries: []state.ChangedEntry{
		{Path: "api/openapi.yaml", Status: "A"},
		{Path: "db/migrations/001.sql", Status: "A"},
		{Path: "infra/deploy.yaml", Status: "A"},
		{Path: "events/e.json", Status: "A"},
	}}
	if _, err := executeFullStack(ctx, optsFull, repo, t.TempDir(), 2, &cfgFull); err != nil {
		t.Fatalf("executeFullStack with contracts/infra failed: %v", err)
	}

	// Cover run approve with changed lockfile (pipe non-TTY), cmdVerify anti-cheat failure, and cmdClean active lock error.
	writeCLIFile(t, filepath.Join(repo, "bad_supp.go"), "package demo\n//"+"nolint\nfunc Bad() {}\n")
	runGitCmd(t, repo, "add", "bad_supp.go")
	runGitCmd(t, repo, "commit", "-m", "bad supp")
	if err := dispatchSubcommand(ctx, "verify", []string{"--base", "HEAD~1", "--root", repo}); err == nil || !strings.Contains(err.Error(), "SUPPRESSION_TOKEN_DETECTED") {
		t.Fatalf("expected SUPPRESSION_TOKEN_DETECTED from verify, got %v", err)
	}
	runGitCmd(t, repo, "reset", "--hard", "HEAD~1")
	sLock, err := engHooks.Start(ctx, engine.StartOptions{Slug: "active-lock", AllowDirtyBaseline: true, BaselineUnitTests: 1})
	if err != nil {
		t.Fatal(err)
	}
	writeCLIFile(t, filepath.Join(repo, "go.mod"), "module demo\n// bump\n")
	origIn := os.Stdin
	rP, wP, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	_ = wP.Close()
	os.Stdin = rP
	depErr := dispatchSubcommand(ctx, "run", []string{"approve", "--run-id", sLock.RunID, "--approval-id", "apr-test", "--reason", "test", "--root", repo})
	os.Stdin = origIn
	_ = rP.Close()
	if depErr == nil || !strings.Contains(depErr.Error(), "NON_INTERACTIVE_TTY") {
		t.Fatalf("expected NON_INTERACTIVE_TTY from run approve, got %v", depErr)
	}
	runGitCmd(t, repo, "checkout", "--", "go.mod")
	stStore, err := state.OpenExistingRunStore(repo, sLock.RunID)
	if err != nil {
		t.Fatal(err)
	}
	unlockRun, err := stStore.Lock(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatchSubcommand(ctx, "run", []string{"clean", "--run-id", sLock.RunID, "--root", repo}); err == nil {
		t.Fatal("expected clean error on active locked run")
	}
	unlockRun()
}

func TestEmbeddedTemplatesAndRepoConfigValidate(t *testing.T) {
	for _, stack := range []string{"go", "python", "typescript", "dotnet", "java"} {
		name := "rtam-" + stack + ".yaml"
		raw, err := templates.FS.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := config.ParseAndValidate(raw); err != nil {
			t.Fatalf("template %s failed schema validation: %v", name, err)
		}
	}
	repoCfgPath := filepath.Join("..", "..", "rtam.yaml")
	raw, err := os.ReadFile(repoCfgPath)
	if err != nil {
		t.Fatalf("read repo rtam.yaml: %v", err)
	}
	if _, err := config.ParseAndValidate(raw); err != nil {
		t.Fatalf("repo rtam.yaml failed schema validation: %v", err)
	}
}

func TestVerifyEpicMilestoneCompletionGuards(t *testing.T) {
	ep := &epic.Epic{}
	if err := verifyEpicMilestoneCompletion(ep, "M1", "", "abcdef1", ""); err == nil || !strings.Contains(err.Error(), "EPIC_RUN_REQUIRED") {
		t.Fatalf("expected EPIC_RUN_REQUIRED for empty runID, got %v", err)
	}
}

func TestFormatApprovalPromptAndInitJSON(t *testing.T) {
	// DecisionCard formatting renders title, risk, blast radius, evidence, and options.
	card := state.ApprovalRequest{
		ApprovalID: "apr-abc123",
		Scope:      "config",
		Risk:       "high",
		Digest:     "deadbeef",
		Decision: &state.DecisionCard{
			Kind:        "config",
			Title:       "Approve config change (apr-abc123)",
			Summary:     "Threshold lowered in rtam.yaml",
			WhyNeeded:   "Protected config file changed.",
			BlastRadius: []string{"rtam.yaml"},
			Evidence:    []string{"lowers diff_coverage 80 -> 40\x1b[31m\x1b]52;c;evil\x07\rspoof\u202e"},
			Options: []state.DecisionOption{
				{ID: "revert", Label: "Revert rtam.yaml", Pros: []string{"Safe"}, Cons: []string{"Drops edit"}, Risk: "low", Recommended: true, Command: "git checkout -- rtam.yaml"},
			},
		},
	}
	rendered := formatApprovalPrompt(card)
	for _, want := range []string{"Approve config change", "summary:", "Threshold lowered", "Protected config file changed.", "rtam.yaml", "lowers diff_coverage", "[recommended]", "pros:", "cons:", "git checkout -- rtam.yaml"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected %q in rendered prompt:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "\x1b") || strings.Contains(rendered, "\r") || strings.Contains(rendered, "\u202e") || strings.Contains(rendered, "evil") {
		t.Fatalf("expected ANSI/OSC/CR/BiDi sequences stripped from rendered prompt:\n%q", rendered)
	}
	// Fallback formatting when Decision is nil.
	legacy := formatApprovalPrompt(state.ApprovalRequest{ApprovalID: "apr-0", Scope: "deps", Risk: "medium", Problem: "p", Description: "d", ProposedSolution: "s", Digest: "dig"})
	if !strings.Contains(legacy, "problem:  p") || !strings.Contains(legacy, "detail:   d") {
		t.Fatalf("unexpected legacy prompt:\n%s", legacy)
	}

	// rtam init --json emits structured NEEDS_SERVICE_PROFILE output on an ambiguous repo.
	ambigDir := t.TempDir()
	writeCLIFile(t, filepath.Join(ambigDir, "go.mod"), "module example.com/plain\n\ngo 1.24\n")
	writeCLIFile(t, filepath.Join(ambigDir, "plain.go"), "package plain\n")
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	initErr := dispatchSubcommand(context.Background(), "init", []string{"--root", ambigDir, "--team", "--json"})
	_ = w.Close()
	os.Stdout = origStdout
	if initErr != nil {
		t.Fatalf("init --json failed: %v", initErr)
	}
	var buf strings.Builder
	tmp := make([]byte, 4096)
	for {
		n, rerr := r.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if rerr != nil {
			break
		}
	}
	var parsed initJSONOutput
	if err := json.Unmarshal([]byte(buf.String()), &parsed); err != nil {
		t.Fatalf("invalid init --json output: %v\nraw=%s", err, buf.String())
	}
	if parsed.Status != "NEEDS_SERVICE_PROFILE" || !parsed.NeedsConfirmation || len(parsed.InspectedMarkers) == 0 || len(parsed.ProfileImpacts) != 5 || !strings.Contains(parsed.NextCommand, "--team") {
		t.Fatalf("unexpected NEEDS_SERVICE_PROFILE JSON: %+v", parsed)
	}
}
