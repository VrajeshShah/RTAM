package gates

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/state"
)

func initGatesGitRepo(t *testing.T) (string, *state.GitClient, string) {
	t.Helper()
	ctx := context.Background()
	repo := t.TempDir()
	runGit := func(args ...string) {
		c := exec.Command("git", args...)
		c.Dir = repo
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@rtam.dev")
	runGit("config", "user.name", "RTAM Test")
	writeGatesFile(t, filepath.Join(repo, "rtam.yaml"), "schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"**/*_test.go\"]\n")
	writeGatesFile(t, filepath.Join(repo, "api", "openapi.yaml"), "openapi: 3.0.3\ninfo:\n  title: t\n  version: \"1\"\npaths: {}\n")
	writeGatesFile(t, filepath.Join(repo, "proto", "v1", "a.proto"), "syntax = \"proto3\";\n")
	runGit("add", "-A")
	runGit("commit", "-m", "base")
	gc, err := state.NewGitClient(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	baseSHA, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return repo, gc, baseSHA
}

func writeGatesFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func installFakeBin(t *testing.T, dir, name, script string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestAntiCheatAndReportParsing(t *testing.T) {
	ctx := context.Background()
	repo, gc, baseSHA := initGatesGitRepo(t)
	baseDigest, err := state.ComputePolicyManifestDigest(ctx, gc, ".")
	if err != nil {
		t.Fatal(err)
	}

	if err := CheckPolicyTamper(ctx, gc, ".", baseDigest, []state.ChangedEntry{{Path: ".github/workflows/ci.yml", Status: "M"}}, false); err == nil {
		t.Fatal("expected POLICY_TAMPER_DETECTED on root workflow")
	}
	if err := CheckPolicyTamper(ctx, gc, ".", baseDigest, []state.ChangedEntry{{Path: "rtam.yaml", Status: "M"}}, false); err == nil {
		t.Fatal("expected POLICY_TAMPER_DETECTED on rtam.yaml")
	}
	writeGatesFile(t, filepath.Join(repo, "rtam.yaml"), "schema_version: 1\nstack: python\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"tests/**\"]\n")
	if err := CheckPolicyTamper(ctx, gc, ".", baseDigest, []state.ChangedEntry{{Path: "README.md", Status: "M"}}, false); err == nil {
		t.Fatal("expected POLICY_TAMPER_DETECTED on manifest drift")
	}
	if err := CheckPolicyTamper(ctx, gc, ".", baseDigest, []state.ChangedEntry{{Path: "rtam.yaml", Status: "M"}}, true); err != nil {
		t.Fatalf("expected allowPolicyChange bypass, got %v", err)
	}

	writeGatesFile(t, filepath.Join(repo, "README.md"), "//"+"nolint allowed in docs\n")
	writeGatesFile(t, filepath.Join(repo, "evals", "cases", "c1", "case.yaml"), "name: c1\n")
	writeGatesFile(t, filepath.Join(repo, "evals", "cases", "c1", "after", "a_test.go"), "package p\nfunc F() { "+"t."+"Skip"+"() }\n")
	if err := CheckSuppressionTokens(ctx, gc, baseSHA, []state.ChangedEntry{
		{Path: "README.md", Status: "U"},
		{Path: "evals/cases/c1/after/a_test.go", Status: "U"},
	}, nil); err != nil {
		t.Fatalf("expected docs and eval fixture skipped, got %v", err)
	}

	writeGatesFile(t, filepath.Join(repo, "bad.go"), "package bad\n//"+"nolint\n")
	if err := CheckSuppressionTokens(ctx, gc, baseSHA, []state.ChangedEntry{{Path: "bad.go", Status: "U"}}, nil); err == nil {
		t.Fatal("expected SUPPRESSION_TOKEN_DETECTED on bad.go")
	}
	if err := CheckSuppressionTokens(ctx, gc, baseSHA, nil, []string{"[invalid"}); err == nil {
		t.Fatal("expected invalid regex error")
	}

	if n, err := ParseUnitTestCount("go-json", []byte(`{"Package":"p","Test":"TestA","Action":"pass"}`+"\n")); err != nil || n != 1 {
		t.Fatalf("go-json count: %d %v", n, err)
	}
	if n, err := ParseUnitTestCount("junit", []byte(`<testsuites><testsuite tests="3"/><testsuite tests="2"/></testsuites>`)); err != nil || n != 5 {
		t.Fatalf("junit count: %d %v", n, err)
	}
	if n, err := ParseUnitTestCount("trx", []byte(`<TestRun><ResultSummary><Counters total="4" executed="4"/></ResultSummary></TestRun>`)); err != nil || n != 4 {
		t.Fatalf("trx count: %d %v", n, err)
	}
	if _, err := ParseUnitTestCount("bad", nil); err == nil {
		t.Fatal("expected unsupported format error")
	}
}

func TestRunnerAndHostCacheResolver(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	t.Setenv("RTAM_HOME", home)
	repo, gc, baseSHA := initGatesGitRepo(t)

	writeGatesFile(t, filepath.Join(repo, "go.mod"), "module example.com/app\n")
	d1, chg, err := ComputeLockfileDigest(repo, ".", []state.ChangedEntry{
		{Path: "go.mod", Status: "M"},
		{Path: "go.sum", Status: "D"},
	}, []string{"go.mod", "go.sum"})
	if err != nil || !chg || d1 == "" {
		t.Fatalf("ComputeLockfileDigest failed: %q %v %v", d1, chg, err)
	}

	allowed := []string{"**"}
	mReq := state.ManifestReq{Git: gc, ServiceRelDir: ".", BaseSHA: baseSHA, AllowedRepoGlobs: allowed}
	m1, err := state.BuildSourceManifest(ctx, mReq)
	if err != nil {
		t.Fatal(err)
	}
	invReq := InvarianceReq{Git: gc, ServiceRelDir: ".", BaseSHA: baseSHA, AllowedRepoGlobs: allowed, ExpectedManifest: m1.CanonicalHash}
	if _, err := VerifyManifestInvariance(ctx, invReq); err != nil {
		t.Fatalf("expected invariant manifest match, got %v", err)
	}
	writeGatesFile(t, filepath.Join(repo, "stray.txt"), "drift\n")
	if _, err := VerifyManifestInvariance(ctx, invReq); err == nil {
		t.Fatal("expected SOURCE_MUTATED_MID_GATE")
	}

	out, err := RunShellCommand(ctx, repo, t.TempDir(), "HEAD", `test -n "$RTAM_REPORTS_DIR" && echo ok`)
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("RunShellCommand failed: %v %q", err, string(out))
	}
	if _, err := RunShellCommand(ctx, repo, t.TempDir(), "HEAD", "exit 2"); err == nil {
		t.Fatalf("expected error from RunShellCommand exit 2")
	}

	cacheTool := filepath.Join(home, "cache", "tools", "mytool")
	writeGatesFile(t, cacheTool, "#!/bin/sh\necho 'mytool 1.2.3'\n")
	if err := os.Chmod(cacheTool, 0o755); err != nil {
		t.Fatal(err)
	}
	rt, err := ResolveTool(ctx, ToolSpec{Name: "mytool", VersionArgs: []string{"--version"}, ExpectedVersion: "1.2.3"}, "", false)
	if err != nil || rt.Mode != ModeHostCache {
		t.Fatalf("expected ModeHostCache, got %+v %v", rt, err)
	}
}

func TestScannersAndContractsWithFakeTools(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	installFakeBin(t, binDir, "gitleaks", "exit 0")
	installFakeBin(t, binDir, "opengrep", "exit 0")
	installFakeBin(t, binDir, "osv-scanner", `case "$*" in *cyclonedx*) echo '{"components":[]}';; *) echo '{"results":[]}';; esac`)
	installFakeBin(t, binDir, "conftest", "cat >/dev/null; exit 0")
	installFakeBin(t, binDir, "oasdiff", "exit 0")
	installFakeBin(t, binDir, "buf", "exit 0")
	installFakeBin(t, binDir, "jscpd", `for a in "$@"; do if [ "$prev" = "--output" ]; then mkdir -p "$a" && echo '{"duplicates":[]}' > "$a/jscpd-report.json"; fi; prev="$a"; done`)
	installFakeBin(t, binDir, "lizard", `echo '10,2,20,1,12,1,Foo@1-10,pkg/main.go'`)

	repo, gc, baseSHA := initGatesGitRepo(t)
	writeGatesFile(t, filepath.Join(repo, "pkg", "main.go"), "package pkg\nfunc Foo() int { return 1 }\n")
	writeGatesFile(t, filepath.Join(repo, "db", "migrations", "001.sql"), "CREATE TABLE t (id INT);\n")
	writeGatesFile(t, filepath.Join(repo, "infra", "deploy.yaml"), "kind: Deployment\n")
	writeGatesFile(t, filepath.Join(repo, "api", "openapi.yaml"), "openapi: 3.0.3\ninfo:\n  title: t\n  version: \"2\"\npaths: {}\n")
	writeGatesFile(t, filepath.Join(repo, "go.mod"), "module example.com/app\n")

	entries := []state.ChangedEntry{
		{Path: "pkg/main.go", Status: "U"},
		{Path: "db/migrations/001.sql", Status: "U"},
		{Path: "infra/deploy.yaml", Status: "U"},
		{Path: "api/openapi.yaml", Status: "M"},
		{Path: "proto/v1/a.proto", Status: "M"},
		{Path: "go.mod", Status: "U"},
	}
	if err := RunScopedGitleaks(ctx, repo, filepath.Join(t.TempDir(), "gl"), "", false, entries); err != nil {
		t.Fatalf("RunScopedGitleaks: %v", err)
	}
	if err := RunOpenGrep(ctx, repo, filepath.Join(t.TempDir(), "og"), "", false, entries); err != nil {
		t.Fatalf("RunOpenGrep: %v", err)
	}

	reportsDir := t.TempDir()
	polDir := t.TempDir()
	sc := ScannerContext{RepoRoot: repo, ServiceRelDir: ".", ReportsDir: reportsDir, Entries: entries}
	if sum, err := RunOSVAndLicenses(ctx, sc, polDir, reportsDir, []string{"go.mod"}, true); err != nil || !strings.Contains(sum, "osv_ok=true") {
		t.Fatalf("RunOSVAndLicenses: %q %v", sum, err)
	}
	cfg := &config.RepoConfig{
		Stack: "go", TestPaths: []string{"**/*_test.go"}, InfraPaths: []string{"infra/*.yaml"},
		Contracts: config.ContractsConfig{OpenAPI: "api/openapi.yaml", ProtoDir: "proto", Migrations: "db/migrations"},
	}
	if err := RunSQLMigrationPolicy(ctx, sc, polDir, cfg.Contracts.Migrations); err != nil {
		t.Fatalf("RunSQLMigrationPolicy: %v", err)
	}
	if err := RunInfraPolicy(ctx, sc, filepath.Join(t.TempDir(), "inf"), cfg.InfraPaths); err != nil {
		t.Fatalf("RunInfraPolicy: %v", err)
	}
	tfDir := filepath.Join(repo, "infra")
	if err := os.MkdirAll(tfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte("resource \"aws_s3_bucket\" \"b\" {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "Dockerfile"), []byte("FROM ubuntu:24.04\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scInfra := sc
	scInfra.Entries = append(append([]state.ChangedEntry{}, entries...),
		state.ChangedEntry{Path: "infra/main.tf", Status: "A"},
		state.ChangedEntry{Path: "Dockerfile", Status: "A"},
	)
	if err := RunInfraPolicy(ctx, scInfra, filepath.Join(t.TempDir(), "inftf"), []string{"infra/*.tf", "Dockerfile"}); err != nil {
		t.Fatalf("RunInfraPolicy tf/dockerfile: %v", err)
	}
	if err := RunContractDiffs(ctx, ContractDiffReq{Scanner: sc, Git: gc, BaseSHA: baseSHA, ServiceDir: repo, Config: cfg}); err != nil {
		t.Fatalf("RunContractDiffs: %v", err)
	}
	if res, err := RunJSCPD(ctx, sc, cfg, 10); err != nil || res.Status != "PASS" {
		t.Fatalf("RunJSCPD: %+v %v", res, err)
	}
	diffLines := ParseUnifiedDiffAddedLines("--- a/x\n+++ b/pkg/main.go\n@@ -0,0 +1,2 @@\n+package pkg\n+func Foo() int { return 1 }\n")
	CollectUntrackedLines(repo, []state.ChangedEntry{{Path: "pkg/main.go", Status: "U"}}, diffLines)
	if cres, err := RunLizardComplexity(ctx, sc, gc, baseSHA, cfg, diffLines); err != nil || cres.Status != "PASS" {
		t.Fatalf("RunLizardComplexity: %+v %v", cres, err)
	}

	// Container mode argument building via unified assembleContainerArgs + error formatting.
	args := assembleContainerArgs(ContainerExecSpec{
		Tool: "conftest", Image: "img:1", WorkDir: "/workspace", Stdin: []byte("{}"),
		Mounts: []ContainerMount{{HostPath: repo, ContainerPath: "/workspace", ReadOnly: true}},
		Args:   []string{"conftest", "test", "-"},
	}, "rtam-conftest-abc123")
	wantRepo := repo
	if resolved, rerr := filepath.EvalSymlinks(repo); rerr == nil {
		wantRepo = resolved
	}
	if strings.Join(args, " ") != "run --name rtam-conftest-abc123 -i -w /workspace -v "+wantRepo+":/workspace:ro img:1 conftest test -" {
		t.Fatalf("unexpected container args: %v", args)
	}
	if (&AntiCheatViolation{Code: "X", Details: []string{"a"}}).Error() != "X: a" {
		t.Fatal("AntiCheatViolation.Error mismatch")
	}
	if !strings.Contains((&MissingToolError{Tool: "t", Hint: "h"}).Error(), "MISSING_TOOL") {
		t.Fatal("MissingToolError.Error mismatch")
	}
	_ = detectSELinuxMountSuffix()

	// Failure paths in scanners + resolver + contracts.
	installFakeBin(t, binDir, "gitleaks", "echo leak >&2; exit 1")
	if err := RunScopedGitleaks(ctx, repo, filepath.Join(t.TempDir(), "glf"), "", false, entries); err == nil {
		t.Fatal("expected gitleaks failure")
	}
	installFakeBin(t, binDir, "opengrep", "echo og-fail; exit 1")
	if err := RunOpenGrep(ctx, repo, filepath.Join(t.TempDir(), "ogf"), "", false, entries); err == nil {
		t.Fatal("expected opengrep failure")
	}
	installFakeBin(t, binDir, "osv-scanner", "echo vuln-found; exit 1")
	if _, err := RunOSVAndLicenses(ctx, sc, polDir, reportsDir, []string{"go.mod"}, true); err == nil {
		t.Fatal("expected osv failure")
	}
	installFakeBin(t, binDir, "conftest", "cat >/dev/null; echo deny; exit 1")
	if err := RunSQLMigrationPolicy(ctx, sc, polDir, cfg.Contracts.Migrations); err == nil {
		t.Fatal("expected sql migration policy violation")
	}
	if err := RunInfraPolicy(ctx, sc, filepath.Join(t.TempDir(), "inff"), cfg.InfraPaths); err == nil {
		t.Fatal("expected infra policy violation")
	}
	if err := RunInfraPolicy(ctx, scInfra, filepath.Join(t.TempDir(), "inftff"), []string{"infra/*.tf"}); err == nil {
		t.Fatal("expected terraform infra policy violation")
	}
	if err := RunInfraPolicy(ctx, scInfra, filepath.Join(t.TempDir(), "infdf"), []string{"Dockerfile"}); err == nil {
		t.Fatal("expected dockerfile infra policy violation")
	}
	installFakeBin(t, binDir, "oasdiff", "echo breaking; exit 1")
	if err := RunContractDiffs(ctx, ContractDiffReq{Scanner: sc, Git: gc, BaseSHA: baseSHA, ServiceDir: repo, Config: cfg}); err == nil {
		t.Fatal("expected oasdiff breaking error")
	}
	installFakeBin(t, binDir, "oasdiff", "exit 0")
	installFakeBin(t, binDir, "buf", "echo proto-break; exit 1")
	if err := RunContractDiffs(ctx, ContractDiffReq{Scanner: sc, Git: gc, BaseSHA: baseSHA, ServiceDir: repo, Config: cfg}); err == nil {
		t.Fatal("expected buf breaking error")
	}
	installFakeBin(t, binDir, "jscpd", "echo jscpd-err; exit 1")
	scFresh := sc
	scFresh.ReportsDir = t.TempDir()
	if _, err := RunJSCPD(ctx, scFresh, cfg, 10); err == nil {
		t.Fatal("expected jscpd missing report error")
	}
	disabled := false
	cfgOff := &config.RepoConfig{Stack: "go", Quality: config.QualityConfig{
		Duplication: config.DuplicationConfig{Enabled: &disabled},
		Complexity:  config.ComplexityConfig{Enabled: &disabled},
	}}
	if res, err := RunJSCPD(ctx, sc, cfgOff, 10); err != nil || res.Status != "SKIPPED" {
		t.Fatalf("expected JSCPD SKIPPED, got %+v %v", res, err)
	}
	if res, err := RunLizardComplexity(ctx, sc, gc, baseSHA, cfgOff, diffLines); err != nil || res.Status != "SKIPPED" {
		t.Fatalf("expected Lizard SKIPPED, got %+v %v", res, err)
	}
	if h, c := serviceScanTargets(repo, "services/api"); h == repo || c != "/workspace/services/api" {
		t.Fatalf("unexpected serviceScanTargets: %q %q", h, c)
	}
	if h, c := buildOSVScopeArgs(repo, "services/api", nil); len(h) != 2 || c[1] != "/workspace/services/api" {
		t.Fatalf("unexpected buildOSVScopeArgs: %v %v", h, c)
	}
	if _, err := decodeInfraDocuments([]byte(":\n  - [bad")); err == nil {
		t.Fatal("expected decodeInfraDocuments error")
	}
	if err := verifySBOMLicenses(ctx, &ResolvedTool{Mode: ModeHostPATH, BinaryPath: filepath.Join(binDir, "conftest")}, polDir, nil, os.ErrInvalid); err == nil {
		t.Fatal("expected verifySBOMLicenses empty sbom error")
	}
	if err := verifySBOMLicenses(ctx, &ResolvedTool{Mode: ModeHostPATH, BinaryPath: filepath.Join(binDir, "conftest")}, polDir, nil, nil); err != nil {
		t.Fatalf("expected verifySBOMLicenses nil sbom/err skip, got %v", err)
	}
	installFakeBin(t, binDir, "conftest", "cat >/dev/null; echo bad-lic; exit 1")
	if err := verifySBOMLicenses(ctx, &ResolvedTool{Mode: ModeHostPATH, BinaryPath: filepath.Join(binDir, "conftest")}, polDir, []byte(`{"components":[]}`), nil); err == nil {
		t.Fatal("expected verifySBOMLicenses conftest error")
	}

	// Cover collectBaseLizardFuncs against a tracked modified file at BASE_SHA.
	writeGatesFile(t, filepath.Join(repo, "base_mod.go"), "package main\nfunc Old() int { return 1 }\n")
	execGit := func(args ...string) {
		c := exec.Command("git", args...)
		c.Dir = repo
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	execGit("add", "base_mod.go")
	execGit("commit", "-m", "add base_mod")
	baseModSHA, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	writeGatesFile(t, filepath.Join(repo, "base_mod.go"), "package main\nfunc Old() int { return 2 }\n")
	scMod := ScannerContext{RepoRoot: repo, ServiceRelDir: ".", ReportsDir: t.TempDir(), Entries: []state.ChangedEntry{{Path: "base_mod.go", Status: "M"}}}
	if res, err := RunLizardComplexity(ctx, scMod, gc, baseModSHA, cfg, map[string]map[int]bool{"base_mod.go": {2: true}}); err != nil || res.Status != "PASS" {
		t.Fatalf("RunLizardComplexity modified file failed: %+v %v", res, err)
	}

	// Cover empty-entry early returns + evalSingleInfraFile parse error + non-yaml skip.
	if err := RunOpenGrep(ctx, repo, t.TempDir(), "", false, []state.ChangedEntry{{Path: "gone.go", Status: "D"}}); err != nil {
		t.Fatal(err)
	}
	if sum, err := RunOSVAndLicenses(ctx, ScannerContext{RepoRoot: repo, ServiceRelDir: ".", Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}}}, polDir, "", []string{"go.mod"}, true); err != nil || sum != "" {
		t.Fatalf("expected empty lockfile skip, got %q %v", sum, err)
	}
	if err := evalSingleInfraFile(ctx, &ResolvedTool{Mode: ModeHostPATH, BinaryPath: "true"}, repo, polDir, "ignored.txt"); err != nil {
		t.Fatal(err)
	}
	writeGatesFile(t, filepath.Join(repo, "infra", "bad.yaml"), ":\n  - [bad\n")
	if err := evalSingleInfraFile(ctx, &ResolvedTool{Mode: ModeHostPATH, BinaryPath: "true"}, repo, t.TempDir(), "infra/bad.yaml"); err == nil {
		t.Fatal("expected INFRA_PARSE_ERROR")
	}
	if err := RunInfraPolicy(ctx, ScannerContext{Entries: []state.ChangedEntry{{Path: "a.go", Status: "M"}}}, t.TempDir(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := RunJSCPD(ctx, ScannerContext{Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}}}, cfg, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := RunLizardComplexity(ctx, ScannerContext{Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}}}, gc, baseModSHA, cfg, nil); err != nil {
		t.Fatal(err)
	}
}

func TestBuildOSVScopeArgsAndSplitStderr(t *testing.T) {
	repo := t.TempDir()
	writeGatesFile(t, filepath.Join(repo, "go.mod"), "module example.com/app\n")
	writeGatesFile(t, filepath.Join(repo, "svc", "go.mod"), "module example.com/svc\n")

	host, cont := buildOSVScopeArgs(repo, ".", []string{"go.mod", "go.sum", "svc/go.sum", "orphan/go.sum"})
	wantHost := "-L go.mod -L svc/go.mod"
	wantCont := "-L /workspace/go.mod -L /workspace/svc/go.mod"
	if strings.Join(host, " ") != wantHost || strings.Join(cont, " ") != wantCont {
		t.Fatalf("unexpected osv args: host=%v cont=%v", host, cont)
	}
	if h, c := buildOSVScopeArgs(repo, ".", []string{"orphan/go.sum"}); len(h) != 0 || len(c) != 0 {
		t.Fatalf("expected orphan go.sum skipped, got host=%v cont=%v", h, c)
	}

	binDir := t.TempDir()
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	installFakeBin(t, binDir, "osv-scanner", `echo "Scanned /workspace/go.mod" >&2; case "$*" in *cyclonedx*) echo '{"components":[]}';; *) echo '{"results":[]}';; esac`)
	installFakeBin(t, binDir, "conftest", `python3 -c 'import json,sys; json.load(sys.stdin)'`)
	reportsDir := t.TempDir()
	sc := ScannerContext{RepoRoot: repo, ServiceRelDir: ".", ReportsDir: reportsDir, Entries: []state.ChangedEntry{{Path: "go.mod", Status: "M"}, {Path: "go.sum", Status: "M"}}}
	if sum, err := RunOSVAndLicenses(context.Background(), sc, t.TempDir(), reportsDir, []string{"go.mod", "go.sum"}, true); err != nil || !strings.Contains(sum, "osv_ok=true") {
		t.Fatalf("RunOSVAndLicenses split stderr failed: %q %v", sum, err)
	}
	rawSBOM, err := os.ReadFile(filepath.Join(reportsDir, "sbom.cdx.json"))
	if err != nil {
		t.Fatalf("read sbom: %v", err)
	}
	if strings.Contains(string(rawSBOM), "Scanned") {
		t.Fatalf("stderr leaked into sbom.cdx.json: %s", string(rawSBOM))
	}
}

func TestWholeTreeScannersWithFakeTools(t *testing.T) {
	ctx := context.Background()
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	installFakeBin(t, binDir, "gitleaks", "exit 0")
	installFakeBin(t, binDir, "opengrep", "exit 0")
	installFakeBin(t, binDir, "jscpd", `for a in "$@"; do if [ "$prev" = "--output" ]; then mkdir -p "$a" && echo '{"duplicates":[]}' > "$a/jscpd-report.json"; fi; prev="$a"; done`)
	installFakeBin(t, binDir, "lizard", `echo '10,2,20,1,10,Foo@1-10,main.go,Foo,Foo,1,10,1'`)

	repo := t.TempDir()
	writeGatesFile(t, filepath.Join(repo, "main.go"), "package main\nfunc Foo() {}\n")
	if err := RunWholeTreeGitleaks(ctx, repo, "", false); err != nil {
		t.Fatalf("RunWholeTreeGitleaks: %v", err)
	}
	if err := RunWholeTreeOpenGrep(ctx, repo, filepath.Join(t.TempDir(), "rules"), "", false); err != nil {
		t.Fatalf("RunWholeTreeOpenGrep: %v", err)
	}
	cfg := &config.RepoConfig{
		Stack:    "go",
		Manifest: config.ManifestConfig{ExcludedBuildDirs: []string{"bin"}},
		Quality:  config.QualityConfig{Complexity: config.ComplexityConfig{MaxCCN: 15, MaxNestingDepth: 4, MaxFunctionNLOC: 80, MaxParameters: 6}},
	}
	sc := ScannerContext{RepoRoot: repo, ServiceRelDir: ".", ReportsDir: t.TempDir()}
	if dups, err := RunWholeTreeJSCPD(ctx, sc, cfg); err != nil || dups != 0 {
		t.Fatalf("RunWholeTreeJSCPD: %d %v", dups, err)
	}
	if viols, err := RunWholeTreeLizard(ctx, sc, cfg, false); err != nil || len(viols) != 0 {
		t.Fatalf("RunWholeTreeLizard: %v %v", viols, err)
	}

	// Failure paths.
	installFakeBin(t, binDir, "gitleaks", "echo leak; exit 1")
	if err := RunWholeTreeGitleaks(ctx, repo, "", false); err == nil {
		t.Fatal("expected gitleaks failure")
	}
	installFakeBin(t, binDir, "opengrep", "echo og; exit 1")
	if err := RunWholeTreeOpenGrep(ctx, repo, filepath.Join(t.TempDir(), "rules2"), "", false); err == nil {
		t.Fatal("expected opengrep failure")
	}
	installFakeBin(t, binDir, "lizard", "echo liz; exit 1")
	if _, err := RunWholeTreeLizard(ctx, sc, cfg, false); err == nil {
		t.Fatal("expected lizard failure")
	}
	installFakeBin(t, binDir, "jscpd", `for a in "$@"; do if [ "$prev" = "--output" ]; then mkdir -p "$a" && echo 'not-json' > "$a/jscpd-report.json"; fi; prev="$a"; done`)
	if _, err := RunWholeTreeJSCPD(ctx, sc, cfg); err == nil {
		t.Fatal("expected jscpd parse error")
	}
	if err := classifyGitleaksError("failed to connect to the docker API"); !strings.Contains(err.Error(), "CONTAINER_RUNTIME_UNAVAILABLE") {
		t.Fatalf("expected CONTAINER_RUNTIME_UNAVAILABLE, got %v", err)
	}
	if err := classifyGitleaksError("leaks found: 1"); !strings.Contains(err.Error(), "SECRET_DETECTED") {
		t.Fatalf("expected SECRET_DETECTED, got %v", err)
	}
}
