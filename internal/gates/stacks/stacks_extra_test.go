package stacks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

type scriptExec struct {
	fn func(dir, reportsDir, baseSHA string, timeout time.Duration, shellCmd string) (ExecResult, error)
}

func (s *scriptExec) Run(_ context.Context, dir, reportsDir, baseSHA string, timeout time.Duration, shellCmd string) (ExecResult, error) {
	return s.fn(dir, reportsDir, baseSHA, timeout, shellCmd)
}

func TestStackDefaultCommandsUnitReportsAndMutations(t *testing.T) {
	ctx := context.Background()
	svcDir := t.TempDir()
	reportsDir := t.TempDir()

	// Test each stack plugin with realistic coverage & unit reports + empty-diff NO_ELIGIBLE_MUTANTS.
	for _, tc := range []struct {
		stack, covName, covBody, unitName, unitBody, fmtName string
	}{
		{"go", "coverage.out", "mode: set\npkg/a.go:1.1,2.2 1 1\n", "go-unit.json", `{"Package":"pkg","Test":"TestA","Action":"pass"}` + "\n", "go-json"},
		{"python", "coverage.xml", `<coverage><packages><package><classes><class filename="app.py"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>`, "pytest-junit.xml", `<testsuite tests="2"/>`, "junit"},
		{"dotnet", "coverage.cobertura.xml", `<coverage><packages><package><classes><class filename="App.cs"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>`, "dotnet-unit.trx", `<TestRun><ResultSummary><Counters total="3" executed="3"/></ResultSummary></TestRun>`, "trx"},
		{"java", "target/site/jacoco/jacoco.xml", `<report><package name="com/app"><sourcefile name="Main.java"><line nr="1" mi="0" ci="1" mb="0" cb="0"/></sourcefile></package></report>`, "java-junit.xml", `<testsuite tests="4"/>`, "junit"},
		{"typescript", "cobertura-coverage.xml", `<coverage><packages><package><classes><class filename="src/app.ts"><lines><line number="1" hits="1"/></lines></class></classes></package></packages></coverage>`, "ts-junit.xml", `<testsuite tests="5"/>`, "junit"},
	} {
		repDir := filepath.Join(reportsDir, tc.stack)
		if err := os.MkdirAll(repDir, 0o755); err != nil {
			t.Fatal(err)
		}
		execFn := &scriptExec{fn: func(dir, rDir, _ string, _ time.Duration, _ string) (ExecResult, error) {
			covDst := filepath.Join(rDir, tc.covName)
			if tc.stack == "java" {
				covDst = filepath.Join(dir, tc.covName)
			}
			_ = os.MkdirAll(filepath.Dir(covDst), 0o755)
			_ = os.WriteFile(covDst, []byte(tc.covBody), 0o644)
			unitDst := filepath.Join(rDir, tc.unitName)
			_ = os.WriteFile(unitDst, []byte(tc.unitBody), 0o644)
			return ExecResult{Output: []byte("ok")}, nil
		}}
		sc := StackContext{
			RepoRoot: svcDir, ServiceDir: svcDir, ServiceRelDir: ".", ReportsDir: repDir,
			BaseSHA: "abc", Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}},
			Config: &config.RepoConfig{
				Stack:     tc.stack,
				TestPaths: []string{"**/*_test.go", "tests/**"},
				Commands:  config.CommandsConfig{UnitReportFormat: tc.fmtName, CoverageReportPath: tc.covName, UnitReportPath: tc.unitName},
				Mutation:  config.MutationConfig{MinEfficacyPercent: 80, MinMutantCoveragePercent: 70, CampaignTimeoutSeconds: 10, OnTimeout: "fail"},
			},
			Exec: execFn,
		}
		plug, err := ForStack(tc.stack)
		if err != nil {
			t.Fatal(err)
		}
		uOut, err := plug.UnitAndPropertyTest(ctx, sc)
		if err != nil || !uOut.HasCoverage || uOut.ExecutedTests == 0 {
			t.Fatalf("%s UnitAndPropertyTest failed: %+v %v", tc.stack, uOut, err)
		}
		mRes, err := plug.DiffMutate(ctx, sc)
		if err != nil || mRes.Status != gates.MutationNoEligibleMutants {
			t.Fatalf("%s DiffMutate empty-diff failed: %+v %v", tc.stack, mRes, err)
		}
		arch, err := plug.ArchFitness(ctx, sc)
		if err != nil || arch.Status != "SKIPPED" {
			t.Fatalf("%s ArchFitness skip failed: %+v %v", tc.stack, arch, err)
		}
	}

	if _, err := ForStack("rust"); err == nil {
		t.Fatal("expected unsupported stack error")
	}

	// Mutation timeout fail vs warn + Go gremlins/Python mutmut report parsing.
	timeoutExec := &scriptExec{fn: func(_, _, _ string, _ time.Duration, _ string) (ExecResult, error) {
		return ExecResult{TimedOut: true}, errors.New("timed out")
	}}
	goSC := StackContext{
		RepoRoot: svcDir, ServiceDir: svcDir, ServiceRelDir: ".", ReportsDir: t.TempDir(),
		BaseSHA: "abc", Entries: []state.ChangedEntry{{Path: "a.go", Status: "M"}},
		Config: &config.RepoConfig{Stack: "go", Mutation: config.MutationConfig{OnTimeout: "fail", CampaignTimeoutSeconds: 1}},
		Exec:   timeoutExec,
	}
	if _, err := (GoPlugin{}).DiffMutate(ctx, goSC); err == nil || !strings.Contains(err.Error(), "MUTATION_TIMEOUT") {
		t.Fatalf("expected MUTATION_TIMEOUT, got %v", err)
	}
	goSC.Config.Mutation.OnTimeout = "warn"
	if res, err := (GoPlugin{}).DiffMutate(ctx, goSC); err != nil || res.Status != gates.MutationPass {
		t.Fatalf("expected warn on timeout, got %+v %v", res, err)
	}

	// Default osExec execution + ArchFitness config detection + DiffMutate report paths.
	realDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(realDir, ".go-arch-lint.yml"), []byte("version: 3\n"), 0o644)
	realSC := StackContext{
		RepoRoot: realDir, ServiceDir: realDir, ServiceRelDir: ".", ReportsDir: t.TempDir(),
		Config: &config.RepoConfig{Stack: "go", Commands: config.CommandsConfig{Lint: "echo lint-ok", Unit: "echo unit-ok", UnitReportFormat: "go-json"}},
	}
	if st, err := (GoPlugin{}).Lint(ctx, realSC); err != nil || st.Status != "PASS" {
		t.Fatalf("real osExec Lint failed: %+v %v", st, err)
	}
	if uRes, err := (GoPlugin{}).UnitAndPropertyTest(ctx, realSC); err != nil || uRes.ExecutedTests != 0 {
		t.Fatalf("real osExec Unit failed: %+v %v", uRes, err)
	}

	// Python & DotNet & Java DiffMutate report parsing (fail + pass).
	repMut := t.TempDir()
	mutExec := &scriptExec{fn: func(dir, rDir, _ string, _ time.Duration, _ string) (ExecResult, error) {
		_ = os.WriteFile(filepath.Join(rDir, "gremlins.json"), []byte(`{"killed":9,"lived":1,"timed_out":0,"not_covered":0}`), 0o644)
		_ = os.WriteFile(filepath.Join(rDir, "mutmut.json"), []byte(`{"killed":9,"survived":1,"timeout":0,"no_tests":0}`), 0o644)
		_ = os.WriteFile(filepath.Join(rDir, "stryker-report.json"), []byte(`{"files":{"A.cs":{"mutants":[{"status":"Killed"}]}}}`), 0o644)
		pit := filepath.Join(dir, "target", "pit-reports")
		_ = os.MkdirAll(pit, 0o755)
		_ = os.WriteFile(filepath.Join(pit, "mutations.xml"), []byte(`<mutations><mutation status="KILLED"/></mutations>`), 0o644)
		return ExecResult{Output: []byte("ok")}, nil
	}}
	for _, tc := range []struct {
		plug StackPlugin
		file string
	}{
		{GoPlugin{}, "a.go"}, {PythonPlugin{}, "a.py"}, {DotnetPlugin{}, "a.cs"}, {JavaPlugin{}, "a.java"},
	} {
		msc := StackContext{
			RepoRoot: svcDir, ServiceDir: svcDir, ServiceRelDir: ".", ReportsDir: repMut,
			Entries: []state.ChangedEntry{{Path: tc.file, Status: "M"}},
			Config:  &config.RepoConfig{Stack: tc.plug.Name(), TestPaths: []string{"**/*_test.go", "tests/**"}, Mutation: config.MutationConfig{MinEfficacyPercent: 80, MinMutantCoveragePercent: 70, CampaignTimeoutSeconds: 10}},
			Exec:    mutExec,
		}
		res, err := tc.plug.DiffMutate(ctx, msc)
		if err != nil || res.Status != gates.MutationPass {
			t.Fatalf("%s DiffMutate pass failed: %+v %v", tc.plug.Name(), res, err)
		}
	}

	// Cover Python ArchFitness (.importlinter & pyproject.toml), Go/Python/Dotnet/Java failure paths, and timeout warn/fail.
	pyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(pyDir, "pyproject.toml"), []byte("[tool.importlinter]\n"), 0o644)
	okExec := &scriptExec{fn: func(_, _, _ string, _ time.Duration, _ string) (ExecResult, error) {
		return ExecResult{Output: []byte("ok")}, nil
	}}
	if st, err := (PythonPlugin{}).ArchFitness(ctx, StackContext{ServiceDir: pyDir, Config: &config.RepoConfig{Stack: "python"}, Exec: okExec}); err != nil || st.Status != "PASS" {
		t.Fatalf("Python ArchFitness failed: %+v %v", st, err)
	}
	failExec := &scriptExec{fn: func(_, _, _ string, _ time.Duration, _ string) (ExecResult, error) {
		return ExecResult{Output: []byte("boom")}, errors.New("exit 1")
	}}
	failSvcDir := t.TempDir()
	for _, plug := range []StackPlugin{GoPlugin{}, PythonPlugin{}, DotnetPlugin{}, JavaPlugin{}} {
		fsc := StackContext{
			RepoRoot: failSvcDir, ServiceDir: failSvcDir, ServiceRelDir: ".", ReportsDir: t.TempDir(),
			Entries: []state.ChangedEntry{{Path: "a.go", Status: "M"}, {Path: "a.py", Status: "M"}, {Path: "a.cs", Status: "M"}, {Path: "a.java", Status: "M"}},
			Config:  &config.RepoConfig{Stack: plug.Name(), TestPaths: []string{"**/*_test.go", "tests/**"}, Mutation: config.MutationConfig{CampaignTimeoutSeconds: 1, OnTimeout: "fail"}},
			Exec:    failExec,
		}
		if _, err := plug.UnitAndPropertyTest(ctx, fsc); err == nil {
			t.Fatalf("expected %s UnitAndPropertyTest error", plug.Name())
		}
		if _, err := plug.DiffMutate(ctx, fsc); err == nil {
			t.Fatalf("expected %s DiffMutate error", plug.Name())
		}
	}
	toExec := &scriptExec{fn: func(_, _, _ string, _ time.Duration, _ string) (ExecResult, error) {
		return ExecResult{TimedOut: true}, errors.New("timeout")
	}}
	for _, plug := range []StackPlugin{PythonPlugin{}, DotnetPlugin{}, JavaPlugin{}} {
		tsc := StackContext{
			RepoRoot: svcDir, ServiceDir: svcDir, ServiceRelDir: ".", ReportsDir: t.TempDir(),
			Entries: []state.ChangedEntry{{Path: "a.py", Status: "M"}, {Path: "a.cs", Status: "M"}, {Path: "a.java", Status: "M"}},
			Config:  &config.RepoConfig{Stack: plug.Name(), TestPaths: []string{"**/*_test.go", "tests/**"}, Mutation: config.MutationConfig{CampaignTimeoutSeconds: 1, OnTimeout: "fail"}},
			Exec:    toExec,
		}
		if _, err := plug.DiffMutate(ctx, tsc); err == nil {
			t.Fatalf("expected %s MUTATION_TIMEOUT error", plug.Name())
		}
		tsc.Config.Mutation.OnTimeout = "warn"
		if res, err := plug.DiffMutate(ctx, tsc); err != nil || res.Status != gates.MutationPass {
			t.Fatalf("expected %s timeout warn pass, got %+v %v", plug.Name(), res, err)
		}
	}

	bunDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(bunDir, "bun.lock"), []byte("{}\n"), 0o644)
	if pm := detectJSPackageManager(bunDir); pm.name != "bun" || pm.exec != "bunx" {
		t.Fatalf("expected bun package manager, got %+v", pm)
	}
	if cmd := defaultTSUnitCmd(bunDir, t.TempDir(), "u.xml"); !strings.HasPrefix(cmd, "bun test ") {
		t.Fatalf("expected bun test command, got %q", cmd)
	}
	pnpmDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(pnpmDir, "pnpm-lock.yaml"), []byte("lockfileVersion: 9\n"), 0o644)
	if pm := detectJSPackageManager(pnpmDir); pm.name != "pnpm" || pm.exec != "pnpm exec" {
		t.Fatalf("expected pnpm package manager, got %+v", pm)
	}
	yarnDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(yarnDir, "yarn.lock"), []byte("# yarn\n"), 0o644)
	if pm := detectJSPackageManager(yarnDir); pm.name != "yarn" {
		t.Fatalf("expected yarn package manager, got %+v", pm)
	}
	jestDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(jestDir, "jest.config.js"), []byte("module.exports = {};\n"), 0o644)
	if cmd := defaultTSUnitCmd(jestDir, t.TempDir(), "u.xml"); !strings.Contains(cmd, "jest --coverage") {
		t.Fatalf("expected jest command, got %q", cmd)
	}
	lcovRepDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(lcovRepDir, "lcov.info"), []byte("SF:src/bun.ts\nDA:10,1\nBRDA:10,0,0,1\nend_of_record\n"), 0o644)
	if cov, ok := loadTSCoverage(StackContext{ReportsDir: lcovRepDir, Config: &config.RepoConfig{}}, filepath.Join(lcovRepDir, "cobertura-coverage.xml")); !ok || !cov["src/bun.ts"].Lines[10] {
		t.Fatalf("expected lcov fallback coverage for src/bun.ts, got ok=%v cov=%+v", ok, cov)
	}
}

func TestCleanStaleDotnetReports(t *testing.T) {
	rep := t.TempDir()
	staleTRX := filepath.Join(rep, "old-run.trx")
	covSub := filepath.Join(rep, "guid-old")
	if err := os.MkdirAll(covSub, 0o755); err != nil {
		t.Fatal(err)
	}
	staleCov := filepath.Join(covSub, "coverage.cobertura.xml")
	_ = os.WriteFile(staleTRX, []byte("<TestRun/>"), 0o600)
	_ = os.WriteFile(staleCov, []byte("<coverage/>"), 0o600)
	cleanStaleDotnetReports(rep)
	if _, err := os.Stat(staleTRX); !os.IsNotExist(err) {
		t.Fatalf("expected stale trx removed, err=%v", err)
	}
	if _, err := os.Stat(staleCov); !os.IsNotExist(err) {
		t.Fatalf("expected stale cobertura removed, err=%v", err)
	}
}
