package stacks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

type recordedCall struct {
	Dir        string
	ReportsDir string
	BaseSHA    string
	Command    string
}

type fakeExec struct {
	calls []recordedCall
}

func (f *fakeExec) Run(_ context.Context, dir, reportsDir, baseSHA string, _ time.Duration, shellCmd string) (ExecResult, error) {
	f.calls = append(f.calls, recordedCall{
		Dir:        dir,
		ReportsDir: reportsDir,
		BaseSHA:    baseSHA,
		Command:    shellCmd,
	})
	return ExecResult{Output: []byte("ok")}, nil
}

func TestStackPluginConformanceSuite(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"go", "python", "dotnet", "java", "typescript"} {
		t.Run(name, func(t *testing.T) {
			runSingleStackConformance(ctx, t, name)
		})
	}
}

func runSingleStackConformance(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	plugin, err := ForStack(name)
	if err != nil {
		t.Fatalf("ForStack(%s): %v", name, err)
	}
	if plugin.Name() != name {
		t.Fatalf("Name() = %s, want %s", plugin.Name(), name)
	}
	svcDir := t.TempDir()
	fe := &fakeExec{}
	sc := StackContext{
		RepoRoot: svcDir, ServiceDir: svcDir, ServiceRelDir: ".", ReportsDir: t.TempDir(),
		BaseSHA: "deadbeef", Entries: []state.ChangedEntry{{Path: "README.md", Status: "M"}},
		Config: buildConformanceConfig(name), Tier: 1, FlakeRuns: 2, Exec: fe,
	}
	assertBasicPluginGates(ctx, t, plugin, sc, fe)
}

func buildConformanceConfig(name string) *config.RepoConfig {
	fmtName := "junit"
	switch name {
	case "go":
		fmtName = "go-json"
	case "dotnet":
		fmtName = "trx"
	}
	return &config.RepoConfig{
		SchemaVersion: 1,
		Stack:         name,
		TestPaths:     []string{"tests/**", "**/*_test.go"},
		Commands: config.CommandsConfig{
			Lint: "custom-lint", StaticAnalyze: "custom-static", NativeSCA: "custom-sca",
			Unit: "custom-unit", UnitReportFormat: fmtName, Integration: "custom-integ",
		},
		Mutation: config.MutationConfig{
			MinEfficacyPercent: 80, MinMutantCoveragePercent: 70,
			CampaignTimeoutSeconds: 120, OnTimeout: "fail",
		},
	}
}

func assertBasicPluginGates(ctx context.Context, t *testing.T, plugin StackPlugin, sc StackContext, fe *fakeExec) {
	t.Helper()
	assertGatePass(t, "Lint", func() (GateStatus, error) { return plugin.Lint(ctx, sc) })
	assertGatePass(t, "StaticAnalyze", func() (GateStatus, error) { return plugin.StaticAnalyze(ctx, sc) })
	assertGatePass(t, "NativeSCA", func() (GateStatus, error) { return plugin.NativeSCA(ctx, sc) })
	if _, err := plugin.UnitAndPropertyTest(ctx, sc); err != nil {
		t.Fatalf("UnitAndPropertyTest failed: %v", err)
	}
	assertGatePass(t, "IntegrationTest", func() (GateStatus, error) { return plugin.IntegrationTest(ctx, sc) })
	assertArchAndMutateConformance(ctx, t, plugin, sc, fe)
}

func assertGatePass(t *testing.T, label string, fn func() (GateStatus, error)) {
	t.Helper()
	if st, err := fn(); err != nil || st.Status != "PASS" {
		t.Fatalf("%s failed: %+v %v", label, st, err)
	}
}

func assertArchAndMutateConformance(ctx context.Context, t *testing.T, plugin StackPlugin, sc StackContext, fe *fakeExec) {
	t.Helper()
	if archSt, err := plugin.ArchFitness(ctx, sc); err != nil || archSt.Status != "SKIPPED" {
		t.Fatalf("expected unconfigured ArchFitness SKIPPED, got %+v %v", archSt, err)
	}
	callsBefore := len(fe.calls)
	if mutRes, err := plugin.DiffMutate(ctx, sc); err != nil || mutRes.Status != gates.MutationNoEligibleMutants || len(fe.calls) != callsBefore {
		t.Fatalf("expected NO_ELIGIBLE_MUTANTS without tool call, got %+v %v", mutRes, err)
	}
	sc.Config.Commands.ArchFitness = "custom-arch"
	assertGatePass(t, "ArchFitness", func() (GateStatus, error) { return plugin.ArchFitness(ctx, sc) })
	for _, call := range fe.calls {
		if call.Dir != sc.ServiceDir || call.ReportsDir != sc.ReportsDir || call.BaseSHA != "deadbeef" {
			t.Fatalf("unexpected exec context: %+v", call)
		}
	}
	_ = os.WriteFile(filepath.Join(sc.ReportsDir, "dummy.txt"), []byte(strings.Join([]string{sc.Config.Stack}, "")), 0o600)
}
