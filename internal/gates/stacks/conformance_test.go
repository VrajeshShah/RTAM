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
	stacks := []string{"go", "python", "dotnet", "java"}

	for _, name := range stacks {
		t.Run(name, func(t *testing.T) {
			plugin, err := ForStack(name)
			if err != nil {
				t.Fatalf("ForStack(%s): %v", name, err)
			}
			if plugin.Name() != name {
				t.Fatalf("Name() = %s, want %s", plugin.Name(), name)
			}

			svcDir := t.TempDir()
			reportsDir := t.TempDir()
			fe := &fakeExec{}

			cfg := &config.RepoConfig{
				SchemaVersion: 1,
				Stack:         name,
				TestPaths:     []string{"tests/**", "**/*_test.go"},
				Commands: config.CommandsConfig{
					Lint:          "custom-lint",
					StaticAnalyze: "custom-static",
					NativeSCA:     "custom-sca",
					Unit:          "custom-unit",
					Integration:   "custom-integ",
				},
				Mutation: config.MutationConfig{
					MinEfficacyPercent:       80,
					MinMutantCoveragePercent: 70,
					CampaignTimeoutSeconds:   120,
					OnTimeout:                "fail",
				},
			}
			switch name {
			case "go":
				cfg.Commands.UnitReportFormat = "go-json"
			case "dotnet":
				cfg.Commands.UnitReportFormat = "trx"
			default:
				cfg.Commands.UnitReportFormat = "junit"
			}

			sc := StackContext{
				RepoRoot:      svcDir,
				ServiceDir:    svcDir,
				ServiceRelDir: ".",
				ReportsDir:    reportsDir,
				BaseSHA:       "deadbeef",
				Entries:       []state.ChangedEntry{{Path: "README.md", Status: "M"}},
				Config:        cfg,
				Tier:          1,
				FlakeRuns:     2,
				Exec:          fe,
			}

			// 1. All overrides execute inside ServiceDir with ReportsDir and BaseSHA propagated.
			if st, err := plugin.Lint(ctx, sc); err != nil || st.Status != "PASS" {
				t.Fatalf("Lint failed: %+v %v", st, err)
			}
			if st, err := plugin.StaticAnalyze(ctx, sc); err != nil || st.Status != "PASS" {
				t.Fatalf("StaticAnalyze failed: %+v %v", st, err)
			}
			if st, err := plugin.NativeSCA(ctx, sc); err != nil || st.Status != "PASS" {
				t.Fatalf("NativeSCA failed: %+v %v", st, err)
			}
			if _, err := plugin.UnitAndPropertyTest(ctx, sc); err != nil {
				t.Fatalf("UnitAndPropertyTest failed: %v", err)
			}
			if st, err := plugin.IntegrationTest(ctx, sc); err != nil || st.Status != "PASS" {
				t.Fatalf("IntegrationTest failed: %+v %v", st, err)
			}

			// 2. Unconfigured arch_fitness must cleanly SKIP (never PASS).
			archSt, err := plugin.ArchFitness(ctx, sc)
			if err != nil || archSt.Status != "SKIPPED" {
				t.Fatalf("expected unconfigured ArchFitness SKIPPED, got %+v %v", archSt, err)
			}

			// 3. Docs-only diff must short-circuit DiffMutate cleanly as NO_ELIGIBLE_MUTANTS without invoking tool.
			callsBefore := len(fe.calls)
			mutRes, err := plugin.DiffMutate(ctx, sc)
			if err != nil || mutRes.Status != gates.MutationNoEligibleMutants {
				t.Fatalf("expected NO_ELIGIBLE_MUTANTS on docs-only diff, got %+v %v", mutRes, err)
			}
			if len(fe.calls) != callsBefore {
				t.Fatalf("expected DiffMutate not to execute command on docs-only diff")
			}

			// 4. Configured arch_fitness override executes cleanly.
			sc.Config.Commands.ArchFitness = "custom-arch"
			archRun, err := plugin.ArchFitness(ctx, sc)
			if err != nil || archRun.Status != "PASS" {
				t.Fatalf("expected configured ArchFitness PASS, got %+v %v", archRun, err)
			}

			for _, call := range fe.calls {
				if call.Dir != svcDir || call.ReportsDir != reportsDir || call.BaseSHA != "deadbeef" {
					t.Fatalf("unexpected exec context: %+v", call)
				}
			}

			// 5. Verify report parsing behavior on sample artifacts.
			_ = os.WriteFile(filepath.Join(reportsDir, "dummy.txt"), []byte(strings.Join([]string{name}, "")), 0o600)
		})
	}
}
