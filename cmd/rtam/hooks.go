package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	gateRuntime "github.com/rtam-dev/rtam/internal/gates/runtime"
	"github.com/rtam-dev/rtam/internal/gates/stacks"
	"github.com/rtam-dev/rtam/internal/state"
	"github.com/rtam-dev/rtam/policies"
)

func buildLiveGateHooks(git *state.GitClient, loaded *config.LoadedConfig, baseSHA string, allowedGlobs []string, useStatic bool, staticEntries []state.ChangedEntry, ciMode bool) gates.GateHooks {
	resolveEntries := func(ctx context.Context) []state.ChangedEntry {
		if useStatic {
			return staticEntries
		}
		globs := allowedGlobs
		if len(globs) == 0 {
			globs = config.ResolveAllowedRepoGlobs(loaded.ServiceRelDir, loaded.Config.AllowedPaths, nil)
		}
		if m, err := state.BuildSourceManifest(ctx, git, loaded.ServiceRelDir, baseSHA, globs, loaded.Config.ProtectedPaths, loaded.Config.Manifest.ExcludedBuildDirs); err == nil {
			return m.Entries
		}
		return nil
	}
	return gates.GateHooks{
		RunSecretScan: func(ctx context.Context, dir string) error {
			entries := resolveEntries(ctx)
			if len(entries) == 0 {
				return nil
			}
			return gates.RunScopedGitleaks(ctx, git.RepoRoot, dir, loaded.Config.GateImage, ciMode, entries)
		},
		RunDependencyScan: func(ctx context.Context, curEntries []state.ChangedEntry) (string, error) {
			tmpPol, err := os.MkdirTemp("", "rtam-dep-pol-*")
			if err != nil {
				return "", err
			}
			defer os.RemoveAll(tmpPol)
			return gates.RunOSVAndLicenses(
				ctx, git.RepoRoot, loaded.ServiceRelDir, tmpPol, "",
				loaded.Config.GateImage, ciMode, curEntries, loaded.Config.RiskTriggers.Lockfiles, true,
			)
		},
		RunFastStackGates: func(ctx context.Context, svcDir, reportsDir string, cfg *config.RepoConfig) (int, error) {
			plugin, err := stacks.ForStack(cfg.Stack)
			if err != nil {
				return 0, err
			}
			entries := resolveEntries(ctx)
			runDir := filepath.Dir(reportsDir)
			if len(entries) > 0 {
				if err := gates.RunOpenGrep(ctx, git.RepoRoot, filepath.Join(runDir, "tmp-opengrep"), cfg.GateImage, ciMode, entries); err != nil {
					return 0, err
				}
			}

			sc := stacks.StackContext{
				RepoRoot:      git.RepoRoot,
				ServiceDir:    svcDir,
				ServiceRelDir: loaded.ServiceRelDir,
				ReportsDir:    reportsDir,
				BaseSHA:       baseSHA,
				Entries:       entries,
				Config:        cfg,
			}
			if _, err := plugin.Lint(ctx, sc); err != nil {
				return 0, err
			}
			if _, err := plugin.StaticAnalyze(ctx, sc); err != nil {
				return 0, err
			}
			unitOut, err := plugin.UnitAndPropertyTest(ctx, sc)
			if err != nil {
				return unitOut.ExecutedTests, err
			}

			if len(entries) > 0 {
				diffTxt, _ := git.DiffUnifiedZero(ctx, baseSHA)
				diffLines := gates.ParseUnifiedDiffAddedLines(diffTxt)
				gates.CollectUntrackedLines(git.RepoRoot, entries, diffLines)

				if cfg.Quality.DiffCoverage.Enabled != nil && *cfg.Quality.DiffCoverage.Enabled {
					covRes, cerr := gates.EvaluateDiffCoverage(cfg.Stack, loaded.ServiceRelDir, cfg, entries, diffLines, unitOut.Coverage, unitOut.HasCoverage)
					if cerr != nil {
						return unitOut.ExecutedTests, cerr
					}
					if covRes.Status == "FAIL" {
						return unitOut.ExecutedTests, fmt.Errorf("DIFF_COVERAGE_BELOW_THRESHOLD: %.1f%% < %.1f%%", covRes.LinePercent, cfg.Quality.DiffCoverage.MinLinePercent)
					}
				}

				totalNonTestAdded := countAddedNonTestLines(cfg.Stack, loaded.ServiceRelDir, cfg.TestPaths, entries, diffLines)
				dupRes, derr := gates.RunJSCPD(ctx, git.RepoRoot, loaded.ServiceRelDir, reportsDir, cfg.GateImage, ciMode, cfg, entries, totalNonTestAdded)
				if derr != nil {
					return unitOut.ExecutedTests, derr
				}
				if dupRes.Status == "FAIL" {
					return unitOut.ExecutedTests, fmt.Errorf("DUPLICATION_THRESHOLD_EXCEEDED: %v", dupRes.Violations)
				}

				compRes, lerr := gates.RunLizardComplexity(ctx, git, baseSHA, loaded.ServiceRelDir, cfg.GateImage, ciMode, cfg, entries, diffLines)
				if lerr != nil {
					return unitOut.ExecutedTests, lerr
				}
				if compRes.Status == "FAIL" {
					return unitOut.ExecutedTests, fmt.Errorf("COMPLEXITY_THRESHOLD_EXCEEDED: %v", compRes.Violations)
				}
			}
			return unitOut.ExecutedTests, nil
		},
		RunFullStackGates: func(ctx context.Context, svcDir, reportsDir string, tier int, cfg *config.RepoConfig) (map[string]string, error) {
			plugin, err := stacks.ForStack(cfg.Stack)
			if err != nil {
				return nil, err
			}
			entries := resolveEntries(ctx)
			flakeRuns := 1
			if tier >= 2 || ciMode {
				flakeRuns = 3
			}
			sc := stacks.StackContext{
				RepoRoot:      git.RepoRoot,
				ServiceDir:    svcDir,
				ServiceRelDir: loaded.ServiceRelDir,
				ReportsDir:    reportsDir,
				BaseSHA:       baseSHA,
				Entries:       entries,
				Config:        cfg,
				Tier:          tier,
				FlakeRuns:     flakeRuns,
			}
			results := map[string]string{}

			if _, err := plugin.NativeSCA(ctx, sc); err != nil {
				return nil, err
			}
			results["native_sca"] = "PASS"

			runDir := filepath.Dir(reportsDir)
			tmpPolicyDir := filepath.Join(runDir, "tmp-policies")
			if err := policies.MaterializeEffective(tmpPolicyDir, git.RepoRoot); err != nil {
				return nil, err
			}
			defer os.RemoveAll(tmpPolicyDir)

			if _, err := gates.RunOSVAndLicenses(ctx, git.RepoRoot, loaded.ServiceRelDir, filepath.Join(runDir, "tmp-lic-pol"), reportsDir, cfg.GateImage, ciMode, entries, cfg.RiskTriggers.Lockfiles, true); err != nil {
				return nil, err
			}
			results["sca_licenses"] = "PASS"

			if err := gates.RunContractDiffs(ctx, git, baseSHA, svcDir, loaded.ServiceRelDir, cfg.GateImage, ciMode, entries, cfg); err != nil {
				return nil, err
			}
			if err := gates.CheckEventSchemasCompatibility(ctx, git, baseSHA, loaded.ServiceRelDir, cfg.Contracts.EventsDir, cfg.Contracts.EventsCompatibilityMode, entries); err != nil {
				return nil, err
			}
			if err := gates.RunSQLMigrationPolicy(ctx, git.RepoRoot, loaded.ServiceRelDir, tmpPolicyDir, cfg.GateImage, ciMode, entries, cfg.Contracts.Migrations); err != nil {
				return nil, err
			}
			if err := gates.RunInfraPolicy(ctx, git.RepoRoot, loaded.ServiceRelDir, filepath.Join(runDir, "tmp-infra-pol"), cfg.GateImage, ciMode, entries, cfg.InfraPaths); err != nil {
				return nil, err
			}
			results["contracts"] = "PASS"

			archSt, err := plugin.ArchFitness(ctx, sc)
			if err != nil {
				return nil, err
			}
			results["arch_fitness"] = archSt.Status

			if tier >= 2 || ciMode {
				mutRes, err := plugin.DiffMutate(ctx, sc)
				if err != nil {
					return nil, err
				}
				results["mutation"] = string(mutRes.Status)
			} else {
				results["mutation"] = "SKIPPED"
			}

			if tier > 0 {
				if _, err := plugin.IntegrationTest(ctx, sc); err != nil {
					return nil, err
				}
				results["integration"] = "PASS"
			} else {
				results["integration"] = "SKIPPED"
			}

			runID := filepath.Base(runDir)
			dastRes, err := gateRuntime.RunTieredDAST(ctx, git.RepoRoot, svcDir, runDir, runID, tier, ciMode, cfg)
			if err != nil {
				return nil, err
			}
			results["dast"] = dastRes.Status
			return results, nil
		},
	}
}

func countAddedNonTestLines(stack, serviceRelDir string, testPaths []string, entries []state.ChangedEntry, diffLines map[string]map[int]bool) int {
	total := 0
	for _, p := range gates.ChangedNonTestCodeFiles(stack, serviceRelDir, testPaths, entries) {
		if lines := diffLines[p]; lines != nil {
			total += len(lines)
		}
	}
	return total
}
