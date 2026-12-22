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

type liveHooksOptions struct {
	Git           *state.GitClient
	Loaded        *config.LoadedConfig
	BaseSHA       string
	AllowedGlobs  []string
	UseStatic     bool
	StaticEntries []state.ChangedEntry
	CIMode        bool
}

func (o liveHooksOptions) resolveEntries(ctx context.Context) []state.ChangedEntry {
	if o.UseStatic {
		return o.StaticEntries
	}
	globs := o.AllowedGlobs
	if len(globs) == 0 {
		globs = config.ResolveAllowedRepoGlobs(o.Loaded.ServiceRelDir, o.Loaded.Config.AllowedPaths, nil)
	}
	m, err := state.BuildSourceManifest(ctx, state.ManifestReq{
		Git:               o.Git,
		ServiceRelDir:     o.Loaded.ServiceRelDir,
		BaseSHA:           o.BaseSHA,
		AllowedRepoGlobs:  globs,
		ProtectedPaths:    o.Loaded.Config.ProtectedPaths,
		ExcludedBuildDirs: o.Loaded.Config.Manifest.ExcludedBuildDirs,
	})
	if err != nil {
		return nil
	}
	return m.Entries
}

func buildLiveGateHooks(opts liveHooksOptions) gates.GateHooks {
	return gates.GateHooks{
		RunSecretScan: func(ctx context.Context, dir string) error {
			entries := opts.resolveEntries(ctx)
			if len(entries) == 0 {
				return nil
			}
			return gates.RunScopedGitleaks(ctx, opts.Git.RepoRoot, dir, opts.Loaded.Config.GateImage, opts.CIMode, entries)
		},
		RunDependencyScan: func(ctx context.Context, curEntries []state.ChangedEntry) (string, error) {
			tmpPol, err := state.MkdirTemp("rtam-dep-pol-*")
			if err != nil {
				return "", err
			}
			defer func() { _ = os.RemoveAll(tmpPol) }()
			return gates.RunOSVAndLicenses(ctx, gates.ScannerContext{
				RepoRoot:      opts.Git.RepoRoot,
				ServiceRelDir: opts.Loaded.ServiceRelDir,
				GateImage:     opts.Loaded.Config.GateImage,
				CIMode:        opts.CIMode,
				Entries:       curEntries,
			}, tmpPol, "", opts.Loaded.Config.RiskTriggers.Lockfiles, true)
		},
		RunFastStackGates: func(ctx context.Context, svcDir, reportsDir string, cfg *config.RepoConfig) (int, error) {
			return executeFastStack(ctx, opts, svcDir, reportsDir, cfg)
		},
		RunFullStackGates: func(ctx context.Context, svcDir, reportsDir string, tier int, cfg *config.RepoConfig) (map[string]string, error) {
			return executeFullStack(ctx, opts, svcDir, reportsDir, tier, cfg)
		},
	}
}

func executeFastStack(ctx context.Context, opts liveHooksOptions, svcDir, reportsDir string, cfg *config.RepoConfig) (int, error) {
	plugin, err := stacks.ForStack(cfg.Stack)
	if err != nil {
		return 0, err
	}
	entries := opts.resolveEntries(ctx)
	runDir := filepath.Dir(reportsDir)
	if len(entries) > 0 {
		if err := gates.RunOpenGrep(ctx, opts.Git.RepoRoot, filepath.Join(runDir, "tmp-opengrep"), cfg.GateImage, opts.CIMode, entries); err != nil {
			return 0, err
		}
	}
	sc := stacks.StackContext{
		RepoRoot:      opts.Git.RepoRoot,
		ServiceDir:    svcDir,
		ServiceRelDir: opts.Loaded.ServiceRelDir,
		ReportsDir:    reportsDir,
		BaseSHA:       opts.BaseSHA,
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
		if cerr := runCraftsmanshipGates(ctx, opts, reportsDir, cfg, entries, unitOut); cerr != nil {
			return unitOut.ExecutedTests, cerr
		}
	}
	return unitOut.ExecutedTests, nil
}

func runCraftsmanshipGates(ctx context.Context, opts liveHooksOptions, reportsDir string, cfg *config.RepoConfig, entries []state.ChangedEntry, unitOut stacks.UnitOutcome) error {
	diffTxt, err := opts.Git.DiffUnifiedZero(ctx, opts.BaseSHA)
	if err != nil {
		return fmt.Errorf("compute unified diff: %w", err)
	}
	diffLines := gates.ParseUnifiedDiffAddedLines(diffTxt)
	gates.CollectUntrackedLines(opts.Git.RepoRoot, entries, diffLines)

	if cfg.Quality.DiffCoverage.Enabled != nil && *cfg.Quality.DiffCoverage.Enabled {
		covRes, cerr := gates.EvaluateDiffCoverage(gates.DiffCoverageInput{
			Stack:          cfg.Stack,
			ServiceRelDir:  opts.Loaded.ServiceRelDir,
			Config:         cfg,
			Entries:        entries,
			DiffLines:      diffLines,
			CoverageByFile: unitOut.Coverage,
			HasReport:      unitOut.HasCoverage,
		})
		if cerr != nil {
			return cerr
		}
		if covRes.Status == "FAIL" {
			return fmt.Errorf("DIFF_COVERAGE_BELOW_THRESHOLD: %.1f%% < %.1f%%", covRes.LinePercent, cfg.Quality.DiffCoverage.MinLinePercent)
		}
	}

	totalNonTest := countAddedNonTestLines(cfg.Stack, opts.Loaded.ServiceRelDir, cfg.TestPaths, entries, diffLines)
	scCtx := gates.ScannerContext{
		RepoRoot:      opts.Git.RepoRoot,
		ServiceRelDir: opts.Loaded.ServiceRelDir,
		ReportsDir:    reportsDir,
		GateImage:     cfg.GateImage,
		CIMode:        opts.CIMode,
		Entries:       entries,
	}
	dupRes, derr := gates.RunJSCPD(ctx, scCtx, cfg, totalNonTest)
	if derr != nil {
		return derr
	}
	if dupRes.Status == "FAIL" {
		return fmt.Errorf("DUPLICATION_THRESHOLD_EXCEEDED: %v", dupRes.Violations)
	}
	compRes, lerr := gates.RunLizardComplexity(ctx, scCtx, opts.Git, opts.BaseSHA, cfg, diffLines)
	if lerr != nil {
		return lerr
	}
	if compRes.Status == "FAIL" {
		return fmt.Errorf("COMPLEXITY_THRESHOLD_EXCEEDED: %v", compRes.Violations)
	}
	return nil
}

func executeFullStack(ctx context.Context, opts liveHooksOptions, svcDir, reportsDir string, tier int, cfg *config.RepoConfig) (map[string]string, error) {
	plugin, err := stacks.ForStack(cfg.Stack)
	if err != nil {
		return nil, err
	}
	entries := opts.resolveEntries(ctx)
	flakeRuns := 1
	if tier >= 2 || opts.CIMode {
		flakeRuns = 3
	}
	sc := stacks.StackContext{
		RepoRoot:      opts.Git.RepoRoot,
		ServiceDir:    svcDir,
		ServiceRelDir: opts.Loaded.ServiceRelDir,
		ReportsDir:    reportsDir,
		BaseSHA:       opts.BaseSHA,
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

	scaStatus, contractsStatus, err := runContractAndOPAGates(ctx, opts, svcDir, reportsDir, cfg, entries)
	if err != nil {
		return nil, err
	}
	results["sca_licenses"] = scaStatus
	results["contracts"] = contractsStatus

	return runRuntimeAndMutationGates(ctx, runtimeGateRun{
		Opts: opts, Plugin: plugin, StackCtx: sc, ServiceDir: svcDir,
		ReportsDir: reportsDir, Tier: tier, Config: cfg, Results: results,
	})
}

func runContractAndOPAGates(ctx context.Context, opts liveHooksOptions, svcDir, reportsDir string, cfg *config.RepoConfig, entries []state.ChangedEntry) (string, string, error) {
	runDir := filepath.Dir(reportsDir)
	tmpPolicyDir := filepath.Join(runDir, "tmp-policies")
	if err := policies.MaterializeEffective(tmpPolicyDir, opts.Git.RepoRoot); err != nil {
		return "", "", err
	}
	defer func() { _ = os.RemoveAll(tmpPolicyDir) }()

	scCtx := gates.ScannerContext{
		RepoRoot:      opts.Git.RepoRoot,
		ServiceRelDir: opts.Loaded.ServiceRelDir,
		ReportsDir:    reportsDir,
		GateImage:     cfg.GateImage,
		CIMode:        opts.CIMode,
		Entries:       entries,
	}
	scaSummary, err := gates.RunOSVAndLicenses(ctx, scCtx, filepath.Join(runDir, "tmp-lic-pol"), reportsDir, cfg.RiskTriggers.Lockfiles, true)
	if err != nil {
		return "", "", err
	}
	scaStatus := "PASS"
	if scaSummary == "" {
		scaStatus = "SKIPPED"
	}
	if err := gates.RunContractDiffs(ctx, gates.ContractDiffReq{
		Scanner:    scCtx,
		Git:        opts.Git,
		BaseSHA:    opts.BaseSHA,
		ServiceDir: svcDir,
		Config:     cfg,
	}); err != nil {
		return "", "", err
	}
	if err := gates.CheckEventSchemasCompatibility(ctx, gates.EventSchemaReq{
		Scanner:   scCtx,
		Git:       opts.Git,
		BaseSHA:   opts.BaseSHA,
		EventsDir: cfg.Contracts.EventsDir,
		Mode:      cfg.Contracts.EventsCompatibilityMode,
	}); err != nil {
		return "", "", err
	}
	if err := gates.RunSQLMigrationPolicyWithDialect(ctx, scCtx, tmpPolicyDir, cfg.Contracts.Migrations, cfg.Contracts.SQLDialect); err != nil {
		return "", "", err
	}
	if err := gates.RunInfraPolicy(ctx, scCtx, filepath.Join(runDir, "tmp-infra-pol"), cfg.InfraPaths); err != nil {
		return "", "", err
	}
	contractsStatus := "PASS"
	if !gates.HasContractOrPolicyTargets(scCtx, cfg) {
		contractsStatus = "SKIPPED"
	}
	return scaStatus, contractsStatus, nil
}

type runtimeGateRun struct {
	Opts       liveHooksOptions
	Plugin     stacks.StackPlugin
	StackCtx   stacks.StackContext
	ServiceDir string
	ReportsDir string
	Tier       int
	Config     *config.RepoConfig
	Results    map[string]string
}

func runRuntimeAndMutationGates(ctx context.Context, r runtimeGateRun) (map[string]string, error) {
	archSt, err := r.Plugin.ArchFitness(ctx, r.StackCtx)
	if err != nil {
		return nil, err
	}
	r.Results["arch_fitness"] = archSt.Status

	if r.Tier >= 2 || r.Opts.CIMode {
		mutRes, err := r.Plugin.DiffMutate(ctx, r.StackCtx)
		if err != nil {
			return nil, err
		}
		r.Results["mutation"] = string(mutRes.Status)
	} else {
		r.Results["mutation"] = "SKIPPED"
	}

	if r.Tier > 0 {
		if _, err := r.Plugin.IntegrationTest(ctx, r.StackCtx); err != nil {
			return nil, err
		}
		r.Results["integration"] = "PASS"
	} else {
		r.Results["integration"] = "SKIPPED"
	}

	runDir := filepath.Dir(r.ReportsDir)
	dastRes, err := gateRuntime.RunTieredDAST(ctx, gateRuntime.DASTContext{
		RepoRoot: r.Opts.Git.RepoRoot, ServiceDir: r.ServiceDir, RunDir: runDir,
		RunID: filepath.Base(runDir), Tier: r.Tier, CIMode: r.Opts.CIMode, Config: r.Config,
	})
	if err != nil {
		return nil, err
	}
	r.Results["dast"] = dastRes.Status
	return r.Results, nil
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
