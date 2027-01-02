package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/engine"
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

func (o liveHooksOptions) resolveEntries(ctx context.Context) ([]state.ChangedEntry, error) {
	if o.UseStatic {
		return o.StaticEntries, nil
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
		return nil, fmt.Errorf("resolve changed entries: %w", err)
	}
	return m.Entries, nil
}

func buildLiveGateHooks(opts liveHooksOptions) gates.GateHooks {
	return gates.GateHooks{
		RunSecretScan: func(ctx context.Context, dir string) error {
			entries, err := opts.resolveEntries(ctx)
			if err != nil {
				return err
			}
			if len(entries) == 0 {
				return nil
			}
			return gates.RunScopedGitleaks(ctx, opts.Git.RepoRoot, dir, opts.Loaded.Config.CoreImage(), opts.CIMode, entries)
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
				GateImage:     opts.Loaded.Config.CoreImage(),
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
	entries, err := opts.resolveEntries(ctx)
	if err != nil {
		return 0, err
	}
	runDir := filepath.Dir(reportsDir)
	if gates.IsUnitCountOnly(ctx) {
		unitOut, e := plugin.UnitAndPropertyTest(ctx, stacks.StackContext{
			RepoRoot: opts.Git.RepoRoot, ServiceDir: svcDir, ServiceRelDir: opts.Loaded.ServiceRelDir,
			ReportsDir: reportsDir, BaseSHA: opts.BaseSHA, Entries: entries, Config: cfg,
		})
		return unitOut.ExecutedTests, e
	}
	postQATestOnly := gates.IsPostQATestOnly(ctx)
	sc := stacks.StackContext{
		RepoRoot:      opts.Git.RepoRoot,
		ServiceDir:    svcDir,
		ServiceRelDir: opts.Loaded.ServiceRelDir,
		ReportsDir:    reportsDir,
		BaseSHA:       opts.BaseSHA,
		Entries:       entries,
		Config:        cfg,
	}

	var (
		wg            sync.WaitGroup
		mu            sync.Mutex
		errs          []error
		executedTests int
		diffLines     map[string]map[int]bool
		diffErr       error
	)
	if len(entries) > 0 && !postQATestOnly {
		diffLines, diffErr = computeDiffAddedLines(ctx, opts, entries)
	}
	recordErr := func(lane string, e error) {
		if e == nil {
			return
		}
		mu.Lock()
		errs = append(errs, fmt.Errorf("%s: %w", lane, e))
		mu.Unlock()
	}

	if len(entries) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			e := gates.RunOpenGrep(ctx, opts.Git.RepoRoot, filepath.Join(runDir, "tmp-opengrep"), cfg.CoreImage(), opts.CIMode, entries)
			gates.RecordTiming(ctx, "opengrep", start)
			recordErr("opengrep", e)
		}()
	}

	runUnit := func() {
		unitStart := time.Now()
		unitOut, e := plugin.UnitAndPropertyTest(ctx, sc)
		gates.RecordTiming(ctx, "unit", unitStart)
		mu.Lock()
		executedTests = unitOut.ExecutedTests
		mu.Unlock()
		if e != nil {
			recordErr("unit", e)
			return
		}
		if len(entries) > 0 && !postQATestOnly && diffErr == nil {
			covStart := time.Now()
			cerr := runDiffCoverageGate(ctx, opts, cfg, entries, unitOut, diffLines)
			gates.RecordTiming(ctx, "diff_coverage", covStart)
			recordErr("diff_coverage", cerr)
		}
	}
	runLintAndStatic := func() {
		lintStart := time.Now()
		_, e := plugin.Lint(ctx, sc)
		gates.RecordTiming(ctx, "lint", lintStart)
		if e != nil {
			recordErr("lint", e)
			return
		}
		saStart := time.Now()
		_, e = plugin.StaticAnalyze(ctx, sc)
		gates.RecordTiming(ctx, "static_analyze", saStart)
		recordErr("static_analyze", e)
	}
	// Serialize build-dir-sharing stacks (.NET bin/obj, Java target/build) to eliminate compile/test races.
	if cfg.Stack == "dotnet" || cfg.Stack == "java" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runLintAndStatic()
			runUnit()
		}()
	} else {
		wg.Add(2)
		go func() { defer wg.Done(); runLintAndStatic() }()
		go func() { defer wg.Done(); runUnit() }()
	}

	if len(entries) > 0 && !postQATestOnly {
		if diffErr != nil {
			recordErr("diff", diffErr)
		} else {
			launchCraftsmanshipLanes(craftLaneReq{
				Ctx: ctx, Opts: opts, ReportsDir: reportsDir, Config: cfg,
				Entries: entries, DiffLines: diffLines, WG: &wg, RecordErr: recordErr,
			})
		}
	}

	wg.Wait()
	if len(errs) > 0 {
		return executedTests, errors.Join(errs...)
	}
	return executedTests, nil
}

func computeDiffAddedLines(ctx context.Context, opts liveHooksOptions, entries []state.ChangedEntry) (map[string]map[int]bool, error) {
	diffTxt, err := opts.Git.DiffUnifiedZero(ctx, opts.BaseSHA)
	if err != nil {
		return nil, fmt.Errorf("compute unified diff: %w", err)
	}
	diffLines := gates.ParseUnifiedDiffAddedLines(diffTxt)
	gates.CollectUntrackedLines(opts.Git.RepoRoot, entries, diffLines)
	return diffLines, nil
}

func runDiffCoverageGate(ctx context.Context, opts liveHooksOptions, cfg *config.RepoConfig, entries []state.ChangedEntry, unitOut stacks.UnitOutcome, diffLines map[string]map[int]bool) error {
	if cfg.Quality.DiffCoverage.Enabled == nil || !*cfg.Quality.DiffCoverage.Enabled {
		return nil
	}
	covRes, cerr := gates.EvaluateDiffCoverage(gates.DiffCoverageInput{
		Stack:          cfg.Stack,
		RepoRoot:       opts.Git.RepoRoot,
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
	for _, w := range covRes.Warnings {
		gates.RecordWarning(ctx, w)
		gates.EmitProgress(ctx, "warning: "+w)
	}
	if covRes.Status == "FAIL" {
		return fmt.Errorf("DIFF_COVERAGE_BELOW_THRESHOLD: %.1f%% < %.1f%%", covRes.LinePercent, cfg.Quality.DiffCoverage.MinLinePercent)
	}
	return nil
}

type craftLaneReq struct {
	Ctx        context.Context
	Opts       liveHooksOptions
	ReportsDir string
	Config     *config.RepoConfig
	Entries    []state.ChangedEntry
	DiffLines  map[string]map[int]bool
	WG         *sync.WaitGroup
	RecordErr  func(string, error)
}

func launchCraftsmanshipLanes(req craftLaneReq) {
	diffLines := req.DiffLines
	totalNonTest := countAddedNonTestLines(req.Config.Stack, req.Opts.Loaded.ServiceRelDir, req.Config.TestPaths, req.Entries, diffLines)
	scCtx := gates.ScannerContext{
		RepoRoot:      req.Opts.Git.RepoRoot,
		ServiceRelDir: req.Opts.Loaded.ServiceRelDir,
		ReportsDir:    req.ReportsDir,
		GateImage:     req.Config.CoreImage(),
		CIMode:        req.Opts.CIMode,
		Entries:       req.Entries,
	}
	req.WG.Add(2)
	go func() {
		defer req.WG.Done()
		start := time.Now()
		dupRes, derr := gates.RunJSCPD(req.Ctx, scCtx, req.Config, totalNonTest)
		gates.RecordTiming(req.Ctx, "jscpd", start)
		if derr != nil {
			req.RecordErr("jscpd", derr)
		} else if dupRes.Status == "FAIL" {
			req.RecordErr("jscpd", fmt.Errorf("DUPLICATION_THRESHOLD_EXCEEDED: %v", dupRes.Violations))
		}
	}()
	go func() {
		defer req.WG.Done()
		start := time.Now()
		compRes, lerr := gates.RunLizardComplexity(req.Ctx, scCtx, req.Opts.Git, req.Opts.BaseSHA, req.Config, diffLines)
		gates.RecordTiming(req.Ctx, "lizard", start)
		if lerr != nil {
			req.RecordErr("lizard", lerr)
		} else if compRes.Status == "FAIL" {
			req.RecordErr("lizard", fmt.Errorf("COMPLEXITY_THRESHOLD_EXCEEDED: %v", compRes.Violations))
		}
	}()
}

func executeFullStack(ctx context.Context, opts liveHooksOptions, svcDir, reportsDir string, tier int, cfg *config.RepoConfig) (map[string]string, error) {
	plugin, err := stacks.ForStack(cfg.Stack)
	if err != nil {
		return nil, err
	}
	entries, err := opts.resolveEntries(ctx)
	if err != nil {
		return nil, err
	}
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
	run := runtimeGateRun{
		Opts: opts, Plugin: plugin, StackCtx: sc, ServiceDir: svcDir,
		ReportsDir: reportsDir, Tier: tier, Config: cfg, Results: map[string]string{},
	}
	if err := runFullWave1Parallel(ctx, &run, entries); err != nil {
		return nil, err
	}
	runMutation := tier >= 2 || opts.CIMode
	if planned, ok := gates.MutationLaneFromContext(ctx); ok && !opts.CIMode {
		runMutation = planned
	}
	if runMutation {
		mutStart := time.Now()
		mutRes, merr := plugin.DiffMutate(ctx, sc)
		gates.RecordTiming(ctx, "mutation", mutStart)
		if merr != nil {
			return nil, merr
		}
		run.Results["mutation"] = string(mutRes.Status)
	} else {
		run.Results["mutation"] = "SKIPPED"
	}
	return run.Results, nil
}

type parallelLaneRunner struct {
	wg   sync.WaitGroup
	mu   sync.Mutex
	errs []error
	res  map[string]string
}

func (p *parallelLaneRunner) set(name, status string) {
	p.mu.Lock()
	p.res[name] = status
	p.mu.Unlock()
}

func (p *parallelLaneRunner) add(name string, ctx context.Context, fn func() (string, error)) {
	cache := gates.FullGateCacheFromContext(ctx)
	if cached, ok := cache.Get(name); ok {
		p.mu.Lock()
		p.res[name] = cached
		p.mu.Unlock()
		gates.EmitProgress(ctx, fmt.Sprintf("%s cached (%s)", name, cached))
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		start := time.Now()
		gates.ProgressStart(ctx, name)
		status, err := fn()
		gates.RecordTiming(ctx, name, start)
		p.mu.Lock()
		if err != nil {
			p.errs = append(p.errs, fmt.Errorf("%s: %w", name, err))
		} else if status != "" {
			p.res[name] = status
			cache.Set(name, status)
		}
		p.mu.Unlock()
	}()
}

func runFullWave1Parallel(ctx context.Context, r *runtimeGateRun, entries []state.ChangedEntry) error {
	runDir := filepath.Dir(r.ReportsDir)
	tmpPolicyDir := filepath.Join(runDir, "tmp-policies")
	if err := policies.MaterializeEffective(tmpPolicyDir, r.Opts.Git.RepoRoot); err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpPolicyDir) }()

	scCtx := gates.ScannerContext{
		RepoRoot: r.Opts.Git.RepoRoot, ServiceRelDir: r.Opts.Loaded.ServiceRelDir,
		ReportsDir: r.ReportsDir, GateImage: r.Config.CoreImage(), CIMode: r.Opts.CIMode, Entries: entries,
	}
	p := &parallelLaneRunner{res: r.Results}
	p.add("native_sca", ctx, func() (string, error) {
		_, err := r.Plugin.NativeSCA(ctx, r.StackCtx)
		return "PASS", err
	})
	p.add("sca_licenses", ctx, func() (string, error) {
		sum, err := gates.RunOSVAndLicenses(ctx, scCtx, filepath.Join(runDir, "tmp-lic-pol"), r.ReportsDir, r.Config.RiskTriggers.Lockfiles, true)
		if err != nil {
			return "", err
		}
		if sum == "" {
			return "SKIPPED", nil
		}
		return "PASS", nil
	})
	p.add("contracts", ctx, func() (string, error) {
		if err := runContractAndPolicyChecks(ctx, r, scCtx, tmpPolicyDir, runDir); err != nil {
			return "", err
		}
		if !gates.HasContractOrPolicyTargets(scCtx, r.Config) {
			return "SKIPPED", nil
		}
		return "PASS", nil
	})
	p.add("arch_fitness", ctx, func() (string, error) {
		st, err := r.Plugin.ArchFitness(ctx, r.StackCtx)
		return st.Status, err
	})
	caps := gates.DetectRepoCapabilities(r.Opts.Git.RepoRoot, r.Opts.Loaded.ServiceRelDir, r.Config)
	condDecisions := gates.EvaluateConditionalGates(caps, r.Opts.Loaded.ServiceRelDir, entries, r.Config)
	for k, d := range condDecisions {
		if k == "perf_deterministic" {
			continue
		}
		if d.Status == "ACTIVE" {
			p.set(k, "PASS")
		} else {
			p.set(k, d.Status)
		}
	}
	if gates.IsSkipPerf(ctx) {
		p.set("perf_deterministic", "SKIPPED")
	} else if r.Config.Perf.MaxBundleKB > 0 {
		if d := condDecisions["perf_deterministic"]; d.Status == "ACTIVE" {
			p.add("perf_deterministic", ctx, func() (string, error) {
				bRes, berr := gates.CheckBundleSizeBudget(r.ServiceDir, r.Config)
				return bRes.Status, berr
			})
		} else {
			p.set("perf_deterministic", d.Status)
		}
	} else {
		p.set("perf_deterministic", "SKIPPED")
	}
	if r.Tier > 0 {
		p.add("integration", ctx, func() (string, error) {
			_, err := r.Plugin.IntegrationTest(ctx, r.StackCtx)
			return "PASS", err
		})
	} else {
		p.set("integration", "SKIPPED")
	}
	if d := condDecisions["sql_static"]; d.Status == "ACTIVE" {
		p.add("sql_explain", ctx, func() (string, error) {
			expRes, err := gates.RunLiveSQLExplain(ctx, gates.SQLExplainReq{
				RepoRoot: r.Opts.Git.RepoRoot, ServiceRelDir: r.Opts.Loaded.ServiceRelDir,
				Entries: entries, Config: r.Config,
			})
			return expRes.Status, err
		})
	} else {
		p.set("sql_explain", d.Status)
	}
	hasUIInDiff := condDecisions["ui_static"].Status == "ACTIVE"
	p.add("dast", ctx, func() (string, error) {
		dastRes, err := gateRuntime.RunTieredDAST(ctx, gateRuntime.DASTContext{
			RepoRoot: r.Opts.Git.RepoRoot, ServiceDir: r.ServiceDir, RunDir: runDir,
			RunID: filepath.Base(runDir), Tier: r.Tier, CIMode: r.Opts.CIMode, Config: r.Config,
			HasUI: caps.HasUI, HasUIInDiff: hasUIInDiff,
		})
		if err != nil {
			return "", err
		}
		return dastRes.Status, nil
	})
	p.wg.Wait()
	if len(p.errs) > 0 {
		return errors.Join(p.errs...)
	}
	return nil
}

func runContractAndPolicyChecks(ctx context.Context, r *runtimeGateRun, scCtx gates.ScannerContext, tmpPolicyDir, runDir string) error {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	run := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			err := fn()
			gates.RecordTiming(ctx, name, start)
			if err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
	}
	run("contract_diffs", func() error {
		err := gates.RunContractDiffs(ctx, gates.ContractDiffReq{
			Scanner: scCtx, Git: r.Opts.Git, BaseSHA: r.Opts.BaseSHA, ServiceDir: r.ServiceDir, Config: r.Config,
		})
		return allowIfBreakingWaived(ctx, r, err)
	})
	run("event_schemas", func() error {
		return gates.CheckEventSchemasCompatibility(ctx, gates.EventSchemaReq{
			Scanner: scCtx, Git: r.Opts.Git, BaseSHA: r.Opts.BaseSHA,
			EventsDir: r.Config.Contracts.EventsDir, Mode: r.Config.Contracts.EventsCompatibilityMode,
		})
	})
	run("sql_migrations", func() error {
		err := gates.RunSQLMigrationPolicyWithDialect(ctx, scCtx, tmpPolicyDir, r.Config.Contracts.Migrations, r.Config.Contracts.SQLDialect)
		if err != nil {
			return allowIfBreakingWaived(ctx, r, err)
		}
		return runOptInSQLiteFixtureReplay(ctx, r, scCtx.Entries)
	})
	run("infra_policy", func() error {
		return gates.RunInfraPolicy(ctx, scCtx, filepath.Join(runDir, "tmp-infra-pol"), r.Config.InfraPaths)
	})
	if idxRel := strings.TrimSpace(r.Config.Contracts.IndexPath); idxRel != "" {
		run("contracts_index", func() error {
			raw, rerr := os.ReadFile(filepath.Join(r.ServiceDir, filepath.FromSlash(idxRel)))
			if rerr != nil {
				return fmt.Errorf("CONTRACTS_INDEX_MISSING (%s): %w", idxRel, rerr)
			}
			if verr := config.ValidateJSON("contracts-index.schema.json", raw); verr != nil {
				return fmt.Errorf("CONTRACTS_INDEX_INVALID (%s): %w", idxRel, verr)
			}
			return nil
		})
	}
	wg.Wait()
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func runOptInSQLiteFixtureReplay(ctx context.Context, r *runtimeGateRun, entries []state.ChangedEntry) error {
	fixture := strings.TrimSpace(r.Config.Contracts.SQLFixtureDB)
	if fixture == "" {
		return nil
	}
	if !filepath.IsAbs(fixture) {
		fixture = filepath.Join(r.ServiceDir, filepath.FromSlash(fixture))
	}
	migPrefix := resolveMigrationPrefix(r.Config.Contracts.Migrations, r.Opts.Loaded.ServiceRelDir)
	for _, e := range entries {
		if e.Status == "D" || !strings.HasSuffix(strings.ToLower(e.Path), ".sql") {
			continue
		}
		if migPrefix != "" && !strings.HasPrefix(filepath.ToSlash(e.Path), migPrefix+"/") {
			continue
		}
		if err := replaySQLiteMigrationFile(ctx, r.Opts.Git.RepoRoot, fixture, e.Path); err != nil {
			return err
		}
	}
	return nil
}

func resolveMigrationPrefix(configured, serviceRelDir string) string {
	p := strings.TrimSuffix(filepath.ToSlash(strings.TrimSpace(configured)), "/")
	if p != "" && serviceRelDir != "" && serviceRelDir != "." {
		return strings.TrimSuffix(filepath.ToSlash(serviceRelDir), "/") + "/" + strings.TrimPrefix(p, "/")
	}
	return p
}

func replaySQLiteMigrationFile(ctx context.Context, repoRoot, fixture, relPath string) error {
	sqlBytes, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	if err != nil {
		return fmt.Errorf("SQLITE_FIXTURE_READ_ERROR (%s): %w", relPath, err)
	}
	sqlText := string(sqlBytes)
	tables := gates.DetectSQLiteTableRebuilds(gates.SplitSQLStatements(sqlText))
	if len(tables) == 0 {
		return nil
	}
	res, rerr := gates.ReplaySQLiteRebuild(ctx, fixture, sqlText, tables)
	if rerr != nil {
		return fmt.Errorf("SQLITE_FIXTURE_REPLAY_ERROR (%s): %w", relPath, rerr)
	}
	if len(res.Mismatches) > 0 || res.FKViolations != "" {
		return fmt.Errorf("SQLITE_FIXTURE_REPLAY_FAILED (%s): mismatches=%v fk=%q", relPath, res.Mismatches, res.FKViolations)
	}
	return nil
}

func allowIfBreakingWaived(ctx context.Context, r *runtimeGateRun, err error) error {
	if err == nil {
		return nil
	}
	findings := engine.ParseBreakingFindingsInDir(r.Opts.Git.RepoRoot, r.ServiceDir, r.Config.Contracts.OpenAPI, err)
	if len(findings) == 0 {
		return err
	}
	waivers := engine.ApprovedBreakingWaiversFromContext(ctx)
	if r.Opts.CIMode {
		waivers = engine.LoadCommittedWaiversFromRef(ctx, r.Opts.Git, r.Opts.BaseSHA)
	}
	if len(waivers) > 0 && engine.WaiverCoversFindings(waivers, findings) {
		return nil
	}
	return err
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

func countAddedNonTestLines(stack, serviceRelDir string, testPaths []string, entries []state.ChangedEntry, diffLines map[string]map[int]bool) int {
	total := 0
	for _, p := range gates.ChangedNonTestCodeFiles(stack, serviceRelDir, testPaths, entries) {
		if lines := diffLines[p]; lines != nil {
			total += len(lines)
		}
	}
	return total
}
