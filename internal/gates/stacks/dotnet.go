package stacks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/gates"
)

// DotnetPlugin implements StackPlugin for C# / .NET repositories.
type DotnetPlugin struct{}

func (DotnetPlugin) Name() string { return "dotnet" }

func (DotnetPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, `dotnet format --verify-no-changes`)
}

func (DotnetPlugin) StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `dotnet build /p:TreatWarningsAsErrors=true /p:AnalysisLevel=latest-recommended /p:EnforceCodeStyleInBuild=true`
	return runSimpleGate(ctx, sc, sc.Config.Commands.StaticAnalyze, defaultCmd)
}

func (DotnetPlugin) NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runSimpleGate(ctx, sc, sc.Config.Commands.NativeSCA, `dotnet list package --vulnerable --include-transitive`)
}

func (DotnetPlugin) UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error) {
	unitReport := filepath.Join(sc.ReportsDir, "unit.trx")
	cleanStaleDotnetReports(sc.ReportsDir)

	cmd := strings.TrimSpace(sc.Config.Commands.Unit)
	if cmd == "" {
		// Use --results-directory with timestamped TRX glob; stale reports are purged above before each attempt.
		cmd = fmt.Sprintf(`dotnet test --filter "Category!=Integration" --logger "trx" --results-directory "%s" --collect:"XPlat Code Coverage"`, sc.ReportsDir)
	}
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, 0, cmd)
	out := UnitOutcome{RawOutput: string(res.Output)}

	fmtName := sc.Config.Commands.UnitReportFormat
	if fmtName == "" {
		fmtName = "trx"
	}
	trxFiles := collectDotnetTRXFiles(sc, unitReport)
	for _, tf := range trxFiles {
		if trxData, rerr := os.ReadFile(tf); rerr == nil && len(trxData) > 0 {
			if cnt, perr := gates.ParseUnitTestCount(fmtName, trxData); perr == nil {
				out.ExecutedTests += cnt
			}
		}
	}
	covFiles := collectDotnetCoberturaFiles(sc)
	mergedCov := map[string]*gates.FileCoverage{}
	for _, cf := range covFiles {
		if covBytes, cerr := os.ReadFile(cf); cerr == nil && len(covBytes) > 0 {
			if covMap, perr := gates.ParseCoberturaXML(covBytes); perr == nil {
				mergeCoverageMaps(mergedCov, covMap)
				out.HasCoverage = true
			}
		}
	}
	if out.HasCoverage {
		out.Coverage = mergedCov
	}
	if err != nil {
		return out, fmt.Errorf("dotnet unit tests failed: %w\n%s", err, string(res.Output))
	}
	return out, nil
}

func (DotnetPlugin) DiffMutate(ctx context.Context, sc StackContext) (gates.MutationResult, error) {
	if !hasChangedExtension(sc, ".cs") {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	defaultCmd := fmt.Sprintf(`dotnet stryker --since:"%s" --reporter json --output "%s"`, sc.BaseSHA, sc.ReportsDir)
	findReport := func() string {
		if p := firstExistingFile(sc.ReportsDir, "reports/mutation-report.json", "mutation-report.json", "stryker-report.json"); p != "" {
			return p
		}
		if matches, gerr := filepath.Glob(filepath.Join(sc.ReportsDir, "*", "reports", "mutation-report.json")); gerr == nil && len(matches) > 0 {
			// Pick the newest timestamped Stryker output directory.
			return matches[len(matches)-1]
		}
		return ""
	}
	return runDiffMutate(ctx, sc, diffMutateSpec{
		ToolName: "stryker", DefaultCmd: defaultCmd,
		FindReport: findReport, Parse: gates.ParseStrykerJSON,
	})
}

func (DotnetPlugin) IntegrationTest(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runRepeatedIntegration(ctx, sc, `dotnet test --filter Category=Integration`)
}

func (DotnetPlugin) ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error) {
	// NetArchTest normally executes inside unit/integration suites; opt-in only when commands.arch_fitness is set.
	if strings.TrimSpace(sc.Config.Commands.ArchFitness) == "" {
		return GateStatus{Status: "SKIPPED", Output: "no arch rules configured"}, nil
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.ArchFitness, "")
}

func cleanStaleDotnetReports(reportsDir string) {
	for _, pattern := range []string{"*.trx", filepath.Join("*", "coverage.cobertura.xml")} {
		matches, err := filepath.Glob(filepath.Join(reportsDir, pattern))
		if err != nil {
			continue
		}
		for _, p := range matches {
			_ = os.Remove(p)
		}
	}
}

func collectDotnetTRXFiles(sc StackContext, fallback string) []string {
	if p := strings.TrimSpace(sc.Config.Commands.UnitReportPath); p != "" {
		return []string{resolveReportPath(sc, p, fallback)}
	}
	if matches, err := filepath.Glob(filepath.Join(sc.ReportsDir, "*.trx")); err == nil && len(matches) > 0 {
		return matches
	}
	return []string{fallback}
}

func collectDotnetCoberturaFiles(sc StackContext) []string {
	if p := strings.TrimSpace(sc.Config.Commands.CoverageReportPath); p != "" {
		return []string{resolveReportPath(sc, p, "")}
	}
	matches, err := filepath.Glob(filepath.Join(sc.ReportsDir, "*", "coverage.cobertura.xml"))
	if err != nil {
		return nil
	}
	return matches
}

func mergeCoverageMaps(dst, src map[string]*gates.FileCoverage) {
	for file, fc := range src {
		if fc == nil {
			continue
		}
		cur, ok := dst[file]
		if !ok || cur == nil {
			dst[file] = &gates.FileCoverage{Lines: map[int]bool{}}
			cur = dst[file]
		}
		for line, covered := range fc.Lines {
			if covered {
				cur.Lines[line] = true
			} else if _, exists := cur.Lines[line]; !exists {
				cur.Lines[line] = false
			}
		}
		if fc.HasBranchStats {
			cur.HasBranchStats = true
			cur.BranchesHit += fc.BranchesHit
			cur.BranchesTotal += fc.BranchesTotal
		}
	}
}
