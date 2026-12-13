package stacks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtam-dev/rtam/internal/gates"
)

// DotnetPlugin implements StackPlugin for C# / .NET repositories.
type DotnetPlugin struct{}

func (DotnetPlugin) Name() string { return "dotnet" }

func (DotnetPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, `dotnet format --verify-no-changes`)
}

func (DotnetPlugin) StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `dotnet build --no-restore /p:TreatWarningsAsErrors=true /p:AnalysisLevel=latest-recommended /p:EnforceCodeStyleInBuild=true`
	return runSimpleGate(ctx, sc, sc.Config.Commands.StaticAnalyze, defaultCmd)
}

func (DotnetPlugin) NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runSimpleGate(ctx, sc, sc.Config.Commands.NativeSCA, `dotnet list package --vulnerable --include-transitive`)
}

func (DotnetPlugin) UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error) {
	unitReport := filepath.Join(sc.ReportsDir, "unit.trx")

	cmd := strings.TrimSpace(sc.Config.Commands.Unit)
	if cmd == "" {
		cmd = fmt.Sprintf(`dotnet test --filter "Category!=Integration" --logger "trx;LogFileName=unit.trx" --results-directory "%s" --collect:"XPlat Code Coverage"`, sc.ReportsDir)
	}
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, 0, cmd)
	out := UnitOutcome{RawOutput: string(res.Output)}

	unitReport = resolveReportPath(sc, sc.Config.Commands.UnitReportPath, unitReport)

	if trxData, rerr := os.ReadFile(unitReport); rerr == nil && len(trxData) > 0 {
		if cnt, perr := gates.ParseUnitTestCount("trx", trxData); perr == nil {
			out.ExecutedTests = cnt
		}
	}
	covPath := ""
	if sc.Config.Commands.CoverageReportPath != "" {
		covPath = resolveReportPath(sc, sc.Config.Commands.CoverageReportPath, "")
	}
	if covPath == "" {
		if matches, gerr := filepath.Glob(filepath.Join(sc.ReportsDir, "*", "coverage.cobertura.xml")); gerr == nil && len(matches) > 0 {
			covPath = matches[0]
		}
	}
	if covPath != "" {
		if covBytes, cerr := os.ReadFile(covPath); cerr == nil && len(covBytes) > 0 {
			if covMap, perr := gates.ParseCoberturaXML(covBytes); perr == nil {
				out.Coverage = covMap
				out.HasCoverage = true
			}
		}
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
	cmd := strings.TrimSpace(sc.Config.Commands.Mutate)
	if cmd == "" {
		cmd = fmt.Sprintf(`dotnet stryker --since:"%s" --reporter json --output "%s"`, sc.BaseSHA, sc.ReportsDir)
	}
	timeout := time.Duration(sc.Config.Mutation.CampaignTimeoutSeconds) * time.Second
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, timeout, cmd)
	if res.TimedOut {
		mr := gates.EvaluateMutationThresholds(gates.MutationResult{CampaignTimedOut: true}, sc.Config.Mutation)
		if mr.Status != gates.MutationPass {
			return mr, fmt.Errorf("MUTATION_TIMEOUT: %s", mr.Reason)
		}
		return mr, nil
	}
	mutReport := firstExistingFile(sc.ReportsDir, "reports/mutation-report.json", "mutation-report.json", "stryker-report.json")
	if mutReport == "" {
		if matches, gerr := filepath.Glob(filepath.Join(sc.ReportsDir, "*", "reports", "mutation-report.json")); gerr == nil && len(matches) > 0 {
			mutReport = matches[0]
		}
	}
	if mutReport != "" {
		if raw, rerr := os.ReadFile(mutReport); rerr == nil && len(raw) > 0 {
			mr, perr := gates.ParseStrykerJSON(raw, sc.Config.Mutation)
			if perr != nil {
				return mr, perr
			}
			if mr.Status != gates.MutationPass && mr.Status != gates.MutationNoEligibleMutants {
				return mr, fmt.Errorf("%s: %s", mr.Status, mr.Reason)
			}
			return mr, nil
		}
	}
	if err != nil {
		return gates.MutationResult{Status: gates.MutationParseError}, fmt.Errorf("stryker failed: %w\n%s", err, string(res.Output))
	}
	return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
}

func (DotnetPlugin) IntegrationTest(ctx context.Context, sc StackContext) (GateStatus, error) {
	runs := sc.FlakeRuns
	if runs <= 0 {
		runs = 1
	}
	cmd := strings.TrimSpace(sc.Config.Commands.Integration)
	if cmd == "" {
		cmd = `dotnet test --filter Category=Integration`
	}
	for i := 0; i < runs; i++ {
		st, err := runSimpleGate(ctx, sc, cmd, cmd)
		if err != nil {
			return st, fmt.Errorf("integration flake run %d/%d failed: %w", i+1, runs, err)
		}
	}
	return GateStatus{Status: "PASS"}, nil
}

func (DotnetPlugin) ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error) {
	// NetArchTest normally executes inside unit/integration suites; opt-in only when commands.arch_fitness is set.
	if strings.TrimSpace(sc.Config.Commands.ArchFitness) == "" {
		return GateStatus{Status: "SKIPPED", Output: "no arch rules configured"}, nil
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.ArchFitness, "")
}
