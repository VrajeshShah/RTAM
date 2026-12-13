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

// GoPlugin implements StackPlugin for Go repositories.
type GoPlugin struct{}

func (GoPlugin) Name() string { return "go" }

func (GoPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `golangci-lint run --enable=unused,nolintlint && test -z "$(gofmt -l .)"`
	return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, defaultCmd)
}

func (GoPlugin) StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `go vet ./... && staticcheck ./...`
	return runSimpleGate(ctx, sc, sc.Config.Commands.StaticAnalyze, defaultCmd)
}

func (GoPlugin) NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runSimpleGate(ctx, sc, sc.Config.Commands.NativeSCA, `govulncheck ./...`)
}

func (GoPlugin) UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error) {
	unitReport := filepath.Join(sc.ReportsDir, "go-unit.json")
	if sc.Config.Commands.UnitReportPath != "" {
		unitReport = sc.Config.Commands.UnitReportPath
	}
	covReport := filepath.Join(sc.ReportsDir, "coverage.out")
	if sc.Config.Commands.CoverageReportPath != "" {
		covReport = sc.Config.Commands.CoverageReportPath
	}

	cmd := strings.TrimSpace(sc.Config.Commands.Unit)
	if cmd == "" {
		cmd = fmt.Sprintf(`go test -race -json -coverprofile="%s" ./... > "%s"`, covReport, unitReport)
	}
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, 0, cmd)
	out := UnitOutcome{RawOutput: string(res.Output)}

	reportData := res.Output
	if fileData, rerr := os.ReadFile(unitReport); rerr == nil && len(fileData) > 0 {
		reportData = fileData
	}
	if cnt, perr := gates.ParseUnitTestCount(sc.Config.Commands.UnitReportFormat, reportData); perr == nil {
		out.ExecutedTests = cnt
	}
	if covBytes, cerr := os.ReadFile(covReport); cerr == nil && len(covBytes) > 0 {
		if covMap, perr := gates.ParseGoCoverProfile(covBytes); perr == nil {
			out.Coverage = covMap
			out.HasCoverage = true
		}
	}
	if err != nil {
		return out, fmt.Errorf("go unit tests failed: %w\n%s", err, string(res.Output))
	}
	return out, nil
}

func (GoPlugin) DiffMutate(ctx context.Context, sc StackContext) (gates.MutationResult, error) {
	// Mandatory guard: empty *.go diff causes gremlins to mutate the entire repository.
	if !hasChangedExtension(sc, ".go") {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	mutReport := filepath.Join(sc.ReportsDir, "gremlins.json")
	cmd := strings.TrimSpace(sc.Config.Commands.Mutate)
	if cmd == "" {
		cmd = fmt.Sprintf(`gremlins unleash --diff "%s" --test-selection --output "%s"`, sc.BaseSHA, mutReport)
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
	if raw, rerr := os.ReadFile(mutReport); rerr == nil && len(raw) > 0 {
		mr, perr := gates.ParseGremlinsJSON(raw, sc.Config.Mutation)
		if perr != nil {
			return mr, perr
		}
		if mr.Status != gates.MutationPass && mr.Status != gates.MutationNoEligibleMutants {
			return mr, fmt.Errorf("%s: %s", mr.Status, mr.Reason)
		}
		return mr, nil
	}
	if err != nil {
		return gates.MutationResult{Status: gates.MutationParseError}, fmt.Errorf("gremlins failed: %w\n%s", err, string(res.Output))
	}
	return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
}

func (GoPlugin) IntegrationTest(ctx context.Context, sc StackContext) (GateStatus, error) {
	runs := sc.FlakeRuns
	if runs <= 0 {
		runs = 1
	}
	defaultCmd := fmt.Sprintf(`go test -race -count=%d -shuffle=on -tags=integration ./...`, runs)
	return runSimpleGate(ctx, sc, sc.Config.Commands.Integration, defaultCmd)
}

func (GoPlugin) ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.ArchFitness) != "" {
		return runSimpleGate(ctx, sc, sc.Config.Commands.ArchFitness, "")
	}
	if firstExistingFile(sc.ServiceDir, ".go-arch-lint.yml", ".go-arch-lint.yaml") == "" {
		return GateStatus{Status: "SKIPPED", Output: "no arch rules configured"}, nil
	}
	return runSimpleGate(ctx, sc, "", `go-arch-lint check`)
}
