package stacks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/gates"
)

var tsSourceExtensions = []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".svelte"}

// TypeScriptPlugin implements StackPlugin for TypeScript and JavaScript repositories.
type TypeScriptPlugin struct{}

func (TypeScriptPlugin) Name() string { return "typescript" }

func (TypeScriptPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.Lint) != "" {
		return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, "")
	}
	if firstExistingFile(sc.ServiceDir, "biome.json", "biome.jsonc") != "" {
		return runSimpleGate(ctx, sc, "", `npx biome check .`)
	}
	if firstExistingFile(sc.ServiceDir, "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml") != "" {
		return runSimpleGate(ctx, sc, "", `npx eslint .`)
	}
	return GateStatus{Status: "SKIPPED", Output: "no eslint/biome config found"}, nil
}

func (TypeScriptPlugin) StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.StaticAnalyze) != "" {
		return runSimpleGate(ctx, sc, sc.Config.Commands.StaticAnalyze, "")
	}
	var parts []string
	if firstExistingFile(sc.ServiceDir, "tsconfig.json") != "" {
		parts = append(parts, `npx tsc --noEmit`)
	}
	if firstExistingFile(sc.ServiceDir, "svelte.config.js", "svelte.config.mjs", "svelte.config.ts") != "" {
		parts = append(parts, `npx svelte-check --tsconfig ./tsconfig.json`)
	}
	if len(parts) == 0 {
		return GateStatus{Status: "SKIPPED", Output: "no tsconfig.json or svelte.config found"}, nil
	}
	return runSimpleGate(ctx, sc, "", strings.Join(parts, " && "))
}

func (TypeScriptPlugin) NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runSimpleGate(ctx, sc, sc.Config.Commands.NativeSCA, `npm audit --audit-level=high`)
}

func (TypeScriptPlugin) UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error) {
	unitReport := filepath.Join(sc.ReportsDir, "ts-junit.xml")
	covReport := filepath.Join(sc.ReportsDir, "cobertura-coverage.xml")

	cmd := strings.TrimSpace(sc.Config.Commands.Unit)
	if cmd == "" {
		cmd = fmt.Sprintf(`npx vitest run --reporter=junit --outputFile="%s" --coverage --coverage.reporter=cobertura --coverage.reportsDirectory="%s"`, unitReport, sc.ReportsDir)
	}
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, 0, cmd)
	out := UnitOutcome{RawOutput: string(res.Output)}

	unitReport = resolveReportPath(sc, sc.Config.Commands.UnitReportPath, unitReport)
	covReport = resolveReportPath(sc, sc.Config.Commands.CoverageReportPath, covReport)

	if xmlData, rerr := os.ReadFile(unitReport); rerr == nil && len(xmlData) > 0 {
		if cnt, perr := gates.ParseUnitTestCount("junit", xmlData); perr == nil {
			out.ExecutedTests = cnt
		}
	}
	if covBytes, cerr := os.ReadFile(covReport); cerr == nil && len(covBytes) > 0 {
		if covMap, perr := gates.ParseCoberturaXML(covBytes); perr == nil {
			out.Coverage = covMap
			out.HasCoverage = true
		}
	}
	if err != nil {
		return out, fmt.Errorf("typescript unit tests failed: %w\n%s", err, string(res.Output))
	}
	return out, nil
}

func (TypeScriptPlugin) DiffMutate(ctx context.Context, sc StackContext) (gates.MutationResult, error) {
	if !hasChangedExtension(sc, tsSourceExtensions...) {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	if strings.TrimSpace(sc.Config.Commands.Mutate) == "" &&
		firstExistingFile(sc.ServiceDir, "stryker.config.json", "stryker.config.mjs", "stryker.config.cjs", "stryker.config.js", "stryker.conf.json", "stryker.conf.mjs", "stryker.conf.js") == "" {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	mutReport := filepath.Join(sc.ReportsDir, "mutation-report.json")
	defaultCmd := fmt.Sprintf(`npx stryker run --reporters json --jsonReporter.fileName "%s"`, mutReport)
	findReport := func() string {
		if p := firstExistingFile(sc.ReportsDir, "mutation-report.json", "reports/mutation/mutation.json", "reports/mutation-report.json"); p != "" {
			return p
		}
		return ""
	}
	return runDiffMutate(ctx, sc, diffMutateSpec{
		ToolName: "stryker", DefaultCmd: defaultCmd,
		FindReport: findReport, Parse: gates.ParseStrykerJSON,
	})
}

func (TypeScriptPlugin) IntegrationTest(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.Integration) != "" {
		return runRepeatedIntegration(ctx, sc, sc.Config.Commands.Integration)
	}
	if !packageJSONHasScript(sc.ServiceDir, "test:integration") {
		return GateStatus{Status: "SKIPPED", Output: "no test:integration script configured"}, nil
	}
	return runRepeatedIntegration(ctx, sc, `npm run test:integration`)
}

func (TypeScriptPlugin) ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.ArchFitness) == "" {
		return GateStatus{Status: "SKIPPED", Output: "no arch rules configured"}, nil
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.ArchFitness, "")
}

func packageJSONHasScript(dir, scriptName string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return false
	}
	return strings.Contains(string(raw), `"`+scriptName+`":`)
}
