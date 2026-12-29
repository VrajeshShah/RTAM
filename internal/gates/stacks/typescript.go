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

// TypeScriptPlugin implements StackPlugin for TypeScript and JavaScript repositories
// across Node.js (npm, pnpm, yarn) and Bun runtimes.
type TypeScriptPlugin struct{}

type jsPackageManager struct {
	name string // bun | pnpm | yarn | npm
	exec string // bunx | pnpm exec | yarn | npx
	run  string // bun run | pnpm run | yarn | npm run
}

func detectJSPackageManager(dir string) jsPackageManager {
	switch {
	case firstExistingFile(dir, "bun.lock", "bun.lockb", "bunfig.toml") != "":
		return jsPackageManager{name: "bun", exec: "bunx", run: "bun run"}
	case firstExistingFile(dir, "pnpm-lock.yaml") != "":
		return jsPackageManager{name: "pnpm", exec: "pnpm exec", run: "pnpm run"}
	case firstExistingFile(dir, "yarn.lock") != "":
		return jsPackageManager{name: "yarn", exec: "yarn", run: "yarn"}
	default:
		return jsPackageManager{name: "npm", exec: "npx", run: "npm run"}
	}
}

func (TypeScriptPlugin) Name() string { return "typescript" }

func (TypeScriptPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.Lint) != "" {
		return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, "")
	}
	pm := detectJSPackageManager(sc.ServiceDir)
	if firstExistingFile(sc.ServiceDir, "biome.json", "biome.jsonc") != "" {
		return runSimpleGate(ctx, sc, "", pm.exec+` biome check .`)
	}
	if firstExistingFile(sc.ServiceDir, "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml") != "" {
		return runSimpleGate(ctx, sc, "", pm.exec+` eslint .`)
	}
	return GateStatus{Status: "SKIPPED", Output: "no eslint/biome config found"}, nil
}

func (TypeScriptPlugin) StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.StaticAnalyze) != "" {
		return runSimpleGate(ctx, sc, sc.Config.Commands.StaticAnalyze, "")
	}
	pm := detectJSPackageManager(sc.ServiceDir)
	var parts []string
	if firstExistingFile(sc.ServiceDir, "tsconfig.json") != "" {
		parts = append(parts, pm.exec+` tsc --noEmit`)
	}
	if firstExistingFile(sc.ServiceDir, "svelte.config.js", "svelte.config.mjs", "svelte.config.ts") != "" {
		parts = append(parts, pm.exec+` svelte-check --tsconfig ./tsconfig.json`)
	}
	if len(parts) == 0 {
		return GateStatus{Status: "SKIPPED", Output: "no tsconfig.json or svelte.config found"}, nil
	}
	return runSimpleGate(ctx, sc, "", strings.Join(parts, " && "))
}

func (TypeScriptPlugin) NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.NativeSCA) != "" {
		return runSimpleGate(ctx, sc, sc.Config.Commands.NativeSCA, "")
	}
	pm := detectJSPackageManager(sc.ServiceDir)
	switch pm.name {
	case "bun":
		return runSimpleGate(ctx, sc, "", `bun audit --audit-level=high`)
	case "pnpm":
		return runSimpleGate(ctx, sc, "", `pnpm audit --audit-level=high`)
	case "yarn":
		return runSimpleGate(ctx, sc, "", `yarn npm audit --severity high`)
	default:
		return runSimpleGate(ctx, sc, "", `npm audit --audit-level=high`)
	}
}

func (TypeScriptPlugin) UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error) {
	unitReport := filepath.Join(sc.ReportsDir, "ts-junit.xml")
	covReport := filepath.Join(sc.ReportsDir, "cobertura-coverage.xml")

	cmd := strings.TrimSpace(sc.Config.Commands.Unit)
	if cmd == "" {
		cmd = defaultTSUnitCmd(sc.ServiceDir, sc.ReportsDir, unitReport)
	}
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, 0, cmd)
	out := UnitOutcome{RawOutput: string(res.Output)}

	unitReport = resolveReportPath(sc, sc.Config.Commands.UnitReportPath, unitReport)
	covReport = resolveReportPath(sc, sc.Config.Commands.CoverageReportPath, covReport)

	fmtName := sc.Config.Commands.UnitReportFormat
	if fmtName == "" {
		fmtName = "junit"
	}
	if xmlData, rerr := os.ReadFile(unitReport); rerr == nil && len(xmlData) > 0 {
		if cnt, perr := gates.ParseUnitTestCount(fmtName, xmlData); perr == nil {
			out.ExecutedTests = cnt
		}
	}
	if covMap, ok := loadTSCoverage(sc, covReport); ok {
		out.Coverage = covMap
		out.HasCoverage = true
	}
	if err != nil {
		return out, fmt.Errorf("typescript/javascript unit tests failed: %w\n%s", err, string(res.Output))
	}
	return out, nil
}

func loadTSCoverage(sc StackContext, covReport string) (map[string]*gates.FileCoverage, bool) {
	candidates := []string{covReport}
	if strings.TrimSpace(sc.Config.Commands.CoverageReportPath) == "" {
		covDir := filepath.Join(sc.ReportsDir, "coverage")
		candidates = []string{
			filepath.Join(covDir, "cobertura-coverage.xml"),
			filepath.Join(covDir, "lcov.info"),
			covReport,
			filepath.Join(sc.ReportsDir, "lcov.info"),
		}
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil || len(data) == 0 {
			continue
		}
		if isLCOVReport(p, data) {
			if covMap, perr := gates.ParseLCOV(data); perr == nil && len(covMap) > 0 {
				return covMap, true
			}
			continue
		}
		if covMap, perr := gates.ParseCoberturaXML(data); perr == nil {
			return covMap, true
		}
	}
	return nil, false
}

func isLCOVReport(path string, data []byte) bool {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".info") || strings.HasSuffix(lower, ".lcov") {
		return true
	}
	head := string(data)
	return strings.HasPrefix(head, "TN:") || strings.HasPrefix(head, "SF:")
}

func defaultTSUnitCmd(serviceDir, reportsDir, unitReport string) string {
	pm := detectJSPackageManager(serviceDir)
	covDir := filepath.Join(reportsDir, "coverage")
	if firstExistingFile(serviceDir, "jest.config.js", "jest.config.ts", "jest.config.mjs", "jest.config.cjs", "jest.config.json") != "" {
		// Emit JUnit XML when jest-junit is available so BaselineUnitTests/test-count floor works out of the box.
		if packageJSONContains(serviceDir, `"jest-junit"`) {
			return fmt.Sprintf(`JEST_JUNIT_OUTPUT_FILE="%s" %s jest --reporters=default --reporters=jest-junit --coverage --coverageReporters=cobertura --coverageDirectory="%s"`, unitReport, pm.exec, covDir)
		}
		return fmt.Sprintf(`%s jest --coverage --coverageReporters=cobertura --coverageDirectory="%s" && echo "RTAM_HINT: install jest-junit (or set commands.unit) to emit %s for test-count floor enforcement" >&2`, pm.exec, covDir, unitReport)
	}
	if pm.name == "bun" && !packageJSONContains(serviceDir, `"vitest"`) {
		return fmt.Sprintf(`bun test --reporter=junit --reporter-outfile="%s" --coverage --coverage-reporter=lcov --coverage-dir="%s"`, unitReport, covDir)
	}
	return fmt.Sprintf(`%s vitest run --reporter=junit --outputFile="%s" --coverage --coverage.reporter=cobertura --coverage.reportsDirectory="%s" --coverage.clean=false`, pm.exec, unitReport, covDir)
}

func (TypeScriptPlugin) DiffMutate(ctx context.Context, sc StackContext) (gates.MutationResult, error) {
	if !hasChangedExtension(sc, tsSourceExtensions...) {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	if strings.TrimSpace(sc.Config.Commands.Mutate) == "" &&
		firstExistingFile(sc.ServiceDir, "stryker.config.json", "stryker.config.mjs", "stryker.config.cjs", "stryker.config.js", "stryker.conf.json", "stryker.conf.mjs", "stryker.conf.js") == "" {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	pm := detectJSPackageManager(sc.ServiceDir)
	mutReport := filepath.Join(sc.ReportsDir, "mutation-report.json")
	defaultCmd := fmt.Sprintf(`%s stryker run --reporters json --jsonReporter.fileName "%s"`, pm.exec, mutReport)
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
	pm := detectJSPackageManager(sc.ServiceDir)
	return runRepeatedIntegration(ctx, sc, pm.run+` test:integration`)
}

func (TypeScriptPlugin) ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.ArchFitness) == "" {
		return GateStatus{Status: "SKIPPED", Output: "no arch rules configured"}, nil
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.ArchFitness, "")
}

func packageJSONHasScript(dir, scriptName string) bool {
	return packageJSONContains(dir, `"`+scriptName+`":`)
}

func packageJSONContains(dir, needle string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return false
	}
	return strings.Contains(string(raw), needle)
}
