package stacks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rtam-dev/rtam/internal/gates"
)

const defaultPythonIgnoreDecorators = "@app.*,@router.*,@*.route,@field_validator,@model_validator,@validator,@pytest.fixture,@shared_task,@click.*"

// PythonPlugin implements StackPlugin for Python repositories.
type PythonPlugin struct{}

func (PythonPlugin) Name() string { return "python" }

func (PythonPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	changedPy := changedFilesWithExt(sc, ".py")
	deadEnabled := sc.Config.Quality.DeadCode.Enabled == nil || *sc.Config.Quality.DeadCode.Enabled
	vulturePart := ""
	if deadEnabled && len(changedPy) > 0 {
		quoted := make([]string, 0, len(changedPy))
		for _, f := range changedPy {
			quoted = append(quoted, shellSingleQuote(f))
		}
		vultureCmd := fmt.Sprintf(`vulture %s --min-confidence 80 --ignore-decorators %s`, strings.Join(quoted, " "), shellSingleQuote(defaultPythonIgnoreDecorators))
		if wl := strings.TrimSpace(sc.Config.Quality.DeadCode.WhitelistPath); wl != "" {
			vultureCmd += " " + shellSingleQuote(wl)
		}
		vulturePart = " && " + vultureCmd
	}
	defaultCmd := fmt.Sprintf(`ruff check --select E,F,W,F401,F841,RUF100 . && ruff format --check .%s`, vulturePart)
	return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, defaultCmd)
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func (PythonPlugin) StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `mypy --strict .`
	if firstExistingFile(sc.ServiceDir, "pyrightconfig.json") != "" {
		defaultCmd = `pyright`
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.StaticAnalyze, defaultCmd)
}

func (PythonPlugin) NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error) {
	return runSimpleGate(ctx, sc, sc.Config.Commands.NativeSCA, `pip-audit`)
}

func (PythonPlugin) UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error) {
	unitReport := filepath.Join(sc.ReportsDir, "junit.xml")
	covReport := filepath.Join(sc.ReportsDir, "coverage.xml")

	cmd := strings.TrimSpace(sc.Config.Commands.Unit)
	if cmd == "" {
		cmd = fmt.Sprintf(`pytest --junitxml="%s" --cov --cov-report=xml:"%s"`, unitReport, covReport)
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
	if covBytes, cerr := os.ReadFile(covReport); cerr == nil && len(covBytes) > 0 {
		if covMap, perr := gates.ParseCoberturaXML(covBytes); perr == nil {
			out.Coverage = covMap
			out.HasCoverage = true
		}
	}
	if err != nil {
		return out, fmt.Errorf("pytest unit tests failed: %w\n%s", err, string(res.Output))
	}
	return out, nil
}

func (PythonPlugin) DiffMutate(ctx context.Context, sc StackContext) (gates.MutationResult, error) {
	if !hasChangedExtension(sc, ".py") {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	changedPy := changedFilesWithExt(sc, ".py")
	mutReport := filepath.Join(sc.ReportsDir, "mutmut.json")
	v2Args := ""
	if len(changedPy) > 0 {
		v2Args = fmt.Sprintf(`--paths-to-mutate='%s' `, strings.ReplaceAll(strings.Join(changedPy, ","), `'`, `'\''`))
	}
	// Supports mutmut v2 (--paths-to-mutate diff-scoped) cleanly; for v3, skip automatic whole-repo
	// in-place mutation unless commands.mutate is explicitly configured.
	defaultCmd := fmt.Sprintf(
		`rm -rf .mutmut-cache "%s" && rc=0; if mutmut run --help 2>&1 | grep -q -- --paths-to-mutate; then mutmut run %s|| rc=$?; mutmut results > "%s" || true; else echo "RTAM_HINT: mutmut v3 lacks --paths-to-mutate; set commands.mutate explicitly to avoid whole-repo in-place mutation" >&2; echo "{}" > "%s"; fi; if [ ! -s "%s" ] && [ "$rc" -ne 0 ]; then exit "$rc"; fi; if [ ! -s "%s" ]; then exit 1; fi`,
		mutReport, v2Args, mutReport, mutReport, mutReport, mutReport,
	)
	return runDiffMutate(ctx, sc, diffMutateSpec{
		ToolName: "mutmut", DefaultCmd: defaultCmd,
		FindReport: func() string { return mutReport }, Parse: gates.ParseMutmutJSON,
	})
}

func (PythonPlugin) IntegrationTest(ctx context.Context, sc StackContext) (GateStatus, error) {
	runs := sc.FlakeRuns
	if runs <= 0 {
		runs = 1
	}
	defaultCmd := fmt.Sprintf(`pytest -m integration --count=%d --random-order`, runs)
	return runSimpleGate(ctx, sc, sc.Config.Commands.Integration, defaultCmd)
}

func (PythonPlugin) ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error) {
	if strings.TrimSpace(sc.Config.Commands.ArchFitness) != "" {
		return runSimpleGate(ctx, sc, sc.Config.Commands.ArchFitness, "")
	}
	hasCfg := firstExistingFile(sc.ServiceDir, ".importlinter") != ""
	if !hasCfg {
		if raw, err := os.ReadFile(filepath.Join(sc.ServiceDir, "pyproject.toml")); err == nil {
			hasCfg = strings.Contains(string(raw), "[tool.importlinter]")
		}
	}
	if !hasCfg {
		return GateStatus{Status: "SKIPPED", Output: "no arch rules configured"}, nil
	}
	return runSimpleGate(ctx, sc, "", `lint-imports`)
}
