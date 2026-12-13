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

const defaultPythonIgnoreDecorators = "@app.*,@router.*,@*.route,@field_validator,@model_validator,@validator,@pytest.fixture,@shared_task,@click.*"

// PythonPlugin implements StackPlugin for Python repositories.
type PythonPlugin struct{}

func (PythonPlugin) Name() string { return "python" }

func (PythonPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	changedPy := changedFilesWithExt(sc, ".py")
	vulturePart := ""
	if len(changedPy) > 0 {
		quoted := make([]string, 0, len(changedPy))
		for _, f := range changedPy {
			quoted = append(quoted, fmt.Sprintf("%q", f))
		}
		vultureCmd := fmt.Sprintf(`vulture %s --min-confidence 80 --ignore-decorators "%s"`, strings.Join(quoted, " "), defaultPythonIgnoreDecorators)
		if wl := strings.TrimSpace(sc.Config.Quality.DeadCode.WhitelistPath); wl != "" {
			vultureCmd += fmt.Sprintf(` "%s"`, wl)
		}
		vulturePart = " && " + vultureCmd
	}
	defaultCmd := fmt.Sprintf(`ruff check --select E,F,W,F401,F841,RUF100 . && ruff format --check .%s`, vulturePart)
	return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, defaultCmd)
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
	cmd := strings.TrimSpace(sc.Config.Commands.Mutate)
	if cmd == "" {
		v2Args := ""
		if len(changedPy) > 0 {
			v2Args = fmt.Sprintf(`--paths-to-mutate=%q `, strings.Join(changedPy, ","))
		}
		// Supports both mutmut v3 (no --paths-to-mutate; --all true) and v2, failing closed if crash yields empty output.
		cmd = fmt.Sprintf(
			`rm -rf .mutmut-cache "%s" && rc=0; if mutmut run --help 2>&1 | grep -q -- --paths-to-mutate; then mutmut run %s|| rc=$?; mutmut results > "%s" || true; else mutmut run || rc=$?; mutmut results --all true > "%s" || true; fi; if [ ! -s "%s" ] && [ "$rc" -ne 0 ]; then exit "$rc"; fi; if [ ! -s "%s" ]; then exit 1; fi`,
			mutReport, v2Args, mutReport, mutReport, mutReport, mutReport,
		)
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
		mr, perr := gates.ParseMutmutJSON(raw, sc.Config.Mutation)
		if perr != nil {
			return mr, perr
		}
		if mr.Status != gates.MutationPass && mr.Status != gates.MutationNoEligibleMutants {
			return mr, fmt.Errorf("%s: %s", mr.Status, mr.Reason)
		}
		return mr, nil
	}
	if err != nil {
		return gates.MutationResult{Status: gates.MutationParseError}, fmt.Errorf("mutmut failed: %w\n%s", err, string(res.Output))
	}
	return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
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
