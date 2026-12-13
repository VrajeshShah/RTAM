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

// JavaPlugin implements StackPlugin for Maven and Gradle Java repositories.
type JavaPlugin struct{}

func (JavaPlugin) Name() string { return "java" }

func (JavaPlugin) Lint(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `./mvnw -q spotless:check checkstyle:check pmd:check`
	if isGradleRepo(sc.ServiceDir) {
		defaultCmd = `./gradlew spotlessCheck checkstyleMain pmdMain`
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.Lint, defaultCmd)
}

func (JavaPlugin) StaticAnalyze(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `./mvnw -q spotbugs:check`
	if isGradleRepo(sc.ServiceDir) {
		defaultCmd = `./gradlew spotbugsMain`
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.StaticAnalyze, defaultCmd)
}

func (JavaPlugin) NativeSCA(ctx context.Context, sc StackContext) (GateStatus, error) {
	defaultCmd := `./mvnw -q dependency-check:check`
	if isGradleRepo(sc.ServiceDir) {
		defaultCmd = `./gradlew dependencyCheckAnalyze`
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.NativeSCA, defaultCmd)
}

func (JavaPlugin) UnitAndPropertyTest(ctx context.Context, sc StackContext) (UnitOutcome, error) {
	gradle := isGradleRepo(sc.ServiceDir)
	defaultCmd := `./mvnw -q test jacoco:report`
	if gradle {
		defaultCmd = `./gradlew test jacocoTestReport`
	}
	cmd := strings.TrimSpace(sc.Config.Commands.Unit)
	if cmd == "" {
		cmd = defaultCmd
	}
	res, err := execOrDefault(sc).Run(ctx, sc.ServiceDir, sc.ReportsDir, sc.BaseSHA, 0, cmd)
	out := UnitOutcome{RawOutput: string(res.Output)}
	out.ExecutedTests = collectJavaTestCount(sc, gradle)
	out.Coverage, out.HasCoverage = loadJavaCoverage(sc, gradle)
	if err != nil {
		return out, fmt.Errorf("java unit tests failed: %w\n%s", err, string(res.Output))
	}
	return out, nil
}

func collectJavaTestCount(sc StackContext, gradle bool) int {
	var junitPaths []string
	var globErr error
	if sc.Config.Commands.UnitReportPath != "" {
		junitPaths = []string{resolveReportPath(sc, sc.Config.Commands.UnitReportPath, "")}
	} else if gradle {
		junitPaths, globErr = filepath.Glob(filepath.Join(sc.ServiceDir, "build", "test-results", "test", "TEST-*.xml"))
	} else {
		junitPaths, globErr = filepath.Glob(filepath.Join(sc.ServiceDir, "target", "surefire-reports", "TEST-*.xml"))
	}
	if globErr != nil {
		return 0
	}
	total := 0
	for _, jp := range junitPaths {
		if data, rerr := os.ReadFile(jp); rerr == nil {
			if cnt, perr := gates.ParseUnitTestCount("junit", data); perr == nil {
				total += cnt
			}
		}
	}
	return total
}

func loadJavaCoverage(sc StackContext, gradle bool) (map[string]*gates.FileCoverage, bool) {
	covPath := ""
	if sc.Config.Commands.CoverageReportPath != "" {
		covPath = resolveReportPath(sc, sc.Config.Commands.CoverageReportPath, "")
	}
	if covPath == "" {
		if gradle {
			covPath = firstExistingFile(sc.ServiceDir, "build/reports/jacoco/test/jacocoTestReport.xml")
		} else {
			covPath = firstExistingFile(sc.ServiceDir, "target/site/jacoco/jacoco.xml")
		}
	}
	if covPath == "" {
		return nil, false
	}
	covBytes, cerr := os.ReadFile(covPath)
	if cerr != nil || len(covBytes) == 0 {
		return nil, false
	}
	covMap, perr := gates.ParseJaCoCoXML(covBytes)
	if perr != nil {
		return nil, false
	}
	return covMap, true
}

func (JavaPlugin) DiffMutate(ctx context.Context, sc StackContext) (gates.MutationResult, error) {
	if !hasChangedExtension(sc, ".java") {
		return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
	}
	gradle := isGradleRepo(sc.ServiceDir)
	defaultCmd := `./mvnw -q org.pitest:pitest-maven:scmMutationCoverage -DwithHistory=true -DexcludedGroups=integration -DoutputFormats=XML`
	mutReport := filepath.Join(sc.ServiceDir, "target", "pit-reports", "mutations.xml")
	if gradle {
		defaultCmd = `./gradlew pitest`
		mutReport = filepath.Join(sc.ServiceDir, "build", "reports", "pitest", "mutations.xml")
	}
	cmd := strings.TrimSpace(sc.Config.Commands.Mutate)
	if cmd == "" {
		cmd = defaultCmd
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
		mr, perr := gates.ParsePITestXML(raw, sc.Config.Mutation)
		if perr != nil {
			return mr, perr
		}
		if mr.Status != gates.MutationPass && mr.Status != gates.MutationNoEligibleMutants {
			return mr, fmt.Errorf("%s: %s", mr.Status, mr.Reason)
		}
		return mr, nil
	}
	if err != nil {
		return gates.MutationResult{Status: gates.MutationParseError}, fmt.Errorf("pitest failed: %w\n%s", err, string(res.Output))
	}
	return gates.EvaluateMutationThresholds(gates.MutationResult{}, sc.Config.Mutation), nil
}

func (JavaPlugin) IntegrationTest(ctx context.Context, sc StackContext) (GateStatus, error) {
	runs := sc.FlakeRuns
	if runs <= 0 {
		runs = 1
	}
	defaultCmd := `./mvnw -q verify -DskipUnitTests`
	if isGradleRepo(sc.ServiceDir) {
		defaultCmd = `./gradlew integrationTest`
	}
	cmd := strings.TrimSpace(sc.Config.Commands.Integration)
	if cmd == "" {
		cmd = defaultCmd
	}
	for i := 0; i < runs; i++ {
		st, err := runSimpleGate(ctx, sc, cmd, cmd)
		if err != nil {
			return st, fmt.Errorf("integration flake run %d/%d failed: %w", i+1, runs, err)
		}
	}
	return GateStatus{Status: "PASS"}, nil
}

func (JavaPlugin) ArchFitness(ctx context.Context, sc StackContext) (GateStatus, error) {
	// ArchUnit normally runs inside unit/integration suites; opt-in only when commands.arch_fitness is set.
	if strings.TrimSpace(sc.Config.Commands.ArchFitness) == "" {
		return GateStatus{Status: "SKIPPED", Output: "no arch rules configured"}, nil
	}
	return runSimpleGate(ctx, sc, sc.Config.Commands.ArchFitness, "")
}

func isGradleRepo(dir string) bool {
	return firstExistingFile(dir, "build.gradle", "build.gradle.kts") != ""
}
