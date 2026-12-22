package config

import (
	"fmt"
	"strings"
)

// DetectPolicyDowngrades compares a base and head RepoConfig and returns human-readable
// violations for any weakening of exposed surfaces, DAST wiring, or quality/mutation thresholds.
func DetectPolicyDowngrades(baseCfg, headCfg *RepoConfig) []string {
	if baseCfg == nil || headCfg == nil {
		return nil
	}
	var issues []string
	issues = appendSurfaceDowngrades(issues, baseCfg.Service.ExposedSurfaces, headCfg.Service.ExposedSurfaces)
	issues = appendDASTDowngrades(issues, baseCfg.DAST, headCfg.DAST)
	issues = appendQualityDowngrades(issues, baseCfg.Quality, headCfg.Quality)
	if headCfg.Mutation.MinEfficacyPercent < baseCfg.Mutation.MinEfficacyPercent {
		issues = append(issues, fmt.Sprintf("mutation.min_efficacy_percent lowered (%.1f -> %.1f)", baseCfg.Mutation.MinEfficacyPercent, headCfg.Mutation.MinEfficacyPercent))
	}
	if headCfg.Mutation.MinMutantCoveragePercent < baseCfg.Mutation.MinMutantCoveragePercent {
		issues = append(issues, fmt.Sprintf("mutation.min_mutant_coverage_percent lowered (%.1f -> %.1f)", baseCfg.Mutation.MinMutantCoveragePercent, headCfg.Mutation.MinMutantCoveragePercent))
	}
	return issues
}

func appendSurfaceDowngrades(issues, baseSurfaces, headSurfaces []string) []string {
	headSet := map[string]bool{}
	for _, s := range headSurfaces {
		headSet[strings.ToLower(strings.TrimSpace(s))] = true
	}
	for _, s := range baseSurfaces {
		norm := strings.ToLower(strings.TrimSpace(s))
		if (norm == "http" || norm == "grpc") && !headSet[norm] {
			issues = append(issues, fmt.Sprintf("service.exposed_surfaces removed %q", norm))
		}
	}
	return issues
}

func appendDASTDowngrades(issues []string, baseDAST, headDAST DASTConfig) []string {
	if strings.TrimSpace(baseDAST.HealthURL) != "" && strings.TrimSpace(headDAST.HealthURL) == "" {
		issues = append(issues, "dast.health_url cleared")
	}
	if strings.TrimSpace(baseDAST.ComposeFile) != "" && strings.TrimSpace(headDAST.ComposeFile) == "" && strings.TrimSpace(headDAST.Dockerfile) == "" {
		issues = append(issues, "dast.compose_file cleared without dast.dockerfile replacement")
	}
	if strings.TrimSpace(baseDAST.Dockerfile) != "" && strings.TrimSpace(headDAST.Dockerfile) == "" && strings.TrimSpace(headDAST.ComposeFile) == "" {
		issues = append(issues, "dast.dockerfile cleared without dast.compose_file replacement")
	}
	return issues
}

func appendQualityDowngrades(issues []string, baseQ, headQ QualityConfig) []string {
	issues = appendBoolDisable(issues, "quality.diff_coverage.enabled", baseQ.DiffCoverage.Enabled, headQ.DiffCoverage.Enabled)
	issues = appendBoolDisable(issues, "quality.duplication.enabled", baseQ.Duplication.Enabled, headQ.Duplication.Enabled)
	issues = appendBoolDisable(issues, "quality.complexity.enabled", baseQ.Complexity.Enabled, headQ.Complexity.Enabled)
	issues = appendBoolDisable(issues, "quality.dead_code.enabled", baseQ.DeadCode.Enabled, headQ.DeadCode.Enabled)

	if headQ.DiffCoverage.MinLinePercent < baseQ.DiffCoverage.MinLinePercent {
		issues = append(issues, fmt.Sprintf("quality.diff_coverage.min_line_percent lowered (%.1f -> %.1f)", baseQ.DiffCoverage.MinLinePercent, headQ.DiffCoverage.MinLinePercent))
	}
	if baseQ.Duplication.MaxCloneLines > 0 && headQ.Duplication.MaxCloneLines > baseQ.Duplication.MaxCloneLines {
		issues = append(issues, fmt.Sprintf("quality.duplication.max_clone_lines raised (%d -> %d)", baseQ.Duplication.MaxCloneLines, headQ.Duplication.MaxCloneLines))
	}
	if headQ.Duplication.MaxDiffPercent > baseQ.Duplication.MaxDiffPercent {
		issues = append(issues, fmt.Sprintf("quality.duplication.max_diff_percent raised (%.1f -> %.1f)", baseQ.Duplication.MaxDiffPercent, headQ.Duplication.MaxDiffPercent))
	}
	if baseQ.Complexity.MaxCCN > 0 && headQ.Complexity.MaxCCN > baseQ.Complexity.MaxCCN {
		issues = append(issues, fmt.Sprintf("quality.complexity.max_ccn raised (%d -> %d)", baseQ.Complexity.MaxCCN, headQ.Complexity.MaxCCN))
	}
	if baseQ.Complexity.MaxNestingDepth > 0 && headQ.Complexity.MaxNestingDepth > baseQ.Complexity.MaxNestingDepth {
		issues = append(issues, fmt.Sprintf("quality.complexity.max_nesting_depth raised (%d -> %d)", baseQ.Complexity.MaxNestingDepth, headQ.Complexity.MaxNestingDepth))
	}
	if baseQ.Complexity.MaxFunctionNLOC > 0 && headQ.Complexity.MaxFunctionNLOC > baseQ.Complexity.MaxFunctionNLOC {
		issues = append(issues, fmt.Sprintf("quality.complexity.max_function_nloc raised (%d -> %d)", baseQ.Complexity.MaxFunctionNLOC, headQ.Complexity.MaxFunctionNLOC))
	}
	if baseQ.Complexity.MaxParameters > 0 && headQ.Complexity.MaxParameters > baseQ.Complexity.MaxParameters {
		issues = append(issues, fmt.Sprintf("quality.complexity.max_parameters raised (%d -> %d)", baseQ.Complexity.MaxParameters, headQ.Complexity.MaxParameters))
	}
	return issues
}

func appendBoolDisable(issues []string, name string, baseVal, headVal *bool) []string {
	wasEnabled := baseVal == nil || *baseVal
	isDisabled := headVal != nil && !*headVal
	if wasEnabled && isDisabled {
		issues = append(issues, name+" disabled")
	}
	return issues
}
