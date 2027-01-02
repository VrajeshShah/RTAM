package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rtam-dev/rtam/internal/classifier"
	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

type laneOverrideKey struct{}

// LaneOverrides carries caller-requested local lane skips/escalations and rationale through context.
// SkipLanes are ignored unconditionally when Engine.CIMode is true.
type LaneOverrides struct {
	SkipLanes    []string
	RequireLanes []string
	Reason       string
}

// WithLaneOverrides attaches local --skip-lane overrides to ctx.
func WithLaneOverrides(ctx context.Context, skipLanes []string, reason string) context.Context {
	cur := LaneOverridesFromContext(ctx)
	cur.SkipLanes = skipLanes
	cur.Reason = strings.TrimSpace(reason)
	return context.WithValue(ctx, laneOverrideKey{}, cur)
}

// WithRequireLanes attaches role-driven --require-lane escalations (e.g., perf, security_audit) to ctx.
func WithRequireLanes(ctx context.Context, requireLanes []string) context.Context {
	cur := LaneOverridesFromContext(ctx)
	cur.RequireLanes = requireLanes
	return context.WithValue(ctx, laneOverrideKey{}, cur)
}

// LaneOverridesFromContext retrieves local lane overrides/escalations from ctx.
func LaneOverridesFromContext(ctx context.Context) LaneOverrides {
	v, _ := ctx.Value(laneOverrideKey{}).(LaneOverrides)
	return v
}

// PlanRequest captures deterministic diff signals, blast-radius callers, role suggestions, and local overrides.
type PlanRequest struct {
	ServiceRelDir      string
	Stack              string
	Config             *config.RepoConfig
	Entries            []state.ChangedEntry
	Records            []state.FileRecord
	BlastRadiusCallers []string
	ArchitectLanes     []string
	RequireLanes       []string
	Tier               int
	CIMode             bool
	SkipLanes          []string
	SkipReason         string
}

// ExecutionPlan tells both the RTAM engine and AI harnesses which lanes run, why, and which skip.
type ExecutionPlan struct {
	ActiveLanes   []string          `json:"active_lanes"`
	LaneReasons   map[string]string `json:"lane_reasons,omitempty"`
	SkippedLanes  map[string]string `json:"skipped_lanes,omitempty"`
	TrustBoundary bool              `json:"trust_boundary"`
}

// HasActiveLane reports whether lane is active in the computed plan.
func (p *ExecutionPlan) HasActiveLane(lane string) bool {
	if p == nil {
		return true
	}
	target := normalizeLaneName(lane)
	for _, l := range p.ActiveLanes {
		if l == target {
			return true
		}
	}
	return false
}

var hardSafetyLanes = map[string]bool{
	"anti_cheat":          true,
	"policy_tamper":       true,
	"skill_guardrails":    true,
	"gitleaks":            true,
	"manifest_invariance": true,
}

var stackExecutableExts = map[string]map[string]bool{
	"go":         {".go": true, ".s": true},
	"typescript": {".ts": true, ".tsx": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".svelte": true, ".vue": true},
	"python":     {".py": true, ".pyi": true},
	"dotnet":     {".cs": true, ".fs": true, ".vb": true, ".csproj": true, ".fsproj": true, ".props": true, ".targets": true},
	"java":       {".java": true, ".kt": true, ".kts": true, ".groovy": true},
}

var runtimeOrDepTokens = []string{
	"sql", "migration", "openapi", ".proto", "events/", "contract", "grpc", "graphql",
	"handler", "route", "controller", "server", "middleware", "db/", "infra", "docker",
	"api/", "cmd/", "qa_test", "integration", "go.mod", "go.sum", "package.json", "package-lock", "pnpm-lock",
	"yarn.lock", "bun.lock", "cargo.toml", "cargo.lock", "pyproject.toml", "poetry.lock",
	"uv.lock", "requirements", "constraints", "pom.xml", "build.gradle", "gemfile", "composer.json",
}

// BuildExecutionPlan computes proportional verification lanes using weighted union:
// diff axes + blast-radius caller chain + Architect recommended_lanes + Dev --require-lane,
// minus audited non-safety local --skip-lane choices (ignored in --ci).
func BuildExecutionPlan(req PlanRequest) (*ExecutionPlan, error) {
	ax := classifyPlanAxes(req)
	plan := &ExecutionPlan{
		ActiveLanes:   []string{"anti_cheat", "policy_tamper", "skill_guardrails", "gitleaks", "manifest_invariance"},
		LaneReasons:   map[string]string{},
		SkippedLanes:  map[string]string{},
		TrustBoundary: ax.trust,
	}
	assignLaneReason(plan, "stack_checks", ax.hasExec || ax.hasRuntime || req.CIMode, ax.execReason, "no_executable_stack_code_changed")
	assignLaneReason(plan, "runtime_checks", ax.hasRuntime || req.Tier >= 2 || req.CIMode, ax.runtimeReason, "no_runtime_api_db_or_dep_files_changed")
	assignLaneReason(plan, "mutation", req.Tier >= 2 || req.CIMode, "tier2_or_ci", "local_below_tier2")
	assignLaneReason(plan, "spec_audit", ax.hasExec || ax.hasRuntime || ax.hasSkill || req.Tier >= 2 || req.CIMode, "behavior_contract_or_prompt_changed", "no_behavior_contract_or_prompt_changed")
	assignLaneReason(plan, "security_audit", ax.trust || req.Tier >= 2 || req.CIMode, ax.trustReason, "no_trust_boundary_crossed")

	applyRoleEscalations(plan, req.ArchitectLanes, "architect_recommended")
	applyRoleEscalations(plan, req.RequireLanes, "dev_required")

	if !req.CIMode {
		if err := applySkipOverrides(plan, req.SkipLanes, req.SkipReason, plan.TrustBoundary, req.Tier); err != nil {
			return nil, err
		}
	}
	return finalizePlan(plan), nil
}

func finalizePlan(plan *ExecutionPlan) *ExecutionPlan {
	sort.Strings(plan.ActiveLanes)
	if len(plan.SkippedLanes) == 0 {
		plan.SkippedLanes = nil
	}
	if len(plan.LaneReasons) == 0 {
		plan.LaneReasons = nil
	}
	return plan
}

type planAxisResult struct {
	hasExec       bool
	execReason    string
	hasRuntime    bool
	runtimeReason string
	hasSkill      bool
	trust         bool
	trustReason   string
}

func classifyPlanAxes(req PlanRequest) planAxisResult {
	if len(req.Entries) == 0 {
		// Preserve baseline checks on empty diffs so test-count-floor checks never skip.
		return planAxisResult{
			hasExec: true, execReason: "empty_diff_floor_check",
			hasRuntime: true, runtimeReason: "empty_diff_baseline",
		}
	}
	paths := manifestEntryPaths(req.Entries)
	res := planAxisResult{hasSkill: classifier.HasSkillTemplateEntries(req.ServiceRelDir, req.Entries)}
	if hasSymlinkOrTypechange(req.Entries, req.Records) {
		return planAxisResult{
			hasExec: true, execReason: "symlink_or_typechange",
			hasRuntime: true, runtimeReason: "symlink_or_typechange",
			hasSkill: res.hasSkill,
			trust:    true, trustReason: "symlink_or_typechange",
		}
	}
	if HasSensitiveRoutingPaths(paths) {
		res.trust, res.trustReason = true, "direct_sensitive_path"
	} else if HasSensitiveRoutingPaths(req.BlastRadiusCallers) {
		res.trust, res.trustReason = true, "caller_chain_trust_boundary"
	}
	classifyExecAndRuntime(&res, req.ServiceRelDir, req.Stack, req.Config, paths, req.BlastRadiusCallers)
	return res
}

var knownLayerBLanes = map[string]bool{
	"stack_checks":   true,
	"runtime_checks": true,
	"mutation":       true,
	"perf":           true,
	"spec_audit":     true,
	"security_audit": true,
}

func classifyExecAndRuntime(res *planAxisResult, serviceRelDir, stack string, cfg *config.RepoConfig, paths, callers []string) {
	for _, p := range paths {
		rel := cleanPlanPath(p)
		if isExecutableStackFile(stack, rel) {
			res.hasExec, res.execReason = true, "executable_stack_code"
		}
		if isRuntimeOrDepPath(serviceRelDir, rel, cfg) {
			res.hasRuntime, res.runtimeReason = true, "direct_runtime_or_dep_path"
		}
	}
	if !res.hasRuntime {
		for _, c := range callers {
			if isRuntimeOrDepPath(serviceRelDir, cleanPlanPath(c), cfg) {
				res.hasRuntime, res.runtimeReason = true, "caller_chain_runtime"
				break
			}
		}
	}
}

func cleanPlanPath(p string) string {
	return strings.ToLower(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(p, "\\", "/"))))
}

func isExecutableStackFile(stack, rel string) bool {
	exts, ok := stackExecutableExts[strings.ToLower(strings.TrimSpace(stack))]
	if !ok {
		return true
	}
	return exts[strings.ToLower(filepath.Ext(rel))]
}

func isRuntimeOrDepPath(serviceRelDir, rel string, cfg *config.RepoConfig) bool {
	if containsAnyToken(rel, runtimeOrDepTokens) {
		return true
	}
	if cfg == nil {
		return false
	}
	svcRel := rel
	if stripped, ok := config.StripServiceRelDir(rel, strings.ToLower(serviceRelDir)); ok {
		svcRel = stripped
	}
	return matchesAnyLower(cfg.RiskTriggers.Lockfiles, svcRel) || matchesAnyLower(cfg.RiskTriggers.Tier2Paths, svcRel)
}

func matchesAnyLower(globs []string, rel string) bool {
	if len(globs) == 0 {
		return false
	}
	lowGlobs := make([]string, len(globs))
	for i, g := range globs {
		lowGlobs[i] = strings.ToLower(g)
	}
	return config.MatchesAny(lowGlobs, strings.ToLower(rel))
}

func assignLaneReason(plan *ExecutionPlan, lane string, active bool, activeReason, skipReason string) {
	if active {
		plan.ActiveLanes = append(plan.ActiveLanes, lane)
		if activeReason != "" {
			plan.LaneReasons[lane] = activeReason
		}
	} else {
		plan.SkippedLanes[lane] = skipReason
	}
}

func applyRoleEscalations(plan *ExecutionPlan, lanes []string, reason string) {
	for _, raw := range lanes {
		lane := normalizeLaneName(raw)
		if lane == "" {
			continue
		}
		if plan.LaneReasons == nil {
			plan.LaneReasons = map[string]string{}
		}
		if !plan.HasActiveLane(lane) {
			plan.ActiveLanes = append(plan.ActiveLanes, lane)
		}
		delete(plan.SkippedLanes, lane)
		plan.LaneReasons[lane] = reason
		if lane == "security_audit" {
			plan.TrustBoundary = true
		}
	}
}

func applySkipOverrides(plan *ExecutionPlan, rawLanes []string, reason string, trust bool, tier int) error {
	var cleaned []string
	for _, r := range rawLanes {
		if lane := normalizeLaneName(r); lane != "" {
			cleaned = append(cleaned, lane)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("SKIP_LANE_REASON_REQUIRED: --reason is required when using --skip-lane")
	}
	for _, lane := range cleaned {
		if err := validateSkipLane(lane, trust, tier); err != nil {
			return err
		}
		plan.ActiveLanes = removeLane(plan.ActiveLanes, lane)
		delete(plan.LaneReasons, lane)
		plan.SkippedLanes[lane] = "ai_skip: " + strings.TrimSpace(reason)
	}
	return nil
}

func validateSkipLane(lane string, trust bool, tier int) error {
	if hardSafetyLanes[lane] {
		return fmt.Errorf("HARD_SAFETY_LANE_UNSKIPPABLE: lane %q cannot be skipped", lane)
	}
	if !knownLayerBLanes[lane] {
		return fmt.Errorf("UNKNOWN_LANE: lane %q is not a valid skippable lane", lane)
	}
	if (trust || tier >= 2) && (lane == "security_audit" || lane == "runtime_checks" || lane == "stack_checks") {
		return fmt.Errorf("TRUST_BOUNDARY_%s_REQUIRED: cannot skip %s on trust-boundary or Tier 2 diff", strings.ToUpper(lane), lane)
	}
	return nil
}

func normalizeLaneName(raw string) string {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "-", "_")
	switch n {
	case "integration":
		return "runtime_checks"
	case "unit", "lint":
		return "stack_checks"
	case "performance", "load":
		return "perf"
	default:
		return n
	}
}

func removeLane(lanes []string, target string) []string {
	out := make([]string, 0, len(lanes))
	for _, l := range lanes {
		if l != target {
			out = append(out, l)
		}
	}
	return out
}

// ExtractCallerFiles parses unique file paths from gates.BlastRadiusHit sample lines (`path:line:snippet`).
func ExtractCallerFiles(hits []gates.BlastRadiusHit) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hits {
		for _, line := range h.SampleLines {
			if idx := strings.IndexByte(line, ':'); idx > 0 {
				f := strings.TrimSpace(line[:idx])
				if f != "" && !seen[f] {
					seen[f] = true
					out = append(out, f)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// FormatLaneSkipsSummary produces a concise sorted summary of skipped lanes for evidence and Auto-Decisions.
func FormatLaneSkipsSummary(plan *ExecutionPlan) string {
	if plan == nil || len(plan.SkippedLanes) == 0 {
		return ""
	}
	keys := make([]string, 0, len(plan.SkippedLanes))
	for k := range plan.SkippedLanes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s (%s)", k, plan.SkippedLanes[k]))
	}
	return strings.Join(parts, "; ")
}
