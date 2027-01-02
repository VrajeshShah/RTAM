package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestBuildExecutionPlanRiskAxes(t *testing.T) {
	cfg := &config.RepoConfig{Stack: "go"}

	// Non-code diff (CSS, JSON copy, markdown) skips stack, runtime, mutation, spec_audit, security_audit.
	nonCode, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1,
		Entries: []state.ChangedEntry{{Path: "web/theme.css", Status: "M"}, {Path: "locales/en.json", Status: "M"}, {Path: "README.md", Status: "M"}},
	})
	if err != nil {
		t.Fatalf("non-code plan: %v", err)
	}
	for _, skipped := range []string{"stack_checks", "runtime_checks", "mutation", "spec_audit", "security_audit"} {
		if nonCode.HasActiveLane(skipped) {
			t.Fatalf("expected %s skipped on non-code diff, active=%v", skipped, nonCode.ActiveLanes)
		}
	}
	for _, hard := range []string{"anti_cheat", "policy_tamper", "skill_guardrails", "gitleaks", "manifest_invariance"} {
		if !nonCode.HasActiveLane(hard) {
			t.Fatalf("expected hard-safety lane %s always active", hard)
		}
	}

	// Pure internal helper Go file runs stack_checks + spec_audit, skips runtime_checks and security_audit.
	helperPlan, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1,
		Entries: []state.ChangedEntry{{Path: "internal/format/text.go", Status: "M"}},
	})
	if err != nil {
		t.Fatalf("helper plan: %v", err)
	}
	if !helperPlan.HasActiveLane("stack_checks") || !helperPlan.HasActiveLane("spec_audit") {
		t.Fatalf("expected stack_checks and spec_audit active: %+v", helperPlan)
	}
	if helperPlan.HasActiveLane("runtime_checks") || helperPlan.HasActiveLane("security_audit") {
		t.Fatalf("expected runtime_checks and security_audit skipped for pure helper: %+v", helperPlan)
	}

	// Trust-boundary rename keeps security_audit active and blocks --skip-lane security-audit.
	_, err = BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1,
		Entries:    []state.ChangedEntry{{Path: "internal/misc/x.go", OldPath: "internal/auth/token.go", Status: "R"}},
		SkipLanes:  []string{"security-audit"},
		SkipReason: "just renaming",
	})
	if err == nil || !strings.Contains(err.Error(), "TRUST_BOUNDARY_SECURITY_AUDIT_REQUIRED") {
		t.Fatalf("expected TRUST_BOUNDARY_SECURITY_AUDIT_REQUIRED, got %v", err)
	}
}

func TestBuildExecutionPlanOverridesAndCIMode(t *testing.T) {
	cfg := &config.RepoConfig{Stack: "go"}
	entries := []state.ChangedEntry{{Path: "internal/format/text.go", Status: "M"}}

	// Hard-safety lane can never be skipped.
	if _, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1, Entries: entries,
		SkipLanes: []string{"gitleaks"}, SkipReason: "fast",
	}); err == nil || !strings.Contains(err.Error(), "HARD_SAFETY_LANE_UNSKIPPABLE") {
		t.Fatalf("expected HARD_SAFETY_LANE_UNSKIPPABLE, got %v", err)
	}

	// Missing reason fails closed.
	if _, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1, Entries: entries,
		SkipLanes: []string{"spec-audit"},
	}); err == nil || !strings.Contains(err.Error(), "SKIP_LANE_REASON_REQUIRED") {
		t.Fatalf("expected SKIP_LANE_REASON_REQUIRED, got %v", err)
	}

	// Valid local skip removes lane and records summary.
	local, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1, Entries: entries,
		SkipLanes: []string{"spec-audit"}, SkipReason: "comment-only rename",
	})
	if err != nil {
		t.Fatalf("local override: %v", err)
	}
	if local.HasActiveLane("spec_audit") || !strings.Contains(FormatLaneSkipsSummary(local), "ai_skip: comment-only rename") {
		t.Fatalf("unexpected local override plan: %+v", local)
	}

	// CI mode ignores local --skip-lane overrides completely.
	ctx := WithLaneOverrides(context.Background(), []string{"spec-audit", "integration"}, "local")
	ov := LaneOverridesFromContext(ctx)
	ciPlan, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1, Entries: entries,
		CIMode: true, SkipLanes: ov.SkipLanes, SkipReason: ov.Reason,
	})
	if err != nil {
		t.Fatalf("ci plan: %v", err)
	}
	if !ciPlan.HasActiveLane("stack_checks") || !ciPlan.HasActiveLane("security_audit") || !ciPlan.HasActiveLane("mutation") {
		t.Fatalf("expected CI mode to keep all authoritative lanes active: %+v", ciPlan)
	}
}

func TestBuildExecutionPlanCallerChainAndRoleEscalations(t *testing.T) {
	cfg := &config.RepoConfig{Stack: "go"}
	helper := []state.ChangedEntry{{Path: "internal/format/text.go", Status: "M"}}

	// Internal helper called by auth/handler escalates BOTH security_audit AND runtime_checks via call chain.
	callers := ExtractCallerFiles([]gates.BlastRadiusHit{
		{Symbol: "NormalizeHeader", SampleLines: []string{"internal/auth/token.go:42:x", "api/handler.go:19:y", "internal/auth/token.go:50:z"}},
	})
	chainPlan, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1,
		Entries: helper, BlastRadiusCallers: callers,
		ArchitectLanes: []string{"perf"},
		RequireLanes:   []string{"mutation"},
	})
	if err != nil {
		t.Fatalf("chain plan: %v", err)
	}
	for _, want := range []string{"security_audit", "runtime_checks", "perf", "mutation"} {
		if !chainPlan.HasActiveLane(want) {
			t.Fatalf("expected %s active via caller chain/role escalation: %+v", want, chainPlan)
		}
	}
	if chainPlan.LaneReasons["security_audit"] != "caller_chain_trust_boundary" {
		t.Fatalf("unexpected security_audit reason: %+v", chainPlan.LaneReasons)
	}
	if chainPlan.LaneReasons["perf"] != "architect_recommended" || chainPlan.LaneReasons["mutation"] != "dev_required" {
		t.Fatalf("unexpected role reasons: %+v", chainPlan.LaneReasons)
	}

	// Empty diff preserves stack_checks so test-count-floor checks never skip.
	emptyPlan, err := BuildExecutionPlan(PlanRequest{ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1})
	if err != nil || !emptyPlan.HasActiveLane("stack_checks") {
		t.Fatalf("expected stack_checks active on empty diff: plan=%+v err=%v", emptyPlan, err)
	}
	if FormatLaneSkipsSummary(nil) != "" || !(*ExecutionPlan)(nil).HasActiveLane("anything") {
		t.Fatalf("expected nil ExecutionPlan helpers to behave safely")
	}
	if got := resolveAuditNextStep("r1", &ExecutionPlan{ActiveLanes: []string{"spec_audit", "security_audit"}}); !strings.Contains(got, "05-security-audit") {
		t.Fatalf("unexpected next step both: %q", got)
	}
	if got := resolveAuditNextStep("r1", &ExecutionPlan{ActiveLanes: []string{"security_audit"}}); got != "steps/05-security-audit.md" {
		t.Fatalf("unexpected next step sec-only: %q", got)
	}
	if got := resolveAuditNextStep("r1", &ExecutionPlan{ActiveLanes: []string{"spec_audit"}}); got != "steps/04-spec-audit.md" {
		t.Fatalf("unexpected next step spec-only: %q", got)
	}
	if got := resolveAuditNextStep("r1", &ExecutionPlan{ActiveLanes: []string{}}); got != "rtam run audit --run-id r1" {
		t.Fatalf("unexpected next step none: %q", got)
	}
	if got := normalizeLaneName("performance"); got != "perf" {
		t.Fatalf("expected performance alias to normalize to perf, got %q", got)
	}
	if got := normalizeLaneName("integration"); got != "runtime_checks" {
		t.Fatalf("expected integration alias to normalize to runtime_checks, got %q", got)
	}
	if got := normalizeLaneName("unit"); got != "stack_checks" {
		t.Fatalf("expected unit alias to normalize to stack_checks, got %q", got)
	}
	var b strings.Builder
	renderAutoDecisions(&b, &EvidenceDoc{QualityMetrics: map[string]any{"auto_lane_skips": "runtime_checks (ai_skip: formatting)"}}, nil)
	if !strings.Contains(b.String(), "`LANE_PLAN`: runtime_checks (ai_skip: formatting)") {
		t.Fatalf("expected LANE_PLAN in Auto-Decisions, got %q", b.String())
	}
	// Unknown lane rejected.
	if _, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 1, Entries: helper,
		SkipLanes: []string{"fake-lane"}, SkipReason: "typo",
	}); err == nil || !strings.Contains(err.Error(), "UNKNOWN_LANE") {
		t.Fatalf("expected UNKNOWN_LANE, got %v", err)
	}
	// runtime_checks cannot be skipped on Tier 2 or trust-boundary diffs.
	if _, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 2, Entries: helper,
		SkipLanes: []string{"runtime-checks"}, SkipReason: "skip",
	}); err == nil || !strings.Contains(err.Error(), "TRUST_BOUNDARY_RUNTIME_CHECKS_REQUIRED") {
		t.Fatalf("expected TRUST_BOUNDARY_RUNTIME_CHECKS_REQUIRED, got %v", err)
	}
	// Mutation lane context helper round-trips.
	mCtx := gates.WithMutationLane(context.Background(), false)
	if en, ok := gates.MutationLaneFromContext(mCtx); !ok || en {
		t.Fatalf("expected mutation lane false/true from ctx, got %v/%v", en, ok)
	}
	if en, ok := gates.MutationLaneFromContext(context.Background()); ok || en {
		t.Fatalf("expected unset mutation lane false/false")
	}
	// persistAutoLaneSkips tracks per-stage skips so another stage clearing does not erase prior stage skips.
	repo := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	store, err := state.OpenRunStore(repo, "20270102-planclr00")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.AppendEvent("RUN_STARTED", map[string]any{
		"run_id": store.RunID, "repo_id": "test", "slug": "plan-clear",
		"service_rel_dir": ".", "base_sha": "abcdef1", "tier": 1, "status": "RUNNING",
		"quality_metrics": map[string]any{"auto_lane_skips": "verify-fast: runtime_checks (old)"},
	})
	if err != nil {
		t.Fatal(err)
	}
	persistAutoLaneSkips(store, st, "verify-full", &ExecutionPlan{ActiveLanes: []string{"stack_checks"}})
	if got, _ := st.QualityMetrics["auto_lane_skips"].(string); !strings.Contains(got, "verify-fast: runtime_checks (old)") {
		t.Fatalf("expected verify-full clear NOT to erase verify-fast skips, got %q", got)
	}
	persistAutoLaneSkips(store, st, "verify-fast", &ExecutionPlan{ActiveLanes: []string{"stack_checks"}})
	if _, exists := st.QualityMetrics["auto_lane_skips"]; exists {
		t.Fatalf("expected stale auto_lane_skips deleted once stage clears own entry, got %+v", st.QualityMetrics)
	}
	// stack_checks cannot be skipped on Tier 2 / trust-boundary diffs.
	if _, err := BuildExecutionPlan(PlanRequest{
		ServiceRelDir: ".", Stack: "go", Config: cfg, Tier: 2, Entries: helper,
		SkipLanes: []string{"stack-checks"}, SkipReason: "skip",
	}); err == nil || !strings.Contains(err.Error(), "TRUST_BOUNDARY_STACK_CHECKS_REQUIRED") {
		t.Fatalf("expected TRUST_BOUNDARY_STACK_CHECKS_REQUIRED, got %v", err)
	}
	if !planNeedsFullRunner(&ExecutionPlan{ActiveLanes: []string{"perf"}}) || planNeedsFullRunner(&ExecutionPlan{ActiveLanes: []string{"stack_checks"}}) {
		t.Fatalf("unexpected planNeedsFullRunner results")
	}
}

func TestFindAllBlastRadiusCallerFilesNoTruncation(t *testing.T) {
	repo := t.TempDir()
	runGitCmd(t, repo, "init")
	runGitCmd(t, repo, "config", "user.email", "t@rtam.dev")
	runGitCmd(t, repo, "config", "user.name", "Test")
	var noise strings.Builder
	for i := 0; i < 15; i++ {
		noise.WriteString("var _ = TargetHelper()\n")
	}
	writeTestFile(t, repo+"/aaa_noise.go", "package main\n"+noise.String())
	writeTestFile(t, repo+"/internal/auth/token.go", "package auth\nfunc x() { TargetHelper() }\n")
	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "init")
	files := gates.FindAllBlastRadiusCallerFiles(context.Background(), repo, []string{"TargetHelper"})
	foundAuth := false
	for _, f := range files {
		if f == "internal/auth/token.go" {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatalf("expected internal/auth/token.go despite 15 earlier matches, got %+v", files)
	}
}

func TestApplyPlanPerfConfigAndBuildPlanForStoreAndContext(t *testing.T) {
	baseCfg := &config.RepoConfig{Stack: "go", Perf: config.PerfConfig{TargetURL: "http://127.0.0.1:8080/health", LoadEnabled: false}}
	if got := applyPlanPerfConfig(&ExecutionPlan{ActiveLanes: []string{"stack_checks"}}, baseCfg); got.Perf.LoadEnabled {
		t.Fatalf("expected LoadEnabled unchanged without perf lane")
	}
	if got := applyPlanPerfConfig(&ExecutionPlan{ActiveLanes: []string{"perf"}}, baseCfg); !got.Perf.LoadEnabled || baseCfg.Perf.LoadEnabled {
		t.Fatalf("expected shallow copy with LoadEnabled=true, got %+v (orig=%v)", got.Perf, baseCfg.Perf.LoadEnabled)
	}
	if got := applyPlanPerfConfig(nil, baseCfg); got != baseCfg {
		t.Fatalf("expected nil plan to return original cfg")
	}

	repo := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	runGitCmd(t, repo, "init")
	runGitCmd(t, repo, "config", "user.email", "t@rtam.dev")
	runGitCmd(t, repo, "config", "user.name", "Test")
	writeTestFile(t, repo+"/internal/format/text.go", "package format\nfunc Hi() {}\n")
	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "init")
	store, err := state.OpenRunStore(repo, "20270102-planstore")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.AppendEvent("RUN_STARTED", map[string]any{
		"run_id": store.RunID, "repo_id": "test", "slug": "plan-store",
		"service_rel_dir": ".", "base_sha": "abcdef1", "tier": 1, "status": "RUNNING",
	})
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, store.RunDir+"/impact-map.json", `{"target_files":["internal/format/text.go"],"recommended_lanes":["security_audit"],"behavioral_acceptance_criteria":[],"intent_echo":{"goal":"x"}}`)
	eng := &Engine{Loaded: &config.LoadedConfig{ServiceRelDir: ".", Config: *baseCfg}}
	entries := []state.ChangedEntry{{Path: "internal/format/text.go", Status: "M"}}
	// Architect recommended security_audit must block --skip-lane security-audit.
	ctxSkip := WithLaneOverrides(context.Background(), []string{"security-audit"}, "skip")
	if _, err := eng.buildPlanForStore(ctxSkip, store, st, 1, entries, nil); err == nil || !strings.Contains(err.Error(), "TRUST_BOUNDARY_SECURITY_AUDIT_REQUIRED") {
		t.Fatalf("expected TRUST_BOUNDARY_SECURITY_AUDIT_REQUIRED after impact-map escalation, got %v", err)
	}
	ctxReq := WithRequireLanes(context.Background(), []string{"perf"})
	plan, err := eng.buildPlanForStore(ctxReq, store, st, 1, entries, nil)
	if err != nil || !plan.HasActiveLane("perf") || !plan.HasActiveLane("security_audit") {
		t.Fatalf("expected perf and security_audit active, plan=%+v err=%v", plan, err)
	}
	// Context preview plan picks up Architect recommended_lanes.
	ctxPlan, err := buildContextExecutionPlan(context.Background(), repo, store.RunDir, st, baseCfg, &RunContextDigest{TargetFiles: []string{"internal/format/text.go"}})
	if err != nil || !ctxPlan.HasActiveLane("security_audit") {
		t.Fatalf("expected context plan to include architect security_audit, got %+v err=%v", ctxPlan, err)
	}
	// Non-code Tier 1 diff with recommended_lanes must not panic on nil LaneReasons.
	cssPlan, err := eng.buildPlanForStore(context.Background(), store, st, 1, []state.ChangedEntry{{Path: "web/theme.css", Status: "M"}}, nil)
	if err != nil || !cssPlan.HasActiveLane("security_audit") || cssPlan.LaneReasons["security_audit"] != "architect_recommended" {
		t.Fatalf("expected non-code diff with architect recommended_lanes to succeed without nil-map panic: plan=%+v err=%v", cssPlan, err)
	}
	// matchesAnyLower handles empty globs and uppercase globs against lowercased paths.
	if matchesAnyLower(nil, "a.go") || !matchesAnyLower([]string{"*.LOCK", "API/**"}, "api/openapi.yaml") {
		t.Fatalf("unexpected matchesAnyLower results")
	}
	if !isLockfileEntry("", "svc", "svc/go.mod", []string{"go.mod"}) || isLockfileEntry("", "svc", "svc/main.go", []string{"go.mod"}) {
		t.Fatalf("unexpected isLockfileEntry results")
	}
}
