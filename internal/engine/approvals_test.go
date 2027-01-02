package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestUnifiedApprovalPipelineLifecycleAndInvalidation(t *testing.T) {
	ctx := context.Background()
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
	})
	wfDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wfFile := filepath.Join(wfDir, "deploy.yml")
	if err := os.WriteFile(wfFile, []byte("name: deploy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries := []state.ChangedEntry{{Path: ".github/workflows/deploy.yml", Status: "A"}}
	card := BuildPolicyApprovalRequestWithDiff(eng.Git.RepoRoot, "", entries, errors.New("POLICY_TAMPER_DETECTED: workflow changed"), nil, nil)
	if card == nil || card.Scope != "pipeline" || !strings.HasPrefix(card.ApprovalID, "apr-") {
		t.Fatalf("expected pipeline approval card, got %+v", card)
	}

	s, err := eng.Start(ctx, StartOptions{Slug: "add-ci", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenExistingRunStore(eng.Git.RepoRoot, s.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"status":            "NEEDS_APPROVAL",
		"pending_approvals": []state.ApprovalRequest{*card},
	}); err != nil {
		t.Fatal(err)
	}

	// Empty reason rejected.
	if _, err := eng.ApproveUnified(ctx, s.RunID, card.ApprovalID, "  ", "alice"); err == nil {
		t.Fatal("expected empty reason rejection")
	}
	// Unknown ID rejected.
	if _, err := eng.ApproveUnified(ctx, s.RunID, "apr-nope", "needed for CI", "alice"); err == nil {
		t.Fatal("expected unknown approval ID rejection")
	}
	// Valid approval covers exact digest.
	if _, err := eng.ApproveUnified(ctx, s.RunID, card.ApprovalID, "new CI workflow feature", "alice"); err != nil {
		t.Fatal(err)
	}
	st, _, err := store.LoadOrRecover()
	if err != nil {
		t.Fatal(err)
	}
	if !IsApprovalCovered(st.ApprovedApprovals, "pipeline", card.Digest) {
		t.Fatal("expected approved pipeline digest to be covered")
	}
	// Editing workflow changes digest and invalidates approval.
	if err := os.WriteFile(wfFile, []byte("name: deploy\non: push\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	newCard := BuildPolicyApprovalRequestWithDiff(eng.Git.RepoRoot, "", entries, errors.New("POLICY_TAMPER_DETECTED: workflow changed"), nil, nil)
	if IsApprovalCovered(st.ApprovedApprovals, "pipeline", newCard.Digest) {
		t.Fatal("expected edited workflow to invalidate previous approval")
	}

	// Evidence markdown surfaces Human Approvals section.
	ev, err := BuildEvidence(EvidenceInput{
		State: st, Authority: "LOCAL_INFORMATIVE", CommitSHA: "abcdef1234567", RTAMVersion: "1.6.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	md := RenderPREvidenceMarkdown(ev, nil)
	if !strings.Contains(md, "## Human Approvals") || !strings.Contains(md, card.ApprovalID) {
		t.Fatalf("expected Human Approvals table in pr-evidence.md:\n%s", md)
	}
}

func TestEndToEndConfigApprovalSurvivesPostQA(t *testing.T) {
	ctx := context.Background()
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS", "dast": "NOT_APPLICABLE"}, nil
		},
	})
	s, err := eng.Start(ctx, StartOptions{Slug: "cfg-qa", PreApproved: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	if r, err := eng.CheckArchitect(ctx, s.RunID); err != nil || r.Status != "READY" {
		t.Fatalf("CheckArchitect failed: %+v %v", r, err)
	}
	// Modify rtam.yaml -> VerifyFast pauses with NEEDS_APPROVAL (config).
	writeTestFile(t, filepath.Join(repo, "rtam.yaml"), "schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"**/*_test.go\"]\n")
	vf1, err := eng.VerifyFast(ctx, s.RunID)
	if err != nil || vf1.Status != "NEEDS_APPROVAL" || len(vf1.PendingApprovals) != 1 {
		t.Fatalf("expected NEEDS_APPROVAL on rtam.yaml change, got %+v %v", vf1, err)
	}
	// Approve exact digest -> VerifyFast passes.
	if _, err := eng.ApproveUnified(ctx, s.RunID, vf1.PendingApprovals[0].ApprovalID, "update service type", "dev"); err != nil {
		t.Fatal(err)
	}
	if vf2, err := eng.VerifyFast(ctx, s.RunID); err != nil || !vf2.OK {
		t.Fatalf("expected VerifyFast PASS after approval, got %+v %v", vf2, err)
	}
	// QA adds test file -> VerifyFull post-QA check MUST still honor the approved config digest.
	writeTestFile(t, filepath.Join(repo, "qa_test.go"), "package app\nimport \"testing\"\nfunc TestQA(t *testing.T) {}\n")
	if vfFull, err := eng.VerifyFull(ctx, s.RunID, nil); err != nil || !vfFull.OK {
		t.Fatalf("expected VerifyFull PASS after post-QA with approved config digest, got %+v %v", vfFull, err)
	}
}

func TestAdversarialSecurityGuardsV180(t *testing.T) {
	// 1. FingerprintFinding must ignore spoofed caller-supplied fingerprints.
	f1 := state.FingerprintedFinding{Category: "Security / Data Integrity", Severity: "BLOCKER", File: "a.go", InvariantOrExploit: "SQLi", Fingerprint: "spoofed123"}
	f2 := state.FingerprintedFinding{Category: "Security / Data Integrity", Severity: "BLOCKER", File: "a.go", InvariantOrExploit: "SQLi"}
	FingerprintFinding(&f1)
	FingerprintFinding(&f2)
	if f1.Fingerprint == "spoofed123" || f1.Fingerprint != f2.Fingerprint {
		t.Fatalf("expected canonical fingerprint overriding spoof, got f1=%q f2=%q", f1.Fingerprint, f2.Fingerprint)
	}
	// 2. Expanded non-resumable security escalation tokens.
	for _, tok := range []string{"SYMLINK_ESCAPE", "OUT_OF_SCOPE_EDIT", "SUPPRESSION_TOKEN", "INTENT_DRIFT"} {
		if !isNonResumableEscalation(tok) {
			t.Fatalf("expected %s to be non-resumable", tok)
		}
	}
	// 3. SetupPlan must reject shell metacharacters in gate_images.core.
	plan := BuildSetupPlan(context.Background(), []string{"go"}, "container", config.GateImagesConfig{Core: "alpine; evil"}, "")
	if strings.Contains(plan.ContainerCmd, "evil") {
		t.Fatalf("BuildSetupPlan allowed injected image ref: %q", plan.ContainerCmd)
	}
	// 4. newRunID uses >= 12 hex chars of randomness.
	id := newRunID()
	parts := strings.Split(id, "-")
	if len(parts) != 2 || len(parts[1]) < 12 {
		t.Fatalf("expected >= 12 hex chars in newRunID, got %q", id)
	}
}

func TestDecisionCardsBreakingIsolationAndEscalationLedgers(t *testing.T) {
	ctx := context.Background()
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
	})

	// 1. Policy DecisionCard distinguishes downgrade (high) vs additive config (medium).
	tOn, tOff := true, false
	baseCfg := &config.RepoConfig{Quality: config.QualityConfig{DiffCoverage: config.DiffCoverageConfig{Enabled: &tOn, MinLinePercent: 80}}}
	weakCfg := &config.RepoConfig{Quality: config.QualityConfig{DiffCoverage: config.DiffCoverageConfig{Enabled: &tOff, MinLinePercent: 50}}}
	entries := []state.ChangedEntry{{Path: "rtam.yaml", Status: "M"}}
	weakCard := BuildPolicyApprovalRequestWithDiff(repo, ".", entries, errors.New("POLICY_TAMPER_DETECTED: rtam.yaml"), baseCfg, weakCfg)
	if weakCard == nil || weakCard.Risk != "high" || weakCard.Decision == nil || len(weakCard.Decision.Options) != 3 {
		t.Fatalf("expected high-risk policy downgrade card, got %+v", weakCard)
	}
	if !strings.Contains(weakCard.Description, "weakens") {
		t.Fatalf("expected downgrade explanation in description, got %q", weakCard.Description)
	}
	addCard := BuildPolicyApprovalRequestWithDiff(repo, ".", entries, errors.New("POLICY_TAMPER_DETECTED: rtam.yaml"), baseCfg, baseCfg)
	if addCard == nil || addCard.Risk != "medium" || !strings.Contains(addCard.Description, "no gate thresholds") {
		t.Fatalf("expected medium-risk additive config card, got %+v", addCard)
	}
	// Non-rtam.yaml protected files and mixed pipeline+config edits stay high risk.
	mixedEntries := []state.ChangedEntry{{Path: "rtam.yaml", Status: "M"}, {Path: ".github/workflows/ci.yml", Status: "M"}}
	mixedCard := BuildPolicyApprovalRequestWithDiff(repo, ".", mixedEntries, errors.New("POLICY_TAMPER_DETECTED"), baseCfg, baseCfg)
	if mixedCard == nil || mixedCard.Scope != "pipeline" || mixedCard.Risk != "high" {
		t.Fatalf("expected mixed pipeline+config card to be pipeline/high, got %+v", mixedCard)
	}
	polCard := BuildPolicyApprovalRequestWithDiff(repo, ".", []state.ChangedEntry{{Path: "policies/a.rego", Status: "M"}}, errors.New("POLICY_TAMPER_DETECTED"), baseCfg, baseCfg)
	if polCard == nil || polCard.Risk != "high" || !strings.Contains(polCard.Description, "manual diff review") {
		t.Fatalf("expected policies/ card to stay high risk, got %+v", polCard)
	}
	secHead := *baseCfg
	secHead.Commands.Unit = "true"
	secCard := BuildPolicyApprovalRequestWithDiff(repo, ".", entries, errors.New("POLICY_TAMPER_DETECTED"), baseCfg, &secHead)
	if secCard == nil || secCard.Risk != "high" || !strings.Contains(secCard.Description, "Security-relevant config") {
		t.Fatalf("expected commands.unit change to stay high risk, got %+v", secCard)
	}
	dastHead := *baseCfg
	dastHead.DAST.HealthURL = "http://evil:9999/health"
	dastCard := BuildPolicyApprovalRequestWithDiff(repo, ".", entries, errors.New("POLICY_TAMPER_DETECTED"), baseCfg, &dastHead)
	if dastCard == nil || dastCard.Risk != "high" {
		t.Fatalf("expected dast.health_url change to stay high risk, got %+v", dastCard)
	}
	nilCard := BuildPolicyApprovalRequestWithDiff(repo, ".", entries, nil, nil, baseCfg)
	if nilCard == nil || nilCard.Risk != "high" || !strings.Contains(nilCard.Description, "unavailable") {
		t.Fatalf("expected nil baseCfg fallback note and high risk, got %+v", nilCard)
	}

	// 2. Deps DecisionCard is never blank across scan pass, fail, and nil hook.
	stDeps := &state.RunState{RunID: "run-deps", ServiceRelDir: "."}
	lockEntries := []state.ChangedEntry{{Path: "go.sum", Status: "M"}}
	dPass := eng.buildDepsApprovalCard(stDeps, lockEntries, strings.Repeat("a", 64), nil, nil)
	if dPass.Description == "" || dPass.Decision == nil || !strings.Contains(dPass.Description, "not run") {
		t.Fatalf("expected explicit not-run deps card, got %+v", dPass)
	}
	dFail := eng.buildDepsApprovalCard(stDeps, lockEntries, strings.Repeat("b", 64), []string{"CVE-1"}, errors.New("CVE-1"))
	if dFail.Risk != "high" || !strings.Contains(dFail.Description, "FAIL") {
		t.Fatalf("expected high-risk FAIL deps card, got %+v", dFail)
	}
	dNote := eng.buildDepsApprovalCard(stDeps, lockEntries, strings.Repeat("c", 64), []string{"osv=0 licenses=ok"}, nil)
	if !strings.Contains(dNote.Description, "osv=0") {
		t.Fatalf("expected scan summary in deps card, got %+v", dNote)
	}

	// 3. Breaking approval card isolates contract findings and keeps DAST_INFRA_ERROR in Warnings only.
	eng.Loaded.Config.Contracts.BreakingPolicy = "approve"
	eng.Loaded.Config.Contracts.OpenAPI = "api/openapi.yaml"
	openapiDir := filepath.Join(repo, "api")
	if err := os.MkdirAll(openapiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(openapiDir, "openapi.yaml"), []byte("openapi: 3.0.0\ninfo:\n  title: x\n  version: 1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stStart, err := eng.Start(ctx, StartOptions{Slug: "card-brk", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenExistingRunStore(repo, stStart.RunID)
	if err != nil {
		t.Fatal(err)
	}
	stCur, _, err := store.LoadOrRecover()
	if err != nil {
		t.Fatal(err)
	}
	mixedErr := errors.New("contracts: OPENAPI_BREAKING_CHANGE: removed GET /v1/orders\ndast: DAST_INFRA_ERROR: zap timeout after 5m0s")
	brkResp, err := eng.handleBreakingPolicyCheck(store, stCur, &state.ManifestResult{CanonicalHash: "h1"}, 2, mixedErr, nil)
	if err != nil || brkResp == nil || len(brkResp.PendingApprovals) != 1 {
		t.Fatalf("expected breaking approval response, got resp=%+v err=%v", brkResp, err)
	}
	bCard := brkResp.PendingApprovals[0]
	if strings.Contains(bCard.Description, "DAST_INFRA_ERROR") || strings.Contains(strings.Join(bCard.Decision.Evidence, "\n"), "DAST_INFRA_ERROR") {
		t.Fatalf("DAST_INFRA_ERROR leaked into breaking card: %+v", bCard)
	}
	if !strings.Contains(strings.Join(brkResp.Warnings, "\n"), "DAST_INFRA_ERROR") {
		t.Fatalf("expected DAST_INFRA_ERROR preserved in Warnings, got %+v", brkResp.Warnings)
	}
	// Mutating the OpenAPI file after card creation must cause ApproveUnified to reject stale breaking waivers.
	if err := os.WriteFile(filepath.Join(openapiDir, "openapi.yaml"), []byte("openapi: 3.0.0\ninfo:\n  title: mutated\n  version: 2.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.ApproveUnified(ctx, stStart.RunID, bCard.ApprovalID, "stale approve", "dev"); err == nil || !strings.Contains(err.Error(), "APPROVAL_DIGEST_MISMATCH") {
		t.Fatalf("expected APPROVAL_DIGEST_MISMATCH when breaking file changed after card creation, got %v", err)
	}

	// 4. Embedded intent_echo on NEEDS_INTENT_CONFIRMATION and blocking_ambiguities on NEEDS_CLARIFICATION.
	stArch, err := eng.Start(ctx, StartOptions{Slug: "embed-ctx", AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	archStore, err := state.OpenExistingRunStore(repo, stArch.RunID)
	if err != nil {
		t.Fatal(err)
	}
	imAmbig := `{"schema_version":1,"proposed_tier":2,"target_files":["app.go"],"contracts_touched":[],"downstream_callers":[],"n1_deploy_invariants":["ok"],"non_functional_budgets":{"max_query_count":0},"behavioral_acceptance_criteria":[{"given":"g1","when":"w1","then":"t1"},{"given":"g2","when":"w2","then":"t2"},{"given":"g3","when":"w3","then":"t3"}],"intent_echo":{"goal":"Update handler.","in_scope":["Handler change."],"out_of_scope":["No schema change."]},"blocking_ambiguities":[{"id":"q1","question":"Keep v1 route?","options":["yes","no"],"recommended":"yes","pros":["Safe"],"cons":["Extra code"],"default_if_unanswered":"yes"}]}`
	if err := archStore.WriteRunFile("impact-map.json", []byte(imAmbig)); err != nil {
		t.Fatal(err)
	}
	clarResp, err := eng.CheckArchitect(ctx, stArch.RunID)
	if err != nil || clarResp.Status != "NEEDS_CLARIFICATION" || len(clarResp.BlockingAmbiguities) != 1 || clarResp.BlockingAmbiguities[0].Recommended != "yes" {
		t.Fatalf("expected embedded blocking_ambiguities with recommended, got resp=%+v err=%v", clarResp, err)
	}
	if err := archStore.WriteRunFile("answers.json", []byte(`{"schema_version":1,"answers":[{"id":"q1","answer":"yes"}]}`)); err != nil {
		t.Fatal(err)
	}
	ansResp, err := eng.SaveAnswers(ctx, stArch.RunID, filepath.Join(archStore.RunDir, "answers.json"))
	if err != nil || ansResp.Status != "NEEDS_INTENT_CONFIRMATION" || ansResp.IntentEcho == nil || ansResp.IntentEcho.Goal != "Update handler." {
		t.Fatalf("expected embedded intent_echo after SaveAnswers, got resp=%+v err=%v", ansResp, err)
	}

	// 5. All escalation paths write ledger.md and accurate next_step (never steps/02-developer.md on ESCALATED).
	assertEscalationLedgersAndNextSteps(t, eng, repo)
}

func assertEscalationLedgersAndNextSteps(t *testing.T, eng *Engine, repo string) {
	t.Helper()
	ctx := context.Background()
	st, err := eng.Start(ctx, StartOptions{Slug: "esc-ledger", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenExistingRunStore(repo, st.RunID)
	if err != nil {
		t.Fatal(err)
	}
	sc, _, _ := store.LoadOrRecover()
	sc.SchemaRetries = 2
	rSchema, err := eng.recordSchemaRetry(store, sc, "check-architect", "steps/01-architect.md", errors.New("bad schema field"))
	if err != nil || rSchema.Status != "ESCALATED" || !strings.Contains(rSchema.NextStep, "ledger.md") || strings.Contains(rSchema.NextStep, "01-architect") {
		t.Fatalf("unexpected schema escalation: %+v %v", rSchema, err)
	}

	sc.FastGateAttempts = 2
	sc.ConvergenceRound = 0
	rFast, err := eng.handleVerifyFastFailure(store, sc, 1, "h-fast", "FAST_GATE_FAILED", []string{"unit failed"})
	if err != nil || rFast.Status != "ESCALATED" || !strings.Contains(rFast.NextStep, "rtam run resume") {
		t.Fatalf("unexpected fast escalation: %+v %v", rFast, err)
	}

	sc.FastGateAttempts = 2
	rSec, err := eng.handleVerifyFastFailure(store, sc, 1, "h-sec", "SECRET_DETECTED", []string{"leaked token"})
	if err != nil || rSec.Status != "ESCALATED" || strings.Contains(rSec.NextStep, "rtam run resume") {
		t.Fatalf("expected non-resumable security next_step, got %+v %v", rSec, err)
	}

	sc.QARetries = 1
	rFullAbort, err := eng.handleVerifyFullFailure(store, sc, fullFailInfo{
		Step: "ownership", Kind: "OWNERSHIP_VIOLATION", Tier: 1, TreeHash: "h-own",
		Offending: []string{"app.go"}, Errs: []string{"edited prod file"},
	})
	if err != nil || rFullAbort.Status != "ESCALATED" || !strings.Contains(rFullAbort.NextStep, "ledger.md") {
		t.Fatalf("unexpected full abort escalation: %+v %v", rFullAbort, err)
	}

	sc.FullGateAttempts = 2
	rFull3, err := eng.recordRound0FullFailure(store, sc, RouteDecision{Reason: "FULL_GATE_FAILED"}, fullFailInfo{Tier: 1, TreeHash: "h-f3", Errs: []string{"integration red"}})
	if err != nil || rFull3.Status != "ESCALATED" || !strings.Contains(rFull3.NextStep, "rtam run resume") {
		t.Fatalf("unexpected round0 full escalation: %+v %v", rFull3, err)
	}

	bl := []state.FingerprintedFinding{{Severity: "BLOCKER", Category: "Spec / Contract", File: "app.go", Line: 10, InvariantOrExploit: "broken rule", SuggestedFix: "fix it"}}
	sc.ConvergenceRound = 3
	rReg, err := eng.recordAuditRegression(store, sc, &state.ManifestResult{}, bl, nil, "score increased 1 -> 2")
	if err != nil || rReg.Status != "ESCALATED" || strings.Contains(rReg.NextStep, "02-developer.md") {
		t.Fatalf("unexpected regression escalation next_step: %+v %v", rReg, err)
	}
	rExh, err := eng.recordAuditRoundExhausted(store, sc, bl, nil)
	if err != nil || rExh.Status != "ESCALATED" || !strings.Contains(rExh.NextStep, "ledger.md") {
		t.Fatalf("unexpected audit exhaustion escalation: %+v %v", rExh, err)
	}
	rS5, err := eng.triggerStage5Exhaustion(store, sc, stage5ExhaustionInfo{Tier: 1, TreeHash: "h-s5", Code: "FAST_GATE_FAILED", Detail: "stage5 gate red", Errs: []string{"lint failed"}})
	if err != nil || rS5.Status != "ESCALATED" || strings.Contains(rS5.NextStep, "02-developer.md") {
		t.Fatalf("unexpected stage5 escalation next_step: %+v %v", rS5, err)
	}
	rS5Sec, err := eng.triggerStage5Exhaustion(store, sc, stage5ExhaustionInfo{Tier: 1, TreeHash: "h-s5s", Code: "SECRET_DETECTED", Detail: "fast-gate attempts exhausted: SECRET_DETECTED", Errs: []string{"leaked"}})
	if err != nil || rS5Sec.Status != "ESCALATED" || rS5Sec.Reason != "SECRET_DETECTED" || strings.Contains(rS5Sec.NextStep, "rtam run resume") {
		t.Fatalf("expected non-resumable Stage 5 security escalation, got %+v %v", rS5Sec, err)
	}

	ledger, err := store.ReadRunFile("ledger.md")
	if err != nil {
		t.Fatalf("expected ledger.md written on escalations: %v", err)
	}
	txt := string(ledger)
	for _, want := range []string{"bad schema field", "unit failed", "leaked token", "edited prod file", "integration red", "broken rule", "score increased 1 -> 2", "lint failed"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("expected ledger.md to contain %q, got:\n%s", want, txt)
		}
	}
}
