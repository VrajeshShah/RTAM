package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
)

func TestIntentEchoHardGateLifecycle(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) { return 3, nil },
	})

	// 1. Tier 0 skips NEEDS_INTENT_CONFIRMATION even without intent_echo (docs-only target).
	s0, err := eng.Start(ctx, StartOptions{Slug: "typo-fix", BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeImpactMapWithTarget(t, s0.RunDir, "README.md", 0, nil)
	a0, err := eng.CheckArchitect(ctx, s0.RunID)
	if err != nil || a0.Status != "READY" {
		t.Fatalf("expected Tier 0 READY without intent_echo, got resp=%+v err=%v", a0, err)
	}

	// 2. Tier 1 without intent_echo fails validation with INTENT_ECHO_REQUIRED.
	s1, err := eng.Start(ctx, StartOptions{Slug: "add-feature", HasRequestedTier: true, RequestedTier: 1, BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeImpactMapWithEcho(t, s1.RunDir, 1, nil)
	a1Missing, err := eng.CheckArchitect(ctx, s1.RunID)
	if err != nil || a1Missing.Status != "FAIL" || len(a1Missing.DistilledErrors) == 0 || !strings.Contains(a1Missing.DistilledErrors[0], "INTENT_ECHO_REQUIRED") {
		t.Fatalf("expected INTENT_ECHO_REQUIRED failure on Tier 1 without echo, got resp=%+v err=%v", a1Missing, err)
	}

	// 3. Tier 1 with intent_echo pauses at NEEDS_INTENT_CONFIRMATION and blocks VerifyFast until ConfirmIntent.
	writeImpactMapWithEcho(t, s1.RunDir, 1, map[string]any{
		"goal":              "Add endpoint health metadata.",
		"in_scope":          []string{"Return version field from /health."},
		"out_of_scope":      []string{"Do not modify auth middleware."},
		"user_flows":        []string{"Caller gets JSON with version."},
		"affected_surfaces": []string{"HTTP API"},
		"assumptions":       []string{"Version comes from build ldflags."},
	})
	a1, err := eng.CheckArchitect(ctx, s1.RunID)
	if err != nil || a1.Status != "NEEDS_INTENT_CONFIRMATION" {
		t.Fatalf("expected NEEDS_INTENT_CONFIRMATION, got resp=%+v err=%v", a1, err)
	}
	if _, err := eng.VerifyFast(ctx, s1.RunID); err == nil || !strings.Contains(err.Error(), "INTENT_CONFIRMATION_PENDING") {
		t.Fatalf("expected VerifyFast blocked with INTENT_CONFIRMATION_PENDING, got %v", err)
	}
	confResp, err := eng.ConfirmIntent(ctx, s1.RunID, "looks good")
	if err != nil || confResp.Status != "READY" {
		t.Fatalf("ConfirmIntent failed: resp=%+v err=%v", confResp, err)
	}
	if _, err := os.Stat(filepath.Join(s1.RunDir, "intent-confirmation.json")); err != nil {
		t.Fatalf("expected intent-confirmation.json persisted: %v", err)
	}
	fastResp, err := eng.VerifyFast(ctx, s1.RunID)
	if err != nil || fastResp.Status != "PASS" {
		t.Fatalf("expected VerifyFast PASS after ConfirmIntent, got resp=%+v err=%v", fastResp, err)
	}
	if len(fastResp.Capabilities) == 0 || len(fastResp.TimingsMS) == 0 {
		t.Fatalf("expected capabilities and timings_ms populated on VerifyFast, got caps=%v timings=%v", fastResp.Capabilities, fastResp.TimingsMS)
	}

	// 4. PreApproved skips pause cleanly for structured/autonomous tickets.
	sp, err := eng.Start(ctx, StartOptions{Slug: "jira-ticket", HasRequestedTier: true, RequestedTier: 1, PreApproved: true, BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeImpactMapWithEcho(t, sp.RunDir, 1, nil)
	ap, err := eng.CheckArchitect(ctx, sp.RunID)
	if err != nil || ap.Status != "READY" {
		t.Fatalf("expected PreApproved Tier 1 READY, got resp=%+v err=%v", ap, err)
	}

	// 5. SaveAnswers on Tier 1 with intent_echo transitions to NEEDS_INTENT_CONFIRMATION, and ConfirmIntent rejects pending clarification.
	sc, err := eng.Start(ctx, StartOptions{Slug: "clarify-then-echo", HasRequestedTier: true, RequestedTier: 1, BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	imAmbig := map[string]any{
		"schema_version":         1,
		"proposed_tier":          1,
		"target_files":           []string{"main.go"},
		"contracts_touched":      []string{},
		"downstream_callers":     []string{},
		"n1_deploy_invariants":   []string{"safe"},
		"non_functional_budgets": map[string]any{"timeout_ms": 1000},
		"intent_echo":            map[string]any{"goal": "Update handler.", "in_scope": []string{"Change response."}, "out_of_scope": []string{}},
		"behavioral_acceptance_criteria": []map[string]string{
			{"given": "a", "when": "b", "then": "c"},
			{"given": "d", "when": "e", "then": "f"},
			{"given": "g", "when": "h", "then": "i"},
		},
		"blocking_ambiguities": []map[string]any{{"id": "q1", "question": "Status code?"}},
	}
	rawAmbig, err := json.MarshalIndent(imAmbig, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sc.RunDir, "impact-map.json"), rawAmbig, 0o600); err != nil {
		t.Fatal(err)
	}
	if resp, err := eng.CheckArchitect(ctx, sc.RunID); err != nil || resp.Status != "NEEDS_CLARIFICATION" {
		t.Fatalf("expected NEEDS_CLARIFICATION, got %+v %v", resp, err)
	}
	if _, err := eng.ConfirmIntent(ctx, sc.RunID, ""); err == nil || !strings.Contains(err.Error(), "CLARIFICATION_PENDING") {
		t.Fatalf("expected CLARIFICATION_PENDING on ConfirmIntent, got %v", err)
	}
	ansFile := filepath.Join(t.TempDir(), "answers.json")
	if err := os.WriteFile(ansFile, []byte(`{"schema_version":1,"answers":[{"id":"q1","answer":"200"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sa, err := eng.SaveAnswers(ctx, sc.RunID, ansFile)
	if err != nil || sa.Status != "NEEDS_INTENT_CONFIRMATION" {
		t.Fatalf("expected SaveAnswers -> NEEDS_INTENT_CONFIRMATION, got %+v %v", sa, err)
	}
}

func writeImpactMapWithEcho(t *testing.T, runDir string, tier int, echo map[string]any) {
	t.Helper()
	writeImpactMapWithTarget(t, runDir, "main.go", tier, echo)
}

func writeImpactMapWithTarget(t *testing.T, runDir, target string, tier int, echo map[string]any) {
	t.Helper()
	im := map[string]any{
		"schema_version":         1,
		"proposed_tier":          tier,
		"target_files":           []string{target},
		"contracts_touched":      []string{},
		"downstream_callers":     []string{},
		"n1_deploy_invariants":   []string{"backward compatible"},
		"non_functional_budgets": map[string]any{"timeout_ms": 1000},
		"behavioral_acceptance_criteria": []map[string]string{
			{"given": "a", "when": "b", "then": "c"},
			{"given": "d", "when": "e", "then": "f"},
			{"given": "g", "when": "h", "then": "i"},
		},
		"blocking_ambiguities": []any{},
	}
	if echo != nil {
		im["intent_echo"] = echo
	}
	b, err := json.MarshalIndent(im, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "impact-map.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}
