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
	card := BuildPolicyApprovalRequest(eng.Git.RepoRoot, "", entries, errors.New("POLICY_TAMPER_DETECTED: workflow changed"))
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
	newCard := BuildPolicyApprovalRequest(eng.Git.RepoRoot, "", entries, errors.New("POLICY_TAMPER_DETECTED: workflow changed"))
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
