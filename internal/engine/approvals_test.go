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
	card := BuildPolicyApprovalRequest(eng.Git.RepoRoot, entries, errors.New("POLICY_TAMPER_DETECTED: workflow changed"))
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
	newCard := BuildPolicyApprovalRequest(eng.Git.RepoRoot, entries, errors.New("POLICY_TAMPER_DETECTED: workflow changed"))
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
