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

func TestApproveBreakingWaiverLifecycleAndDigestInvalidation(t *testing.T) {
	ctx := context.Background()
	var eng *Engine
	var repo string
	repo, eng = setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(fgCtx context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			err := errors.New("OPA_POLICY_VIOLATION (sql_migrations): FAIL - - main - db/001.sql: destructive DROP TABLE/COLUMN breaks N-1 rolling deploys")
			findings := ParseBreakingFindings(repoPathFromEngine(eng), "", err)
			if WaiverCoversFindings(ApprovedBreakingWaiversFromContext(fgCtx), findings) {
				return map[string]string{"sql_migrations": "PASS", "integration": "PASS", "dast": "NOT_APPLICABLE"}, nil
			}
			return nil, err
		},
	})
	eng.Loaded.Config.Contracts.BreakingPolicy = "approve"
	migDir := filepath.Join(repo, "db")
	if err := os.MkdirAll(migDir, 0o755); err != nil {
		t.Fatal(err)
	}
	migFile := filepath.Join(migDir, "001.sql")
	if err := os.WriteFile(migFile, []byte("DROP TABLE legacy_tmp;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	s, err := eng.Start(ctx, StartOptions{Slug: "drop-legacy", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s.RunDir, []map[string]any{})
	if r, err := eng.CheckArchitect(ctx, s.RunID); err != nil || r.Status != "READY" {
		t.Fatalf("CheckArchitect failed: resp=%+v err=%v", r, err)
	}
	if _, err := eng.VerifyFast(ctx, s.RunID); err != nil {
		t.Fatal(err)
	}

	// First VerifyFull pauses at NEEDS_BREAKING_APPROVAL without burning attempts.
	r1, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || r1.Status != "NEEDS_BREAKING_APPROVAL" {
		t.Fatalf("expected NEEDS_BREAKING_APPROVAL, got resp=%+v err=%v", r1, err)
	}

	// Empty reason is rejected.
	if _, err := eng.ApproveBreaking(ctx, s.RunID, "sql_migrations", "   ", "dev"); err == nil {
		t.Fatal("expected empty reason rejection")
	}

	// Valid waiver approves exact file digest and emits BREAKING_CHANGE_APPROVED.
	if _, err := eng.ApproveBreaking(ctx, s.RunID, "sql_migrations", "table unused since v1.0", "dev"); err != nil {
		t.Fatal(err)
	}
	r2, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || !r2.OK {
		t.Fatalf("expected VerifyFull PASS after waiver, got resp=%+v err=%v", r2, err)
	}

	// Evidence markdown surfaces the Approved Breaking Changes section.
	store, err := state.OpenExistingRunStore(eng.Git.RepoRoot, s.RunID)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := store.LoadOrRecover()
	if err != nil {
		t.Fatal(err)
	}
	ev, err := BuildEvidence(EvidenceInput{
		State: st, Authority: "LOCAL_INFORMATIVE", CommitSHA: "abcdef1234567", RTAMVersion: "1.5.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	md := RenderPREvidenceMarkdown(ev, nil)
	if !strings.Contains(md, "## Approved Breaking Changes") || !strings.Contains(md, "table unused since v1.0") {
		t.Fatalf("expected waiver in pr-evidence.md:\n%s", md)
	}

	// Editing the migration file immediately invalidates the waiver.
	if err := os.WriteFile(migFile, []byte("DROP TABLE legacy_tmp;\nDROP TABLE users;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.VerifyFast(ctx, s.RunID); err != nil {
		t.Fatal(err)
	}
	r3, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || r3.Status != "NEEDS_BREAKING_APPROVAL" {
		t.Fatalf("expected waiver invalidation after file edit, got resp=%+v err=%v", r3, err)
	}
}

func repoPathFromEngine(eng *Engine) string {
	return eng.Git.RepoRoot
}
