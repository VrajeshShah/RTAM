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
	if _, err := eng.ApproveUnified(ctx, s.RunID, r1.PendingApprovals[0].ApprovalID, "   ", "dev"); err == nil {
		t.Fatal("expected empty reason rejection")
	}

	// Valid waiver approves exact file digest and emits BREAKING_CHANGE_APPROVED.
	if _, err := eng.ApproveUnified(ctx, s.RunID, r1.PendingApprovals[0].ApprovalID, "table unused since v1.0", "dev"); err != nil {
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

func TestBreakingPolicyDenyHintAndOpenAPIApproveFlow(t *testing.T) {
	ctx := context.Background()
	var eng *Engine
	var repo string
	repo, eng = setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(fgCtx context.Context, _, _ string, _ int, cfg *config.RepoConfig) (map[string]string, error) {
			err := errors.New("OPENAPI_BREAKING_CHANGE: 6 changes: 4 error, 2 warning, 0 info")
			findings := ParseBreakingFindings(repoPathFromEngine(eng), cfg.Contracts.OpenAPI, err)
			if WaiverCoversFindings(ApprovedBreakingWaiversFromContext(fgCtx), findings) {
				return map[string]string{"contract_diffs": "PASS", "dast": "NOT_APPLICABLE"}, nil
			}
			return nil, err
		},
	})
	eng.Loaded.Config.Contracts.OpenAPI = "api/openapi.yaml"
	eng.Loaded.Config.Contracts.BreakingPolicy = "" // default deny
	if err := os.MkdirAll(filepath.Join(repo, "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "api", "openapi.yaml"), []byte("openapi: 3.0.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := eng.Start(ctx, StartOptions{Slug: "api-break", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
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

	// Explicit deny fails closed with an explicit contracts.breaking_policy hint.
	eng.Loaded.Config.Contracts.BreakingPolicy = "deny"
	rDeny, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || rDeny.Status != "FAIL" || rDeny.Reason != "FULL_GATE_FAILED" {
		t.Fatalf("expected fail-closed FULL_GATE_FAILED, got resp=%+v err=%v", rDeny, err)
	}
	if !strings.Contains(strings.Join(rDeny.DistilledErrors, "\n"), "contracts.breaking_policy") {
		t.Fatalf("expected breaking_policy hint in distilled errors, got %v", rDeny.DistilledErrors)
	}
	if err := validateBreakingApproval(eng.Git.RepoRoot, &eng.Loaded.Config, false, nil, state.ApprovalRequest{Scope: "breaking"}); err == nil || !strings.Contains(err.Error(), "BREAKING_POLICY_DENY") {
		t.Fatalf("expected BREAKING_POLICY_DENY, got %v", err)
	}
	// Unset breaking_policy defaults to "approve" locally and "deny" in CI.
	if got := EffectiveBreakingPolicy(&config.RepoConfig{}, false); got != "approve" {
		t.Fatalf("expected local default approve, got %q", got)
	}
	if got := EffectiveBreakingPolicy(&config.RepoConfig{}, true); got != "deny" {
		t.Fatalf("expected CI default deny, got %q", got)
	}
	eng.Loaded.Config.Contracts.BreakingPolicy = ""
	if _, err := eng.VerifyFast(ctx, s.RunID); err != nil {
		t.Fatal(err)
	}
	rNeed, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || rNeed.Status != "NEEDS_BREAKING_APPROVAL" || len(rNeed.PendingApprovals) != 1 {
		t.Fatalf("expected NEEDS_BREAKING_APPROVAL with approval card, got resp=%+v err=%v", rNeed, err)
	}
	if _, err := eng.ApproveUnified(ctx, s.RunID, rNeed.PendingApprovals[0].ApprovalID, "intentional property removal", "dev"); err != nil {
		t.Fatalf("ApproveUnified failed: %v", err)
	}
	rPass, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || !rPass.OK {
		t.Fatalf("expected VerifyFull PASS after OpenAPI waiver, got resp=%+v err=%v", rPass, err)
	}
}

func TestBreakingFingerprintInvariantAcrossContractsLaneWrapping(t *testing.T) {
	ctx := context.Background()
	rawOpenAPI := errors.New("OPENAPI_BREAKING_CHANGE: 6 changes: 4 error, 2 warning, 0 info\nerror - response-required-property-removed")
	rawSQL := errors.New("OPA_POLICY_VIOLATION (sql_migrations): FAIL - - main - db/001.sql: destructive DROP TABLE/COLUMN breaks N-1 rolling deploys")
	var eng *Engine
	var repo string
	repo, eng = setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(fgCtx context.Context, svcDir, _ string, _ int, cfg *config.RepoConfig) (map[string]string, error) {
			// Mirror cmd/rtam/hooks.go exactly: allowIfBreakingWaived checks the UNWRAPPED error,
			// while parallelLaneRunner.add wraps any remaining error with "contracts: ".
			waivers := ApprovedBreakingWaiversFromContext(fgCtx)
			unwrapped := ParseBreakingFindingsInDir(repoPathFromEngine(eng), svcDir, cfg.Contracts.OpenAPI, rawOpenAPI)
			if WaiverCoversFindings(waivers, unwrapped) {
				return map[string]string{"contracts": "PASS", "dast": "NOT_APPLICABLE"}, nil
			}
			return nil, errors.New("contracts: " + rawOpenAPI.Error())
		},
	})
	eng.Loaded.Config.Contracts.OpenAPI = "api/openapi.yaml"
	eng.Loaded.Config.Contracts.BreakingPolicy = "approve"
	if err := os.MkdirAll(filepath.Join(repo, "api"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "api", "openapi.yaml"), []byte("openapi: 3.0.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "db", "001.sql"), []byte("DROP TABLE old_t;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify both SQL and OpenAPI fingerprints match identically with or without "contracts: " wrapper
	// and even when another lane error is joined in the same output.
	f1 := ParseBreakingFindingsInDir(repo, repo, "api/openapi.yaml", rawOpenAPI)
	f2 := ParseBreakingFindingsInDir(repo, repo, "api/openapi.yaml", errors.New("contracts: "+rawOpenAPI.Error()+"\ndast: DAST_ZAP_FAIL: unrelated"))
	if len(f1) != 1 || len(f2) != 1 || f1[0].Fingerprint != f2[0].Fingerprint {
		t.Fatalf("OpenAPI fingerprint drifted across lane wrapping: %+v vs %+v", f1, f2)
	}
	s1 := ParseBreakingFindingsInDir(repo, repo, "", rawSQL)
	s2 := ParseBreakingFindingsInDir(repo, repo, "", errors.New("contracts: "+rawSQL.Error()))
	if len(s1) != 1 || len(s2) != 1 || s1[0].Fingerprint != s2[0].Fingerprint {
		t.Fatalf("SQL fingerprint drifted across lane wrapping: %+v vs %+v", s1, s2)
	}

	s, err := eng.Start(ctx, StartOptions{Slug: "wrap-match", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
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
	rNeed, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || rNeed.Status != "NEEDS_BREAKING_APPROVAL" {
		t.Fatalf("expected NEEDS_BREAKING_APPROVAL, got resp=%+v err=%v", rNeed, err)
	}
	if _, err := eng.ApproveUnified(ctx, s.RunID, rNeed.PendingApprovals[0].ApprovalID, "intentional breaking removal", "dev"); err != nil {
		t.Fatalf("ApproveUnified failed: %v", err)
	}
	rPass, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || !rPass.OK || rPass.Status != "PASS" {
		t.Fatalf("expected VerifyFull PASS after wrapped waiver, got resp=%+v err=%v", rPass, err)
	}
}
