package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func setupTestEngine(t *testing.T, hooks gates.GateHooks) (string, *Engine) {
	t.Helper()
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()
	runGitCmd(t, repo, "init")
	runGitCmd(t, repo, "config", "user.email", "dev@rtam.dev")
	runGitCmd(t, repo, "config", "user.name", "Dev")

	writeTestFile(t, filepath.Join(repo, ".gitignore"), ".env.test\nbin/\n")
	writeTestFile(t, filepath.Join(repo, "rtam.yaml"), `schema_version: 1
stack: go
service:
  type: http-api
  exposed_surfaces: ["http"]
protected_paths:
  - ".env.test"
test_paths:
  - "**/*_test.go"
risk_triggers:
  tier2_paths:
    - "auth/**"
  lockfiles:
    - "go.mod"
`)
	writeTestFile(t, filepath.Join(repo, "go.mod"), "module example.com/app\ngo 1.27\n")
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b }\n")
	writeTestFile(t, filepath.Join(repo, "app_test.go"), "package app\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\n")
	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "initial commit")
	writeTestFile(t, filepath.Join(repo, ".env.test"), "SECRET=local\n")

	ctx := context.Background()
	gc, err := state.NewGitClient(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := config.DiscoverAndLoad(repo, "", repo)
	if err != nil {
		t.Fatal(err)
	}
	return repo, &Engine{Git: gc, Loaded: loaded, Hooks: hooks}
}

func writeValidImpactMap(t *testing.T, runDir string, ambiguities []map[string]any) {
	t.Helper()
	doc := map[string]any{
		"schema_version":       1,
		"proposed_tier":        1,
		"target_files":         []string{"app.go"},
		"contracts_touched":    []string{},
		"downstream_callers":   []string{},
		"n1_deploy_invariants": []string{"backward compatible"},
		"non_functional_budgets": map[string]any{
			"max_query_count": 2,
		},
		"behavioral_acceptance_criteria": []map[string]string{
			{"given": "a", "when": "b", "then": "c"},
			{"given": "d", "when": "e", "then": "f"},
			{"given": "g", "when": "h", "then": "i"},
		},
		"blocking_ambiguities": ambiguities,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(runDir, "impact-map.json"), string(b))
}

func writeVerdict(t *testing.T, path, auditor, status string, findings []map[string]any) {
	t.Helper()
	doc := map[string]any{
		"schema_version": 1,
		"auditor":        auditor,
		"status":         status,
		"findings":       findings,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, string(b))
}

func TestEndToEndReadOnlyWorkflowAndPostCommitDrift(t *testing.T) {
	ctx := context.Background()
	hooks := gates.GateHooks{
		RunSecretScan:     func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) { return 5, nil },
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS"}, nil
		},
	}
	repo, eng := setupTestEngine(t, hooks)
	startResp, err := eng.Start(ctx, StartOptions{Slug: "add-feature", PreApproved: true, BaselineUnitTests: 5})
	if err != nil {
		t.Fatal(err)
	}
	runClarificationFlow(ctx, t, eng, startResp.RunID, startResp.RunDir)
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 1 }\n")
	if vfResp, err := eng.VerifyFast(ctx, startResp.RunID); err != nil || !vfResp.OK {
		t.Fatalf("verify-fast failed: resp=%+v err=%v", vfResp, err)
	}
	writeTestFile(t, filepath.Join(repo, "qa_integration_test.go"), "package app\nimport \"testing\"\nfunc TestQA(t *testing.T) {}\n")
	if vfullResp, err := eng.VerifyFull(ctx, startResp.RunID, nil); err != nil || !vfullResp.OK {
		t.Fatalf("verify-full failed: resp=%+v err=%v", vfullResp, err)
	}
	writeVerdict(t, filepath.Join(startResp.RunDir, "spec-verdict.json"), "spec-auditor", "APPROVED", []map[string]any{{
		"severity": "NIT", "category": "Style", "file": "app.go", "line": 2,
		"invariant_or_exploit": "extract helper", "caller_mitigation_proof": "cosmetic",
	}})
	writeVerdict(t, filepath.Join(startResp.RunDir, "security-verdict.json"), "security-redteamer", "APPROVED", []map[string]any{})
	if auditResp, err := eng.CheckAudit(ctx, startResp.RunID); err != nil || !auditResp.OK {
		t.Fatalf("check-audit failed: resp=%+v err=%v", auditResp, err)
	}
	assertPartialCommitInvalidated(ctx, t, eng, repo, startResp.RunID)
	assertMultiWIPCommitsAccepted(ctx, t, eng, repo)
}

func runClarificationFlow(ctx context.Context, t *testing.T, eng *Engine, runID, runDir string) {
	t.Helper()
	writeValidImpactMap(t, runDir, []map[string]any{{"id": "q1", "question": "Fail closed?", "options": []string{"A", "B"}}})
	if archResp, err := eng.CheckArchitect(ctx, runID); err != nil || archResp.Status != "NEEDS_CLARIFICATION" {
		t.Fatalf("expected NEEDS_CLARIFICATION, got resp=%+v err=%v", archResp, err)
	}
	if _, err := eng.VerifyFast(ctx, runID); err == nil || !strings.Contains(err.Error(), "CLARIFICATION_PENDING") {
		t.Fatalf("expected CLARIFICATION_PENDING, got %v", err)
	}
	ansPath := filepath.Join(t.TempDir(), "answers.json")
	writeTestFile(t, ansPath, `{"schema_version":1,"answers":[{"id":"q1","question":"Fail closed?","answer":"A"}]}`)
	if _, err := eng.SaveAnswers(ctx, runID, ansPath); err != nil {
		t.Fatal(err)
	}
}

func assertPartialCommitInvalidated(ctx context.Context, t *testing.T, eng *Engine, repo, runID string) {
	t.Helper()
	runGitCmd(t, repo, "add", "app.go")
	runGitCmd(t, repo, "commit", "-m", "partial commit")
	vcBad, err := eng.VerifyCommit(ctx, runID, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if vcBad.Status != "INVALIDATED" || vcBad.Reason != "COMMIT_MANIFEST_MISMATCH" {
		t.Fatalf("expected COMMIT_MANIFEST_MISMATCH, got %+v", vcBad)
	}
	runGitCmd(t, repo, "add", "qa_integration_test.go")
	runGitCmd(t, repo, "commit", "-m", "second wip commit")
	baseSHA := runGitOutput(t, repo, "rev-parse", "HEAD~2")
	runGitCmd(t, repo, "reset", "--hard", baseSHA)
}

func assertMultiWIPCommitsAccepted(ctx context.Context, t *testing.T, eng *Engine, repo string) {
	t.Helper()
	start2, err := eng.Start(ctx, StartOptions{Slug: "wip-net", PreApproved: true, BaselineUnitTests: 5})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, start2.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, start2.RunID)
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 2 }\n")
	_, _ = eng.VerifyFast(ctx, start2.RunID)
	writeTestFile(t, filepath.Join(repo, "qa_integration_test.go"), "package app\nimport \"testing\"\nfunc TestQA2(t *testing.T) {}\n")
	_, _ = eng.VerifyFull(ctx, start2.RunID, nil)
	writeVerdict(t, filepath.Join(start2.RunDir, "spec-verdict.json"), "spec-auditor", "APPROVED", []map[string]any{})
	writeVerdict(t, filepath.Join(start2.RunDir, "security-verdict.json"), "security-redteamer", "APPROVED", []map[string]any{})
	_, _ = eng.CheckAudit(ctx, start2.RunID)
	runGitCmd(t, repo, "add", "app.go")
	runGitCmd(t, repo, "commit", "-m", "wip 1")
	runGitCmd(t, repo, "add", "qa_integration_test.go")
	runGitCmd(t, repo, "commit", "-m", "wip 2")
	vcOK, err := eng.VerifyCommit(ctx, start2.RunID, "HEAD")
	if err != nil || !vcOK.OK || vcOK.Status != "COMPLETED" {
		t.Fatalf("expected COMPLETED across 2 WIP commits, got resp=%+v err=%v", vcOK, err)
	}
	if _, err := os.Stat(vcOK.EvidenceFile); err != nil {
		t.Fatalf("expected pr-evidence.md at %s: %v", vcOK.EvidenceFile, err)
	}
}

func TestQAOwnershipPostQAFastGateAndStage5Triggers(t *testing.T) {
	ctx := context.Background()
	failFast := false
	hooks := gates.GateHooks{
		RunSecretScan: func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) {
			if failFast {
				return 5, errors.New("compile error")
			}
			return 5, nil
		},
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS"}, nil
		},
	}
	repo, eng := setupTestEngine(t, hooks)
	verifyLockfileAndQAOwnership(ctx, t, eng, repo)
	verifyStage5TriggerAAndB(ctx, t, eng, repo, &failFast)
}

func verifyLockfileAndQAOwnership(ctx context.Context, t *testing.T, eng *Engine, repo string) {
	t.Helper()
	start, err := eng.Start(ctx, StartOptions{Slug: "stage5-test", PreApproved: true, BaselineUnitTests: 5})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, start.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, start.RunID)
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 3 }\n")
	writeTestFile(t, filepath.Join(repo, "go.mod"), "module example.com/app\ngo 1.27.5\n")
	depResp, err := eng.VerifyFast(ctx, start.RunID)
	if err != nil || depResp.Status != "NEEDS_APPROVAL" || depResp.Reason != "LOCKFILE_CHANGED" || len(depResp.PendingApprovals) != 1 {
		t.Fatalf("expected NEEDS_APPROVAL (LOCKFILE_CHANGED), got resp=%+v err=%v", depResp, err)
	}
	if _, err := eng.ApproveUnified(ctx, start.RunID, depResp.PendingApprovals[0].ApprovalID, "approved dependency bump", "dev"); err != nil {
		t.Fatal(err)
	}
	if resp, err := eng.VerifyFast(ctx, start.RunID); err != nil || !resp.OK {
		t.Fatalf("verify-fast after approve failed: %+v %v", resp, err)
	}
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return 99 }\n")
	ownResp1, err := eng.VerifyFull(ctx, start.RunID, nil)
	if err != nil || ownResp1.Reason != "OWNERSHIP_VIOLATION" || ownResp1.NextStep != "steps/03-qa.md" {
		t.Fatalf("expected 1st OWNERSHIP_VIOLATION routing to QA, got %+v %v", ownResp1, err)
	}
	if appBytes, rerr := os.ReadFile(filepath.Join(repo, "app.go")); rerr != nil || !strings.Contains(string(appBytes), "return 99") {
		t.Fatal("RTAM must not mutate repo files on OWNERSHIP_VIOLATION")
	}
	if ownResp2, oerr := eng.VerifyFull(ctx, start.RunID, nil); oerr != nil || ownResp2.Status != "ESCALATED" {
		t.Fatalf("expected 2nd OWNERSHIP_VIOLATION to abort with ESCALATED, got %+v (%v)", ownResp2, oerr)
	}
}

func verifyStage5TriggerAAndB(ctx context.Context, t *testing.T, eng *Engine, repo string, failFast *bool) {
	t.Helper()
	runID, runDir := startStage5Round1(ctx, t, eng, repo)
	*failFast = true
	for i := 1; i <= 2; i++ {
		if r, verr := eng.VerifyFast(ctx, runID); verr != nil || r.Status != "FAIL" || r.Attempt != i {
			t.Fatalf("expected FAIL attempt %d, got %+v (%v)", i, r, verr)
		}
	}
	if trigA, err := eng.VerifyFast(ctx, runID); err != nil || trigA.Status != "STAGE5_GATE_EXHAUSTED" {
		t.Fatalf("expected STAGE5_GATE_EXHAUSTED, got %+v %v", trigA, err)
	}
	*failFast = false
	_, _ = eng.VerifyFast(ctx, runID)
	_, _ = eng.VerifyFull(ctx, runID, nil)
	writeVerdict(t, filepath.Join(runDir, "security-verdict.json"), "security-redteamer", "CHANGES_REQUESTED", []map[string]any{{
		"severity": "BLOCKER", "category": "Security / Data Integrity", "file": "app.go", "line": 2,
		"symbol": "Add", "invariant_or_exploit": "auth bypass", "caller_mitigation_proof": "none",
	}})
	if trigB, err := eng.CheckAudit(ctx, runID); err != nil || trigB.Reason != "AUDIT_REGRESSION" {
		t.Fatalf("expected AUDIT_REGRESSION, got %+v %v", trigB, err)
	}
}

func startStage5Round1(ctx context.Context, t *testing.T, eng *Engine, repo string) (string, string) {
	t.Helper()
	runGitCmd(t, repo, "checkout", "--", "go.mod")
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 3 }\n")
	startB, err := eng.Start(ctx, StartOptions{Slug: "trigger-ab", PreApproved: true, BaselineUnitTests: 5, AllowDirtyBaseline: true})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, startB.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, startB.RunID)
	if r, err := eng.VerifyFast(ctx, startB.RunID); err != nil || !r.OK {
		t.Fatalf("startB verify-fast failed: %+v %v", r, err)
	}
	if r, err := eng.VerifyFull(ctx, startB.RunID, nil); err != nil || !r.OK {
		t.Fatalf("startB verify-full failed: %+v %v", r, err)
	}
	writeVerdict(t, filepath.Join(startB.RunDir, "spec-verdict.json"), "spec-auditor", "CHANGES_REQUESTED", []map[string]any{{
		"severity": "BLOCKER", "category": "Spec / Contract", "file": "app.go", "line": 2,
		"symbol": "Add", "invariant_or_exploit": "off by one", "caller_mitigation_proof": "none",
	}})
	writeVerdict(t, filepath.Join(startB.RunDir, "security-verdict.json"), "security-redteamer", "APPROVED", []map[string]any{})
	if ca1, err := eng.CheckAudit(ctx, startB.RunID); err != nil || ca1.Status != "CHANGES_REQUESTED" || ca1.Attempt != 1 {
		t.Fatalf("expected round 1 CHANGES_REQUESTED, got %+v %v", ca1, err)
	}
	return startB.RunID, startB.RunDir
}

func TestMidGateSourceMutationAndProtectedInputDrift(t *testing.T) {
	ctx := context.Background()
	var repoRef string
	hooks := gates.GateHooks{
		RunSecretScan: func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) {
			// Simulate a custom command writing an untracked artifact inside repo.
			writeTestFile(t, filepath.Join(repoRef, "stray-report.xml"), "<xml/>")
			return 5, nil
		},
	}
	repo, eng := setupTestEngine(t, hooks)
	repoRef = repo

	start, err := eng.Start(ctx, StartOptions{Slug: "mid-gate-drift", PreApproved: true, BaselineUnitTests: 5})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, start.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, start.RunID); err != nil {
		t.Fatal(err)
	}

	if _, err := eng.VerifyFast(ctx, start.RunID); err == nil || !strings.Contains(err.Error(), "SOURCE_MUTATED_MID_GATE") {
		t.Fatalf("expected SOURCE_MUTATED_MID_GATE, got %v", err)
	}
	_ = os.Remove(filepath.Join(repo, "stray-report.xml"))

	// Protected input drift (.env.test mutated mid-run) -> PROTECTED_INPUT_DRIFT.
	writeTestFile(t, filepath.Join(repo, ".env.test"), "SECRET=mutated\n")
	if _, err := eng.VerifyFast(ctx, start.RunID); err == nil || !strings.Contains(err.Error(), "PROTECTED_INPUT_DRIFT") {
		t.Fatalf("expected PROTECTED_INPUT_DRIFT, got %v", err)
	}
}

func TestFullGateBudgetPolicyTamperAndPostQAFloor(t *testing.T) {
	ctx := context.Background()
	unitCount, failFull := 5, false
	hooks := gates.GateHooks{
		RunSecretScan:     func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) { return unitCount, nil },
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			if failFull {
				return nil, errors.New("integration assertion failed")
			}
			return map[string]string{"integration": "PASS"}, nil
		},
	}
	repo, eng := setupTestEngine(t, hooks)
	s0, err := eng.Start(ctx, StartOptions{Slug: "anticheat-test", PreApproved: true, BaselineUnitTests: 5})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s0.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, s0.RunID)
	assertAntiCheatChecks(ctx, t, eng, repo, s0.RunID)

	writeTestFile(t, filepath.Join(repo, "qa_test.go"), "package app\nimport \"testing\"\nfunc TestQA(t *testing.T) {}\n")
	unitCount = 3
	if vfDrop, err := eng.VerifyFull(ctx, s0.RunID, nil); err != nil || vfDrop.Reason != "TEST_COUNT_FLOOR_VIOLATED" || vfDrop.NextStep != "steps/03-qa.md" {
		t.Fatalf("expected post-QA test floor violation (attempt 1), got %+v %v", vfDrop, err)
	}
	unitCount, failFull = 5, true
	if r2, err := eng.VerifyFull(ctx, s0.RunID, nil); err != nil || r2.Status != "FAIL" || r2.Attempt != 2 {
		t.Fatalf("expected full_gate attempt 2 FAIL, got %+v %v", r2, err)
	}
	_, _ = eng.VerifyFast(ctx, s0.RunID)
	if r3, err := eng.VerifyFull(ctx, s0.RunID, nil); err != nil || r3.Status != "ESCALATED" || r3.Reason != "MAX_FULL_GATE_RETRIES_EXCEEDED" {
		t.Fatalf("expected MAX_FULL_GATE_RETRIES_EXCEEDED on attempt 3, got %+v %v", r3, err)
	}
}

func assertAntiCheatChecks(ctx context.Context, t *testing.T, eng *Engine, repo, runID string) {
	t.Helper()
	nolintTok := "//" + "nolint"
	sgTok := "no" + "semgrep"
	writeTestFile(t, filepath.Join(repo, "README.md"), "Never use "+nolintTok+" or "+sgTok+".\n")
	writeTestFile(t, filepath.Join(repo, "rtam.yaml"), "schema_version: 1\nstack: go\nservice:\n  type: http-api\n  exposed_surfaces: [\"http\"]\ntest_paths: [\"**/*_test.go\"]\n")
	if vfTamper, err := eng.VerifyFast(ctx, runID); err != nil || vfTamper.Status != "NEEDS_APPROVAL" || vfTamper.Reason != "APPROVAL_REQUIRED_CONFIG" {
		t.Fatalf("expected NEEDS_APPROVAL (APPROVAL_REQUIRED_CONFIG), got %+v %v", vfTamper, err)
	}
	runGitCmd(t, repo, "checkout", "--", "rtam.yaml")
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n"+nolintTok+":all\nfunc Add(a, b int) int { return a + b }\n")
	if vfSupp, err := eng.VerifyFast(ctx, runID); err != nil || vfSupp.Reason != "SUPPRESSION_TOKEN_DETECTED" {
		t.Fatalf("expected SUPPRESSION_TOKEN_DETECTED, got %+v %v", vfSupp, err)
	}
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 4 }\n")
	if vfOK, err := eng.VerifyFast(ctx, runID); err != nil || !vfOK.OK {
		t.Fatalf("expected clean verify-fast pass, got %+v %v", vfOK, err)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

func runGitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func writeTestFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
