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
	b, _ := json.MarshalIndent(doc, "", "  ")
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
	b, _ := json.MarshalIndent(doc, "", "  ")
	writeTestFile(t, path, string(b))
}

func TestEndToEndReadOnlyWorkflowAndPostCommitDrift(t *testing.T) {
	ctx := context.Background()
	hooks := gates.GateHooks{
		RunSecretScan: func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) {
			return 5, nil
		},
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS"}, nil
		},
	}
	repo, eng := setupTestEngine(t, hooks)

	// Stage 0.
	startResp, err := eng.Start(ctx, StartOptions{Slug: "add-feature", BaselineUnitTests: 5})
	if err != nil {
		t.Fatal(err)
	}

	// Stage 1 with blocking ambiguity -> blocks verify-fast until save-answers.
	writeValidImpactMap(t, startResp.RunDir, []map[string]any{
		{"id": "q1", "question": "Fail closed?", "options": []string{"A", "B"}},
	})
	archResp, err := eng.CheckArchitect(ctx, startResp.RunID)
	if err != nil || archResp.Status != "NEEDS_CLARIFICATION" {
		t.Fatalf("expected NEEDS_CLARIFICATION, got resp=%+v err=%v", archResp, err)
	}
	if _, err := eng.VerifyFast(ctx, startResp.RunID); err == nil || !strings.Contains(err.Error(), "CLARIFICATION_PENDING") {
		t.Fatalf("expected CLARIFICATION_PENDING, got %v", err)
	}

	ansPath := filepath.Join(t.TempDir(), "answers.json")
	writeTestFile(t, ansPath, `{"schema_version":1,"answers":[{"id":"q1","question":"Fail closed?","answer":"A"}]}`)
	if _, err := eng.SaveAnswers(ctx, startResp.RunID, ansPath); err != nil {
		t.Fatal(err)
	}

	// Stage 2 edit.
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 1 }\n")

	// Stage 3 fast gate.
	vfResp, err := eng.VerifyFast(ctx, startResp.RunID)
	if err != nil || !vfResp.OK {
		t.Fatalf("verify-fast failed: resp=%+v err=%v", vfResp, err)
	}

	// Stage 3.5 QA edits ONLY test_paths -> post-QA fast gates pass.
	writeTestFile(t, filepath.Join(repo, "qa_integration_test.go"), "package app\nimport \"testing\"\nfunc TestQA(t *testing.T) {}\n")
	vfullResp, err := eng.VerifyFull(ctx, startResp.RunID, nil)
	if err != nil || !vfullResp.OK {
		t.Fatalf("verify-full failed: resp=%+v err=%v", vfullResp, err)
	}

	// Stage 4 blind audits APPROVED with 1 NIT.
	writeVerdict(t, filepath.Join(startResp.RunDir, "spec-verdict.json"), "spec-auditor", "APPROVED", []map[string]any{
		{
			"severity":                "NIT",
			"category":                "Style",
			"file":                    "app.go",
			"line":                    2,
			"invariant_or_exploit":    "extract helper",
			"caller_mitigation_proof": "cosmetic",
		},
	})
	writeVerdict(t, filepath.Join(startResp.RunDir, "security-verdict.json"), "security-redteamer", "APPROVED", []map[string]any{})
	auditResp, err := eng.CheckAudit(ctx, startResp.RunID)
	if err != nil || !auditResp.OK {
		t.Fatalf("check-audit failed: resp=%+v err=%v", auditResp, err)
	}

	// Verify Stage 6 commit drift rejection: commit ONLY app.go (omitting qa_integration_test.go).
	runGitCmd(t, repo, "add", "app.go")
	runGitCmd(t, repo, "commit", "-m", "partial commit")
	vcBad, err := eng.VerifyCommit(ctx, startResp.RunID, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if vcBad.Status != "INVALIDATED" || vcBad.Reason != "COMMIT_MANIFEST_MISMATCH" {
		t.Fatalf("expected COMMIT_MANIFEST_MISMATCH, got %+v", vcBad)
	}

	// Re-verify on a fresh clean run with multiple WIP commits matching green_manifest exactly.
	runGitCmd(t, repo, "add", "qa_integration_test.go")
	runGitCmd(t, repo, "commit", "-m", "second wip commit")
	// Reset a new run from initial commit to prove multi-WIP net manifest matches green_manifest.
	baseSHA := runGitOutput(t, repo, "rev-parse", "HEAD~2")
	runGitCmd(t, repo, "reset", "--hard", baseSHA)

	start2, _ := eng.Start(ctx, StartOptions{Slug: "wip-net", BaselineUnitTests: 5})
	writeValidImpactMap(t, start2.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, start2.RunID)
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 2 }\n")
	_, _ = eng.VerifyFast(ctx, start2.RunID)
	writeTestFile(t, filepath.Join(repo, "qa_integration_test.go"), "package app\nimport \"testing\"\nfunc TestQA2(t *testing.T) {}\n")
	_, _ = eng.VerifyFull(ctx, start2.RunID, nil)
	writeVerdict(t, filepath.Join(start2.RunDir, "spec-verdict.json"), "spec-auditor", "APPROVED", []map[string]any{})
	writeVerdict(t, filepath.Join(start2.RunDir, "security-verdict.json"), "security-redteamer", "APPROVED", []map[string]any{})
	_, _ = eng.CheckAudit(ctx, start2.RunID)

	// Commit in 2 separate WIP commits.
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

	start, _ := eng.Start(ctx, StartOptions{Slug: "stage5-test", BaselineUnitTests: 5})
	writeValidImpactMap(t, start.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, start.RunID)
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 3 }\n")

	// Lockfile change triggers NEEDS_DEPENDENCY_APPROVAL and binds digest.
	writeTestFile(t, filepath.Join(repo, "go.mod"), "module example.com/app\ngo 1.27.5\n")
	depResp, err := eng.VerifyFast(ctx, start.RunID)
	if err != nil || depResp.Status != "NEEDS_DEPENDENCY_APPROVAL" {
		t.Fatalf("expected NEEDS_DEPENDENCY_APPROVAL, got resp=%+v err=%v", depResp, err)
	}
	if _, err := eng.ApproveDeps(ctx, start.RunID, depResp.LockfileDigest); err != nil {
		t.Fatal(err)
	}
	if resp, err := eng.VerifyFast(ctx, start.RunID); err != nil || !resp.OK {
		t.Fatalf("verify-fast after approve-deps failed: %+v %v", resp, err)
	}

	// QA touches app.go -> OWNERSHIP_VIOLATION without mutating repo; 2nd violation aborts.
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return 99 }\n")
	ownResp1, err := eng.VerifyFull(ctx, start.RunID, nil)
	if err != nil || ownResp1.Reason != "OWNERSHIP_VIOLATION" || ownResp1.NextStep != "steps/03-qa.md" {
		t.Fatalf("expected 1st OWNERSHIP_VIOLATION routing to QA, got %+v %v", ownResp1, err)
	}
	// File on disk must remain untouched by RTAM (read-only guarantee).
	appBytes, _ := os.ReadFile(filepath.Join(repo, "app.go"))
	if !strings.Contains(string(appBytes), "return 99") {
		t.Fatal("RTAM must not mutate repo files on OWNERSHIP_VIOLATION")
	}
	ownResp2, _ := eng.VerifyFull(ctx, start.RunID, nil)
	if ownResp2.Status != "ESCALATED" {
		t.Fatalf("expected 2nd OWNERSHIP_VIOLATION to abort with ESCALATED, got %+v", ownResp2)
	}

	// Stage 5 Trigger A + Trigger B + Stage 5 lockfile re-approval.
	runGitCmd(t, repo, "checkout", "--", "go.mod")
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 3 }\n")
	startB, _ := eng.Start(ctx, StartOptions{Slug: "trigger-ab", BaselineUnitTests: 5, AllowDirtyBaseline: true})
	writeValidImpactMap(t, startB.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, startB.RunID)
	if r, err := eng.VerifyFast(ctx, startB.RunID); err != nil || !r.OK {
		t.Fatalf("startB verify-fast failed: %+v %v", r, err)
	}
	if r, err := eng.VerifyFull(ctx, startB.RunID, nil); err != nil || !r.OK {
		t.Fatalf("startB verify-full failed: %+v %v", r, err)
	}

	// Initial Stage 4 blocker (Spec/Contract).
	writeVerdict(t, filepath.Join(startB.RunDir, "spec-verdict.json"), "spec-auditor", "CHANGES_REQUESTED", []map[string]any{
		{
			"severity":                "BLOCKER",
			"category":                "Spec / Contract",
			"file":                    "app.go",
			"line":                    2,
			"symbol":                  "Add",
			"invariant_or_exploit":    "off by one",
			"caller_mitigation_proof": "none",
		},
	})
	writeVerdict(t, filepath.Join(startB.RunDir, "security-verdict.json"), "security-redteamer", "APPROVED", []map[string]any{})
	ca1, err := eng.CheckAudit(ctx, startB.RunID)
	if err != nil || ca1.Status != "CHANGES_REQUESTED" || ca1.Attempt != 1 {
		t.Fatalf("expected round 1 CHANGES_REQUESTED, got %+v %v", ca1, err)
	}

	// Trigger A: 3 fast-gate failures in Stage 5 -> STAGE5_GATE_EXHAUSTED (does not fabricate findings).
	failFast = true
	for i := 1; i <= 2; i++ {
		r, _ := eng.VerifyFast(ctx, startB.RunID)
		if r.Status != "FAIL" || r.Attempt != i {
			t.Fatalf("expected FAIL attempt %d, got %+v", i, r)
		}
	}
	trigA, err := eng.VerifyFast(ctx, startB.RunID)
	if err != nil || trigA.Status != "STAGE5_GATE_EXHAUSTED" {
		t.Fatalf("expected STAGE5_GATE_EXHAUSTED, got %+v %v", trigA, err)
	}
	failFast = false

	// Trigger B: Pass fast/full in round 2, then introduce Security blocker -> AUDIT_REGRESSION.
	_, _ = eng.VerifyFast(ctx, startB.RunID)
	_, _ = eng.VerifyFull(ctx, startB.RunID, nil)
	writeVerdict(t, filepath.Join(startB.RunDir, "security-verdict.json"), "security-redteamer", "CHANGES_REQUESTED", []map[string]any{
		{
			"severity":                "BLOCKER",
			"category":                "Security / Data Integrity",
			"file":                    "app.go",
			"line":                    2,
			"symbol":                  "Add",
			"invariant_or_exploit":    "auth bypass",
			"caller_mitigation_proof": "none",
		},
	})
	trigB, err := eng.CheckAudit(ctx, startB.RunID)
	if err != nil || trigB.Reason != "AUDIT_REGRESSION" {
		t.Fatalf("expected AUDIT_REGRESSION, got %+v %v", trigB, err)
	}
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

	start, _ := eng.Start(ctx, StartOptions{Slug: "mid-gate-drift", BaselineUnitTests: 5})
	writeValidImpactMap(t, start.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, start.RunID)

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
	unitCount := 5
	failFull := false
	hooks := gates.GateHooks{
		RunSecretScan: func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) {
			return unitCount, nil
		},
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			if failFull {
				return nil, errors.New("integration assertion failed")
			}
			return map[string]string{"integration": "PASS"}, nil
		},
	}
	repo, eng := setupTestEngine(t, hooks)

	// 1. Policy tamper + suppression token (ignored in docs, blocked in Go code).
	s0, _ := eng.Start(ctx, StartOptions{Slug: "anticheat-test", BaselineUnitTests: 5})
	writeValidImpactMap(t, s0.RunDir, []map[string]any{})
	_, _ = eng.CheckArchitect(ctx, s0.RunID)

	// Docs mentioning suppression tokens must pass.
	writeTestFile(t, filepath.Join(repo, "README.md"), "Never use //nolint or nosemgrep.\n")
	// Tampering with rtam.yaml -> POLICY_TAMPER_DETECTED.
	writeTestFile(t, filepath.Join(repo, "rtam.yaml"), "schema_version: 1\nstack: go\nservice:\n  type: http-api\n  exposed_surfaces: [\"http\"]\ntest_paths: [\"**/*_test.go\"]\n")
	vfTamper, err := eng.VerifyFast(ctx, s0.RunID)
	if err != nil || vfTamper.Reason != "POLICY_TAMPER_DETECTED" {
		t.Fatalf("expected POLICY_TAMPER_DETECTED, got %+v %v", vfTamper, err)
	}
	runGitCmd(t, repo, "checkout", "--", "rtam.yaml")

	// Adding //nolint in .go -> SUPPRESSION_TOKEN_DETECTED.
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\n//nolint:all\nfunc Add(a, b int) int { return a + b }\n")
	vfSupp, err := eng.VerifyFast(ctx, s0.RunID)
	if err != nil || vfSupp.Reason != "SUPPRESSION_TOKEN_DETECTED" {
		t.Fatalf("expected SUPPRESSION_TOKEN_DETECTED, got %+v %v", vfSupp, err)
	}

	// Clean app.go -> pass verify-fast.
	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 4 }\n")
	if vfOK, err := eng.VerifyFast(ctx, s0.RunID); err != nil || !vfOK.OK {
		t.Fatalf("expected clean verify-fast pass, got %+v %v", vfOK, err)
	}

	// 2. Post-QA test-count floor drop in test_paths catches QA deleting tests.
	writeTestFile(t, filepath.Join(repo, "qa_test.go"), "package app\nimport \"testing\"\nfunc TestQA(t *testing.T) {}\n")
	unitCount = 3 // Dropped below baseline 5!
	vfDrop, err := eng.VerifyFull(ctx, s0.RunID, nil)
	if err != nil || vfDrop.Reason != "TEST_COUNT_FLOOR_VIOLATED" || vfDrop.NextStep != "steps/03-qa.md" {
		t.Fatalf("expected post-QA test floor violation (attempt 1), got %+v %v", vfDrop, err)
	}
	unitCount = 5

	// 3. Round-0 full_gate_attempts caps at 3 total attempts (attempt 3 escalates).
	failFull = true
	r2, err := eng.VerifyFull(ctx, s0.RunID, nil)
	if err != nil || r2.Status != "FAIL" || r2.Attempt != 2 {
		t.Fatalf("expected full_gate attempt 2 FAIL, got %+v %v", r2, err)
	}
	_, _ = eng.VerifyFast(ctx, s0.RunID)
	r3, err := eng.VerifyFull(ctx, s0.RunID, nil)
	if err != nil || r3.Status != "ESCALATED" || r3.Reason != "MAX_FULL_GATE_RETRIES_EXCEEDED" {
		t.Fatalf("expected MAX_FULL_GATE_RETRIES_EXCEEDED on attempt 3, got %+v %v", r3, err)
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
