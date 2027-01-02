package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/epic"
	"github.com/rtam-dev/rtam/internal/state"
)

func TestEpicCommandLifecycle(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	repoA := t.TempDir()
	runGitCmd(t, repoA, "init", "-b", "main")
	runGitCmd(t, repoA, "config", "user.email", "t@rtam.dev")
	runGitCmd(t, repoA, "config", "user.name", "Test")
	writeCLIFile(t, filepath.Join(repoA, "README.md"), "# repoA\n")
	runGitCmd(t, repoA, "add", "README.md")
	runGitCmd(t, repoA, "commit", "-m", "init")

	if err := cmdEpic(ctx, []string{"help"}); err != nil {
		t.Fatalf("epic help failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"list"}); err != nil {
		t.Fatalf("epic list empty failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"start", "--slug", "cwd-default", "--title", "CWD Default", "--json"}); err != nil {
		t.Fatalf("epic start default repo failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"start", "--slug", "cwd-text", "--title", "CWD Text"}); err != nil {
		t.Fatalf("epic start text failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"bogus"}); err == nil {
		t.Fatal("expected error for unknown epic step")
	}

	ep, _, err := epic.Create("rollout-test", "Rollout Test", []string{repoA})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdEpic(ctx, []string{"plan", "--epic-id", ep.EpicID, "--id", "M1", "--title", "Step 1", "--repo", repoA}); err != nil {
		t.Fatalf("epic plan failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"list", "--json"}); err != nil {
		t.Fatalf("epic list failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"bind", "--epic-id", "rollout-test", "--id", "M1", "--run-id", "20261229-abcdef123456"}); err != nil {
		t.Fatalf("epic bind by slug failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"list"}); err != nil {
		t.Fatalf("epic list text failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"bind", "--epic-id", "missing-slug", "--id", "M1", "--run-id", "r1"}); err == nil {
		t.Fatal("expected bind error for missing epic")
	}
	if err := cmdEpic(ctx, []string{"bind", "--epic-id", "rollout-test", "--id", "NOPE", "--run-id", "r1"}); err == nil {
		t.Fatal("expected bind error for missing milestone")
	}
	if err := cmdEpic(ctx, []string{"next", "--epic-id", ep.EpicID, "--json"}); err != nil {
		t.Fatalf("epic next failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"check", "--epic-id", ep.EpicID, "--json"}); err != nil {
		t.Fatalf("epic check failed: %v", err)
	}
	if err := cmdEpic(ctx, []string{"status", "--epic-id", ep.EpicID, "--json"}); err != nil {
		t.Fatalf("epic status failed: %v", err)
	}
	// Seed a COMPLETED run so strict epic complete passes without --force.
	store, err := state.OpenRunStore(repoA, "20261229-abcdef123456")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendEvent("RUN_STARTED", map[string]any{
		"schema_version": 1, "run_id": store.RunID, "repo_id": store.RepoID,
		"base_sha": "1111111", "service_rel_dir": ".", "slug": "m1",
		"tier": 1, "status": "RUNNING", "architect": "GREEN",
		"verify_fast": "GREEN", "verify_full": "GREEN", "audit": "GREEN",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendEvent("STATE_PATCH", map[string]any{
		"status": "COMPLETED", "commit_sha": "2222222abcdef",
	}); err != nil {
		t.Fatal(err)
	}
	evPath := filepath.Join(store.RunDir, "pr-evidence.md")
	writeCLIFile(t, evPath, "# evidence\n")
	if err := cmdEpic(ctx, []string{"complete", "--epic-id", ep.EpicID, "--id", "M1", "--run-id", store.RunID, "--commit", "2222222", "--evidence", evPath}); err != nil {
		t.Fatalf("epic complete failed: %v", err)
	}
	if err := checkEpicCommitMatch(store.RunID, "2222222abcdef", "222"); err == nil || !strings.Contains(err.Error(), "EPIC_COMMIT_TOO_SHORT") {
		t.Fatalf("expected EPIC_COMMIT_TOO_SHORT, got %v", err)
	}
	if err := checkEpicCommitMatch(store.RunID, "2222222abcdef", "9999999"); err == nil || !strings.Contains(err.Error(), "EPIC_COMMIT_MISMATCH") {
		t.Fatalf("expected EPIC_COMMIT_MISMATCH, got %v", err)
	}
	outMD := filepath.Join(t.TempDir(), "epic-evidence.md")
	if err := cmdEpic(ctx, []string{"evidence", "--epic-id", ep.EpicID, "--output", outMD}); err != nil {
		t.Fatalf("epic evidence failed: %v", err)
	}
	if raw, rerr := os.ReadFile(outMD); rerr != nil || !strings.Contains(string(raw), "Rollout Test") {
		t.Fatalf("expected epic evidence markdown, err=%v raw=%q", rerr, string(raw))
	}
}

func TestWikiScopeRetroContextAndResumeCommands(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	repo := t.TempDir()
	runGitCmd(t, repo, "init", "-b", "main")
	runGitCmd(t, repo, "config", "user.email", "t@rtam.dev")
	runGitCmd(t, repo, "config", "user.name", "Test")
	writeCLIFile(t, filepath.Join(repo, "rtam.yaml"), "schema_version: 1\nstack: go\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"**/*_test.go\"]\n")
	writeCLIFile(t, filepath.Join(repo, "main.go"), "package main\nfunc main() {}\n")
	runGitCmd(t, repo, "add", ".")
	runGitCmd(t, repo, "commit", "-m", "init")

	if err := cmdWiki(ctx, []string{"add", "--root", repo, "--topic", "smoke", "--title", "Note 1", "--body", "Keep timeouts explicit.", "--cues", "go,smoke", "--run-id", "run-1", "--outcome", "1 -> 0"}); err != nil {
		t.Fatalf("wiki add failed: %v", err)
	}
	if err := cmdWiki(ctx, []string{"show", "--root", repo, "--json"}); err != nil {
		t.Fatalf("wiki show failed: %v", err)
	}
	if err := cmdWiki(ctx, []string{"lint", "--root", repo, "--json"}); err != nil {
		t.Fatalf("wiki lint failed: %v", err)
	}
	if err := cmdWiki(ctx, []string{"invalid"}); err == nil {
		t.Fatal("expected error for unknown wiki action")
	}

	eng, err := loadEngine(ctx, repo, false)
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.OpenRunStore(repo, "20261229-fedcba654321")
	if err != nil {
		t.Fatal(err)
	}
	headSHA, err := eng.Git.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendEvent("RUN_STARTED", map[string]any{
		"schema_version": 1, "run_id": store.RunID, "repo_id": store.RepoID,
		"base_sha": headSHA, "service_rel_dir": ".", "slug": "v181",
		"tier": 1, "status": "RUNNING", "architect": "GREEN",
		"verify_fast": "PENDING", "verify_full": "PENDING", "audit": "PENDING",
	}); err != nil {
		t.Fatal(err)
	}
	writeCLIFile(t, filepath.Join(store.RunDir, "impact-map.json"), `{"schema_version":1,"proposed_tier":1,"target_files":["main.go"],"contracts_touched":[],"downstream_callers":[],"n1_deploy_invariants":["n/a"],"non_functional_budgets":{"timeout_ms":1000},"behavioral_acceptance_criteria":[{"given":"a","when":"b","then":"c"},{"given":"d","when":"e","then":"f"},{"given":"g","when":"h","then":"i"}],"blocking_ambiguities":[]}`)

	if err := cmdScopeAdd(ctx, []string{"--run-id", store.RunID, "--files", "helper.go", "--reason", "needed helper", "--root", repo, "--json"}); err != nil {
		t.Fatalf("scope-add failed: %v", err)
	}
	if err := cmdContext(ctx, []string{"--run-id", store.RunID, "--root", repo, "--json"}); err != nil {
		t.Fatalf("context failed: %v", err)
	}
	if err := cmdRetro(ctx, []string{"--root", repo, "--compare-harness", "--json"}); err != nil {
		t.Fatalf("retro --compare-harness failed: %v", err)
	}
	dirA, dirB := t.TempDir(), t.TempDir()
	writeCLIFile(t, filepath.Join(dirA, "report.json"), `{"status":"FAIL"}`)
	writeCLIFile(t, filepath.Join(dirB, "report.json"), `{"status":"PASS"}`)
	if err := cmdProbeCompare(ctx, []string{"--a", dirA, "--b", dirB, "--json"}); err != nil {
		t.Fatalf("probe-compare failed: %v", err)
	}
	if err := cmdProbeCompare(ctx, []string{}); err == nil {
		t.Fatal("expected error for missing --a/--b in probe-compare")
	}
	if err := cmdTune(ctx, []string{"--dast-timeout", "600", "--startup-timeout", "120", "--dast-memory", "2g", "--mutation-timeout", "900", "--json"}); err != nil {
		t.Fatalf("tune set failed: %v", err)
	}
	if err := cmdTune(ctx, []string{"--show"}); err != nil {
		t.Fatalf("tune show failed: %v", err)
	}
	if err := cmdTune(ctx, []string{"--reset", "--json"}); err != nil {
		t.Fatalf("tune reset failed: %v", err)
	}
	if err := cmdTune(ctx, []string{"--reset"}); err != nil {
		t.Fatalf("tune reset text failed: %v", err)
	}
	if err := cmdTune(ctx, []string{"--dast-timeout", "9999"}); err == nil {
		t.Fatal("expected tune error on out-of-range dast-timeout")
	}
	if err := cmdTelemetry(ctx, []string{"--root", repo, "--run-id", store.RunID, "--stage", "architect", "--tokens", "12000", "--duration-ms", "1500", "--outcome", "READY", "--json"}); err != nil {
		t.Fatalf("telemetry json failed: %v", err)
	}
	if err := cmdTelemetry(ctx, []string{"--root", repo, "--stage", "developer", "--tokens", "8000"}); err != nil {
		t.Fatalf("telemetry text failed: %v", err)
	}
	if err := cmdContext(ctx, []string{"--run-id", store.RunID, "--root", repo}); err != nil {
		t.Fatalf("context text failed: %v", err)
	}
	if err := cmdRetro(ctx, []string{"--root", repo}); err != nil {
		t.Fatalf("retro text failed: %v", err)
	}
	if err := cmdTelemetry(ctx, []string{"--root", repo}); err == nil {
		t.Fatal("expected error for missing --stage in telemetry")
	}
	if err := cmdTelemetry(ctx, []string{"--root", repo, "--stage", "x", "--tokens", "-1"}); err == nil {
		t.Fatal("expected error for negative --tokens in telemetry")
	}
	// Non-escalated resume returns RUN_NOT_ESCALATED cleanly.
	if err := cmdResume(ctx, []string{"--run-id", store.RunID, "--root", repo, "--json"}); err == nil || !strings.Contains(err.Error(), "RUN_NOT_ESCALATED") {
		t.Fatalf("expected RUN_NOT_ESCALATED, got %v", err)
	}
	// Missing --run-id validation.
	if err := cmdResume(ctx, []string{}); err == nil {
		t.Fatal("expected error for missing --run-id in resume")
	}
	if actor := currentActorName(); actor == "" {
		t.Fatal("expected non-empty currentActorName")
	}
	if actor := currentOSActor(); actor == "" {
		t.Fatal("expected non-empty currentOSActor")
	}
}
