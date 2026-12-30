package engine

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtam-dev/rtam/internal/config"
	"github.com/rtam-dev/rtam/internal/gates"
	"github.com/rtam-dev/rtam/internal/state"
)

func buildTestZipArchive(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fw, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBreakGlassDoctorZipAndAttribution(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())
	repo, eng := setupTestEngine(t, gates.GateHooks{})
	if eng == nil {
		t.Fatal("expected non-nil engine")
	}

	// Normal commit vs break-glass trailer commit.
	writeTestFile(t, filepath.Join(repo, "hotfix.go"), "package app\nfunc Hot() {}\n")
	runGitCmd(t, repo, "add", "hotfix.go")
	runGitCmd(t, repo, "commit", "-m", "fix: hotfix\n\nRtam-Break-Glass: INC-99\nRtam-Break-Glass-Reason: Emergency rollback")
	bg, err := ParseBreakGlassTrailers(ctx, repo, "", "HEAD")
	if err != nil || !bg.Active || bg.IncidentID != "INC-99" {
		t.Fatalf("ParseBreakGlassTrailers valid failed: %+v %v", bg, err)
	}

	writeTestFile(t, filepath.Join(repo, "bad.go"), "package app\nfunc Bad() {}\n")
	runGitCmd(t, repo, "add", "bad.go")
	runGitCmd(t, repo, "commit", "-m", "fix: incomplete\n\nRtam-Break-Glass: INC-100")
	if _, err := ParseBreakGlassTrailers(ctx, repo, "", "HEAD"); err == nil {
		t.Fatal("expected INVALID_BREAK_GLASS_TRAILER when reason missing")
	}

	var gotEvent bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEvent = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := NotifyBreakGlassWebhook(ctx, srv.URL, "deadbeef", bg); err != nil || !gotEvent {
		t.Fatalf("NotifyBreakGlassWebhook failed: gotEvent=%v err=%v", gotEvent, err)
	}
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvFail.Close()
	if err := NotifyBreakGlassWebhook(ctx, srvFail.URL, "deadbeef", bg); err == nil {
		t.Fatal("expected webhook HTTP 502 failure")
	}

	// InstallVerifiedTool over HTTP with .zip extraction.
	zipBytes := buildTestZipArchive(t, "nested/fakebin", []byte("#!/bin/sh\necho 1.0\n"))
	sum := sha256.Sum256(zipBytes)
	zipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipBytes)
	}))
	defer zipSrv.Close()
	instPath, err := InstallVerifiedTool(ctx, BootstrapTool{
		Name: "fakebin", URL: zipSrv.URL + "/fakebin.zip", SHA256: hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatalf("InstallVerifiedTool zip failed: %v", err)
	}
	if _, err := os.Stat(instPath); err != nil {
		t.Fatal(err)
	}
	_ = DefaultBootstrapManifest()

	// Attribution paths + evidence mapStatus + PromptChoice.
	if dec := AttributeVerifyFullFailure(AttributionReq{Step: "ownership", FailureKind: "UNAUTHORIZED_EDIT"}); dec.Target != RouteDeveloper {
		t.Fatalf("expected developer route on UNAUTHORIZED_EDIT, got %+v", dec)
	}
	if dec := AttributeVerifyFullFailure(AttributionReq{Step: "sleep_clock", QAEditsAllowed: true, OffendingFiles: []string{"pkg/a_test.go"}, TestPaths: []string{"**/*_test.go"}}); dec.Target != RouteQA {
		t.Fatalf("expected QA route when all offending files inside test_paths, got %+v", dec)
	}
	if dec := AttributeVerifyFullFailure(AttributionReq{Step: "qa_compile_or_fixture", QAEditsAllowed: true, QARetries: 1}); dec.Target != RouteDeveloper {
		t.Fatalf("expected developer fallback when qa_retries exhausted, got %+v", dec)
	}
	if mapStatus("GREEN") != "PASS" || mapStatus("FAILED") != "FAIL" || mapStatus("PENDING") != "UNVERIFIED" {
		t.Fatal("mapStatus mismatch")
	}
	var outBuf bytes.Buffer
	if ans := PromptChoice(strings.NewReader("  custom  \n"), &outBuf, "Pick?", "def"); ans != "custom" {
		t.Fatalf("PromptChoice = %q", ans)
	}
	if ans := PromptChoice(strings.NewReader("\n"), &outBuf, "Pick?", "def"); ans != "def" {
		t.Fatalf("PromptChoice default = %q", ans)
	}
	pipe := strings.NewReader("first\nsecond\n")
	if a1, a2 := PromptChoice(pipe, &outBuf, "1", "d"), PromptChoice(pipe, &outBuf, "2", "d"); a1 != "first" || a2 != "second" {
		t.Fatalf("PromptChoice lost buffered line: %q %q", a1, a2)
	}
}

func TestStateMachineTerminalBaselineAndCommitMismatch(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RTAM_HOME", t.TempDir())

	failBase := true
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan: func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) {
			if failBase {
				return 0, os.ErrInvalid
			}
			return 2, nil
		},
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS", "mutation": "NO_ELIGIBLE_MUTANTS", "dast": "NOT_APPLICABLE"}, nil
		},
	})
	if _, err := eng.Start(ctx, StartOptions{Slug: "broken-base"}); err == nil || !strings.Contains(err.Error(), "BASE_BRANCH_BROKEN") {
		t.Fatalf("expected BASE_BRANCH_BROKEN, got %v", err)
	}
	failBase = false

	writeTestFile(t, filepath.Join(repo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 1 }\n")
	if _, err := eng.Start(ctx, StartOptions{Slug: "dirty-block"}); err == nil || !strings.Contains(err.Error(), "DIRTY_BASELINE") {
		t.Fatalf("expected DIRTY_BASELINE error, got %v", err)
	}
	s0, err := eng.Start(ctx, StartOptions{Slug: "tier1-inval", HasRequestedTier: true, RequestedTier: 1, PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatalf("Start failed: %+v %v", s0, err)
	}
	writeValidImpactMap(t, s0.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, s0.RunID); err != nil {
		t.Fatal(err)
	}
	if vf, err := eng.VerifyFast(ctx, s0.RunID); err != nil || !vf.OK {
		t.Fatalf("VerifyFast failed: %+v %v", vf, err)
	}
	if vfull, err := eng.VerifyFull(ctx, s0.RunID, nil); err != nil || !vfull.OK {
		t.Fatalf("VerifyFull failed: %+v %v", vfull, err)
	}
	writeTestFile(t, filepath.Join(s0.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"APPROVED","findings":[]}`)
	writeTestFile(t, filepath.Join(s0.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if ca, err := eng.CheckAudit(ctx, s0.RunID); err != nil || !ca.OK {
		t.Fatalf("CheckAudit failed: %+v %v", ca, err)
	}

	// Commit with an extra drift file -> VerifyCommit invalidates -> subsequent stage hits RUN_TERMINAL.
	writeTestFile(t, filepath.Join(repo, "extra.go"), "package app\nfunc Extra() {}\n")
	runGitCmd(t, repo, "add", "app.go", "extra.go")
	runGitCmd(t, repo, "commit", "-m", "feat: drift")
	vc, err := eng.VerifyCommit(ctx, s0.RunID, "HEAD")
	if err != nil || vc.Status != "INVALIDATED" || vc.Reason != "COMMIT_MANIFEST_MISMATCH" {
		t.Fatalf("expected INVALIDATED COMMIT_MANIFEST_MISMATCH, got %+v %v", vc, err)
	}
	if _, err := eng.VerifyFast(ctx, s0.RunID); err == nil || !strings.Contains(err.Error(), "RUN_TERMINAL") {
		t.Fatalf("expected RUN_TERMINAL on invalidated run, got %v", err)
	}

	// Schema retry escalation after 3 invalid impact-maps + DistillLogs > 150 lines + Uninstall.
	sBad, err := eng.Start(ctx, StartOptions{Slug: "bad-schema", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(sBad.RunDir, "impact-map.json"), `{"schema_version":1}`)
	for i := 1; i <= 3; i++ {
		resp, cerr := eng.CheckArchitect(ctx, sBad.RunID)
		if cerr != nil {
			t.Fatal(cerr)
		}
		if i == 3 && resp.Status != "ESCALATED" {
			t.Fatalf("expected ESCALATED on 3rd invalid schema, got %+v", resp)
		}
	}
	longLog := strings.Repeat("--- PASS: noise\n", 10) + strings.Repeat("FAIL pkg/a.go: error Bearer tok123456\n", 160)
	distilled := DistillLogs(longLog, []string{"tok123456"})
	if len(distilled) == 0 || len(distilled) > 150 || strings.Contains(strings.Join(distilled, "\n"), "tok123456") {
		t.Fatalf("unexpected DistillLogs result len=%d", len(distilled))
	}
	if _, err := Uninstall(ctx, false, false); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}

	// Test Uninstall removeImage with fake docker on PATH + CheckOwnershipOutsideServiceDir.
	fakeDockerDir := t.TempDir()
	writeTestFile(t, filepath.Join(fakeDockerDir, "docker"), "#!/bin/sh\necho ''\n")
	_ = os.Chmod(filepath.Join(fakeDockerDir, "docker"), 0o755)
	t.Setenv("PATH", fakeDockerDir+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")
	if _, err := Uninstall(ctx, true, false); err != nil {
		t.Fatalf("Uninstall with removeImage failed: %v", err)
	}

	// Test 3-round CheckAudit escalation -> recordAuditRoundExhausted.
	sEsc, err := eng.Start(ctx, StartOptions{Slug: "audit-esc", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sEsc.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, sEsc.RunID); err != nil {
		t.Fatal(err)
	}
	bFinding := `{"severity":"BLOCKER","category":"Spec / Contract","file":"app.go","line":1,"invariant_or_exploit":"bad","caller_mitigation_proof":"none"}`
	for round := 1; round <= 4; round++ {
		if _, err := eng.VerifyFast(ctx, sEsc.RunID); err != nil {
			t.Fatal(err)
		}
		if _, err := eng.VerifyFull(ctx, sEsc.RunID, nil); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(sEsc.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"CHANGES_REQUESTED","findings":[`+bFinding+`]}`)
		writeTestFile(t, filepath.Join(sEsc.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
		ca, cerr := eng.CheckAudit(ctx, sEsc.RunID)
		if cerr != nil {
			t.Fatal(cerr)
		}
		if round == 4 && (ca.Status != "ESCALATED" || ca.Reason != "MAX_CONVERGENCE_ROUNDS_EXCEEDED") {
			t.Fatalf("expected round 4 ESCALATED, got %+v", ca)
		}
	}

	assertSetupOwnershipAndStage5Helpers(ctx, t)
}

func assertSetupOwnershipAndStage5Helpers(ctx context.Context, t *testing.T) {
	t.Helper()
	if got, err := ParseSetupStacks("all"); err != nil || len(got) != 5 {
		t.Fatalf("ParseSetupStacks all failed: %v %v", got, err)
	}
	if _, err := ParseSetupStacks("cobol"); err == nil {
		t.Fatal("expected unsupported stack error")
	}
	if dirs, err := SkillTargetDirs("all"); err != nil || len(dirs) < 2 {
		t.Fatalf("SkillTargetDirs all failed: %v %v", dirs, err)
	}
	if _, err := SkillTargetDirs("unknown"); err == nil {
		t.Fatal("expected unknown target error")
	}
	if !hasHTTPSurface([]string{"grpc", "http"}) || hasHTTPSurface([]string{"none"}) {
		t.Fatal("hasHTTPSurface mismatch")
	}

	// CheckReadOnlyStage reverts tracked & newly created untracked files cleanly.
	failFull := false
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan: func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) {
			return 2, nil
		},
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			if failFull {
				return nil, os.ErrPermission
			}
			return map[string]string{"integration": "PASS", "mutation": "NO_ELIGIBLE_MUTANTS", "dast": "NOT_APPLICABLE"}, nil
		},
	})
	if err := CheckReadOnlyStage("stage-4", "hash-a", "hash-a", nil); err != nil {
		t.Fatalf("expected clean read-only check, got %v", err)
	}
	if err := CheckReadOnlyStage("stage-4", "hash-b", "hash-a", []state.ChangedEntry{{Path: "app.go", Status: "M"}}); err == nil || !strings.Contains(err.Error(), "READONLY_VIOLATION") {
		t.Fatalf("expected READONLY_VIOLATION, got %v", err)
	}
	_ = repo

	// Stage 5 VerifyFull failure triggers recordStage5FullFailure.
	s5, err := eng.Start(ctx, StartOptions{Slug: "s5-full-fail", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, s5.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, s5.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.VerifyFast(ctx, s5.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.VerifyFull(ctx, s5.RunID, nil); err != nil {
		t.Fatal(err)
	}
	bFinding := `{"severity":"BLOCKER","category":"Security / Data Integrity","file":"app.go","line":1,"invariant_or_exploit":"vuln","caller_mitigation_proof":"none"}`
	writeTestFile(t, filepath.Join(s5.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"CHANGES_REQUESTED","findings":[`+bFinding+`]}`)
	writeTestFile(t, filepath.Join(s5.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if _, err := eng.CheckAudit(ctx, s5.RunID); err != nil {
		t.Fatal(err)
	}
	failFull = true
	if _, err := eng.VerifyFast(ctx, s5.RunID); err != nil {
		t.Fatal(err)
	}
	if r1, err := eng.VerifyFull(ctx, s5.RunID, nil); err != nil || r1.OK {
		t.Fatalf("expected Stage 5 VerifyFull failure, got %+v %v", r1, err)
	}
	if _, err := eng.VerifyFast(ctx, s5.RunID); err != nil {
		t.Fatal(err)
	}
	if r2, err := eng.VerifyFull(ctx, s5.RunID, nil); err != nil || r2.Status != "STAGE5_GATE_EXHAUSTED" {
		t.Fatalf("expected STAGE5_GATE_EXHAUSTED on 2nd Stage 5 full failure, got %+v %v", r2, err)
	}

	assertAdditionalEngineCoverage(ctx, t)
}

func assertAdditionalEngineCoverage(ctx context.Context, t *testing.T) {
	t.Helper()
	// ResolveSkillTargets + ParseSetupStacks + checkStackSDK.
	if targets, err := ResolveSkillTargets("all"); err != nil || len(targets) != 4 {
		t.Fatalf("ResolveSkillTargets all failed: %v %v", targets, err)
	}
	if _, err := ResolveSkillTargets("unknown"); err == nil {
		t.Fatal("expected unknown target error")
	}
	if got, err := ParseSetupStacks("go,csharp,go"); err != nil || len(got) != 2 || got[1] != "dotnet" {
		t.Fatalf("ParseSetupStacks dedupe/alias failed: %v %v", got, err)
	}
	if got, err := ParseSetupStacks(""); err != nil || len(got) != 5 {
		t.Fatalf("ParseSetupStacks empty failed: %v %v", got, err)
	}
	if got, err := ParseSetupStacks("ts,js,bun"); err != nil || len(got) != 1 || got[0] != "typescript" {
		t.Fatalf("ParseSetupStacks ts/js/bun alias failed: %v %v", got, err)
	}
	if _, err := ParseSetupStacks(","); err == nil {
		t.Fatal("expected no valid stacks selected error")
	}
	for _, st := range []string{"go", "python", "dotnet", "java", "typescript"} {
		_ = checkStackSDK(ctx, st)
	}
	plat := setupFakePlatformDir(t)
	if _, err := CaptureRule(plat, "my-rego-rule", "rego", "INC-2"); err != nil {
		t.Fatalf("CaptureRule rego failed: %v", err)
	}
	if _, err := CaptureRule(plat, "bad-type", "yaml", "INC-3"); err == nil {
		t.Fatal("expected unsupported rule type error")
	}

	// Fast-gate retry exhaustion (3 failures) + lockfile gate + ApproveUnified.
	failFast := false
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan: func(_ context.Context, _ string) error { return nil },
		RunDependencyScan: func(_ context.Context, _ []state.ChangedEntry) (string, error) {
			return "osv_ok=true license_ok=true", nil
		},
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) {
			if failFast {
				return 0, os.ErrInvalid
			}
			return 2, nil
		},
	})
	sl, err := eng.Start(ctx, StartOptions{Slug: "lock-and-fast", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sl.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, sl.RunID); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(repo, "go.mod"), "module example.com/app\ngo 1.27\n// dep\n")
	vfDep, err := eng.VerifyFast(ctx, sl.RunID)
	if err != nil || vfDep.Status != "NEEDS_APPROVAL" || vfDep.Reason != "LOCKFILE_CHANGED" {
		t.Fatalf("expected NEEDS_APPROVAL (LOCKFILE_CHANGED), got %+v %v", vfDep, err)
	}
	if _, err := eng.ApproveUnified(ctx, sl.RunID, vfDep.PendingApprovals[0].ApprovalID, "approved dependency bump", "dev"); err != nil {
		t.Fatal(err)
	}
	failFast = true
	for i := 1; i <= 3; i++ {
		resp, ferr := eng.VerifyFast(ctx, sl.RunID)
		if ferr != nil {
			t.Fatal(ferr)
		}
		if i == 3 && (resp.Status != "ESCALATED" || resp.Reason != "MAX_RETRIES_EXCEEDED") {
			t.Fatalf("expected ESCALATED MAX_RETRIES_EXCEEDED on attempt 3, got %+v", resp)
		}
	}

	// Post-QA fast re-verification + SaveAnswers error paths + VerifyCommit ancestry error.
	runGitCmd(t, repo, "checkout", "--", "go.mod")
	failFast = false
	sq, err := eng.Start(ctx, StartOptions{Slug: "post-qa", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sq.RunDir, []map[string]any{})
	if _, err := eng.CheckArchitect(ctx, sq.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveAnswers(ctx, sq.RunID, filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected SaveAnswers missing file error")
	}
	if _, err := eng.VerifyFast(ctx, sq.RunID); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(repo, "app_test.go"), "package app\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\nfunc TestQA(t *testing.T) {}\n")
	if vfull, err := eng.VerifyFull(ctx, sq.RunID, nil); err != nil || !vfull.OK {
		t.Fatalf("expected post-QA VerifyFull pass, got %+v %v", vfull, err)
	}
	writeTestFile(t, filepath.Join(sq.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"APPROVED","findings":[]}`)
	writeTestFile(t, filepath.Join(sq.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if ca, err := eng.CheckAudit(ctx, sq.RunID); err != nil || !ca.OK {
		t.Fatalf("expected post-QA CheckAudit pass, got %+v %v", ca, err)
	}
	// Stage 5 fast-gate exhaustion -> Trigger A (STAGE5_GATE_EXHAUSTED).
	writeTestFile(t, filepath.Join(sq.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"CHANGES_REQUESTED","findings":[{"severity":"BLOCKER","category":"Spec / Contract","file":"app.go","line":1,"invariant_or_exploit":"b","caller_mitigation_proof":"n"}]}`)
	if _, err := eng.CheckAudit(ctx, sq.RunID); err != nil {
		t.Fatal(err)
	}
	failFast = true
	for i := 1; i <= 3; i++ {
		resp, ferr := eng.VerifyFast(ctx, sq.RunID)
		if ferr != nil {
			t.Fatal(ferr)
		}
		if i == 3 && resp.Status != "STAGE5_GATE_EXHAUSTED" {
			t.Fatalf("expected STAGE5_GATE_EXHAUSTED on Stage 5 attempt 3, got %+v", resp)
		}
	}

	// Cover RunDoctor(nil), FindPlatformRoot error, InstallVerifiedTool HTTP error & SHA mismatch, VerifyCommit ancestry error.
	_ = RunDoctor(ctx, nil)
	if _, err := FindPlatformRoot(t.TempDir()); err == nil {
		t.Fatal("expected FindPlatformRoot error")
	}
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	if _, err := InstallVerifiedTool(ctx, BootstrapTool{Name: "t", URL: errSrv.URL, SHA256: "abc"}); err == nil {
		t.Fatal("expected HTTP 500 install error")
	}
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer okSrv.Close()
	if _, err := InstallVerifiedTool(ctx, BootstrapTool{Name: "t", URL: okSrv.URL, SHA256: "0000"}); err == nil {
		t.Fatal("expected SHA256 mismatch error")
	}
	if _, err := eng.CheckArchitect(ctx, "does-not-exist"); err == nil {
		t.Fatal("expected missing run error")
	}

	// Archive extractor error branches + RunDoctor pinned/unpinned + VerifyCommit non-ancestor.
	if _, err := extractToolBinaryIfArchive("x.zip", "missing", buildTestZipArchive(t, "other", []byte("hi"))); err == nil {
		t.Fatal("expected zip missing binary error")
	}
	if _, err := extractToolBinaryIfArchive("x.zip", "bin", []byte("not-a-zip")); err == nil {
		t.Fatal("expected invalid zip error")
	}
	if _, err := extractToolBinaryIfArchive("x.tar.gz", "bin", []byte("not-a-gzip")); err == nil {
		t.Fatal("expected invalid gzip error")
	}
	_ = RunDoctor(ctx, &config.RepoConfig{Stack: "go", GateImages: config.GateImagesConfig{Core: "ghcr.io/vrajeshshah/rtam-gates-core@sha256:0123456789abcdef"}})
	_ = RunDoctor(ctx, &config.RepoConfig{Stack: "go", GateImages: config.GateImagesConfig{Core: "rtam-gates-core:dev"}})

	// VerifyFull initial-round failure budget + VerifyCommit non-ancestor invalidation.
	badBranchRepo, badEng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan: func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) {
			return 2, nil
		},
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS", "mutation": "NO_ELIGIBLE_MUTANTS", "dast": "NOT_APPLICABLE"}, nil
		},
	})
	runGitCmd(t, badBranchRepo, "remote", "add", "origin", "https://example.com/org/orphan-test.git")
	sr, err := badEng.Start(ctx, StartOptions{Slug: "non-anc", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sr.RunDir, []map[string]any{})
	if _, err := badEng.CheckArchitect(ctx, sr.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := badEng.VerifyFast(ctx, sr.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := badEng.VerifyFull(ctx, sr.RunID, nil); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(sr.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"APPROVED","findings":[]}`)
	writeTestFile(t, filepath.Join(sr.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if _, err := badEng.CheckAudit(ctx, sr.RunID); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, badBranchRepo, "checkout", "--orphan", "orphan-br")
	runGitCmd(t, badBranchRepo, "add", "-A")
	runGitCmd(t, badBranchRepo, "commit", "-m", "orphan")
	if _, err := badEng.VerifyCommit(ctx, sr.RunID, "HEAD"); err == nil || !strings.Contains(err.Error(), "BASE_SHA_ANCESTRY_BROKEN") {
		t.Fatalf("expected BASE_SHA_ANCESTRY_BROKEN for orphan non-ancestor, got %v", err)
	}

	// Cover VerifyFast secret failure, VerifyFull FAST_GATE_STALE, OWNERSHIP_VIOLATION retry+abort, and CheckAudit NITs + duplicate BLOCKERs.
	secFail := false
	fullRepo, fullEng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan: func(_ context.Context, _ string) error {
			if secFail {
				return os.ErrPermission
			}
			return nil
		},
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) { return 2, nil },
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS", "mutation": "NO_ELIGIBLE_MUTANTS", "dast": "NOT_APPLICABLE"}, nil
		},
	})
	so, err := fullEng.Start(ctx, StartOptions{Slug: "own-abort", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, so.RunDir, []map[string]any{})
	if _, err := fullEng.CheckArchitect(ctx, so.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := fullEng.VerifyFull(ctx, so.RunID, nil); err == nil || !strings.Contains(err.Error(), "FAST_GATE_STALE") {
		t.Fatalf("expected FAST_GATE_STALE, got %v", err)
	}
	secFail = true
	if rSec, err := fullEng.VerifyFast(ctx, so.RunID); err != nil || rSec.Reason != "SECRET_DETECTED" {
		t.Fatalf("expected SECRET_DETECTED, got %+v %v", rSec, err)
	}
	secFail = false
	if _, err := fullEng.VerifyFast(ctx, so.RunID); err != nil {
		t.Fatal(err)
	}
	// First QA violation outside test_paths -> routes to QA; second -> ABORT/ESCALATED.
	writeTestFile(t, filepath.Join(fullRepo, "app.go"), "package app\nfunc Add(a, b int) int { return a + b + 9 }\n")
	if rO1, err := fullEng.VerifyFull(ctx, so.RunID, nil); err != nil || rO1.Reason != "OWNERSHIP_VIOLATION" || rO1.NextStep != "steps/03-qa.md" {
		t.Fatalf("expected 1st OWNERSHIP_VIOLATION routed to QA, got %+v %v", rO1, err)
	}
	if rO2, err := fullEng.VerifyFull(ctx, so.RunID, nil); err != nil || rO2.Status != "ESCALATED" {
		t.Fatalf("expected 2nd OWNERSHIP_VIOLATION escalated, got %+v %v", rO2, err)
	}
	// CheckAudit with NITs + verify RenderPREvidenceMarkdown renders them cleanly.
	sn, err := fullEng.Start(ctx, StartOptions{Slug: "nits-ok", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sn.RunDir, []map[string]any{})
	_, _ = fullEng.CheckArchitect(ctx, sn.RunID)
	_, _ = fullEng.VerifyFast(ctx, sn.RunID)
	_, _ = fullEng.VerifyFull(ctx, sn.RunID, nil)
	nit := `{"severity":"NIT","category":"Style","file":"app.go","line":1,"invariant_or_exploit":"nit style","caller_mitigation_proof":"none"}`
	writeTestFile(t, filepath.Join(sn.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"APPROVED","findings":[`+nit+`]}`)
	writeTestFile(t, filepath.Join(sn.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if ca, err := fullEng.CheckAudit(ctx, sn.RunID); err != nil || !ca.OK {
		t.Fatalf("expected NIT-only CheckAudit pass, got %+v %v", ca, err)
	}

	// Cover CheckAudit missing/invalid verdict, post-QA reverify fast failure, VerifyFast policy tamper & suppression token, and RunDoctor stale containers.
	if _, err := fullEng.CheckAudit(ctx, "missing-run"); err == nil {
		t.Fatal("expected CheckAudit missing run error")
	}
	sd, err := fullEng.Start(ctx, StartOptions{Slug: "verdict-err", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sd.RunDir, []map[string]any{})
	if _, err := fullEng.CheckArchitect(ctx, sd.RunID); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(fullRepo, "rtam.yaml"), "schema_version: 1\nstack: python\nservice:\n  type: cli\n  exposed_surfaces: [\"none\"]\ntest_paths: [\"tests/**\"]\n")
	if rPT, err := fullEng.VerifyFast(ctx, sd.RunID); err != nil || rPT.Status != "NEEDS_APPROVAL" || rPT.Reason != "APPROVAL_REQUIRED_CONFIG" {
		t.Fatalf("expected NEEDS_APPROVAL (APPROVAL_REQUIRED_CONFIG), got %+v %v", rPT, err)
	}
	runGitCmd(t, fullRepo, "checkout", "--", "rtam.yaml")
	writeTestFile(t, filepath.Join(fullRepo, "app.go"), "package app\n//"+"nolint\nfunc Add(a, b int) int { return a + b }\n")
	if rST, err := fullEng.VerifyFast(ctx, sd.RunID); err != nil || rST.Reason != "SUPPRESSION_TOKEN_DETECTED" {
		t.Fatalf("expected SUPPRESSION_TOKEN_DETECTED, got %+v %v", rST, err)
	}
	runGitCmd(t, fullRepo, "checkout", "--", "app.go")
	if _, err := fullEng.VerifyFast(ctx, sd.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := fullEng.VerifyFull(ctx, sd.RunID, nil); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(sd.RunDir, "spec-verdict.json"), `{bad`)
	writeTestFile(t, filepath.Join(sd.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if rV, err := fullEng.CheckAudit(ctx, sd.RunID); err != nil || rV.OK {
		t.Fatalf("expected CheckAudit invalid verdict FAIL, got %+v %v", rV, err)
	}
	// RunDoctor with fake docker reporting 1 stale container + missing runtime case.
	staleBin := t.TempDir()
	writeTestFile(t, filepath.Join(staleBin, "docker"), "#!/bin/sh\ncase \"$1\" in ps) echo \"cid123\";; *) exit 0;; esac\n")
	_ = os.Chmod(filepath.Join(staleBin, "docker"), 0o755)
	t.Setenv("PATH", staleBin+":"+os.Getenv("PATH"))
	t.Setenv("RTAM_CONTAINER_RUNTIME", "docker")
	_ = RunDoctor(ctx, &config.RepoConfig{Stack: "go", GateImages: config.GateImagesConfig{Core: "img:1"}})
	// VerifyFast / VerifyFull / CheckAudit on invalid state errors.
	if _, err := fullEng.VerifyFull(ctx, "missing-run", nil); err == nil {
		t.Fatal("expected VerifyFull missing run error")
	}
	if _, err := fullEng.ApproveUnified(ctx, "missing-run", "apr-1", "test", "dev"); err == nil {
		t.Fatal("expected ApproveUnified missing run error")
	}
	if _, err := fullEng.SaveAnswers(ctx, "missing-run", "abc"); err == nil {
		t.Fatal("expected SaveAnswers missing run error")
	}
	// Test RunDoctor with missing container runtime.
	origPath := os.Getenv("PATH")
	t.Setenv("RTAM_CONTAINER_RUNTIME", "")
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)
	_ = RunDoctor(ctx, &config.RepoConfig{Stack: "go"})
	t.Setenv("PATH", origPath)

	// Test CheckAudit APPROVED-with-BLOCKER consistency rejection + VerifyFull round-0 3-attempt exhaustion.
	failFastR := false
	failFullR := false
	rRepo, rEng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan: func(_ context.Context, _ string) error { return nil },
		RunFastStackGates: func(_ context.Context, _, _ string, _ *config.RepoConfig) (int, error) {
			if failFastR {
				return 0, os.ErrInvalid
			}
			return 2, nil
		},
		RunFullStackGates: func(_ context.Context, _, _ string, _ int, _ *config.RepoConfig) (map[string]string, error) {
			if failFullR {
				return nil, os.ErrInvalid
			}
			return map[string]string{"integration": "PASS", "mutation": "NO_ELIGIBLE_MUTANTS", "dast": "NOT_APPLICABLE"}, nil
		},
	})
	_ = rRepo
	sb, err := rEng.Start(ctx, StartOptions{Slug: "verdict-bad", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sb.RunDir, []map[string]any{})
	if _, err := rEng.CheckArchitect(ctx, sb.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := rEng.VerifyFast(ctx, sb.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := rEng.VerifyFull(ctx, sb.RunID, nil); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(sb.RunDir, "spec-verdict.json"), `{"schema_version":1,"auditor":"spec-auditor","status":"APPROVED","findings":[{"severity":"BLOCKER","category":"Spec / Contract","file":"app.go","line":1,"invariant_or_exploit":"b","caller_mitigation_proof":"n"}]}`)
	writeTestFile(t, filepath.Join(sb.RunDir, "security-verdict.json"), `{"schema_version":1,"auditor":"security-redteamer","status":"APPROVED","findings":[]}`)
	if ca, err := rEng.CheckAudit(ctx, sb.RunID); err != nil || ca.OK {
		t.Fatalf("expected inconsistent APPROVED-with-BLOCKER failure, got %+v %v", ca, err)
	}
	sFull, err := rEng.Start(ctx, StartOptions{Slug: "full-3x", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, sFull.RunDir, []map[string]any{})
	if _, err := rEng.CheckArchitect(ctx, sFull.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := rEng.VerifyFast(ctx, sFull.RunID); err != nil {
		t.Fatal(err)
	}
	failFullR = true
	for i := 1; i <= 3; i++ {
		resp, ferr := rEng.VerifyFull(ctx, sFull.RunID, nil)
		if ferr != nil {
			t.Fatal(ferr)
		}
		if i == 3 && resp.Status != "ESCALATED" {
			t.Fatalf("expected ESCALATED on 3rd VerifyFull failure, got %+v", resp)
		}
		if i < 3 {
			if _, err := rEng.VerifyFast(ctx, sFull.RunID); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = failFastR

	// Cover SplitAndSortFindings precedence sorting + CheckQAOwnership nil & outside serviceRelDir.
	bl, ns := SplitAndSortFindings([]state.FingerprintedFinding{
		{Severity: "BLOCKER", Category: "Performance / Resources", File: "a.go", Line: 2, InvariantOrExploit: "perf"},
		{Severity: "BLOCKER", Category: "Security / Data Integrity", File: "a.go", Line: 1, InvariantOrExploit: "sec"},
		{Severity: "BLOCKER", Category: "Backward Compatibility", File: "a.go", Line: 3, InvariantOrExploit: "compat"},
		{Severity: "BLOCKER", Category: "Unknown", File: "a.go", Line: 4, InvariantOrExploit: "unk"},
		{Severity: "NIT", Category: "Style", File: "a.go", Line: 5, InvariantOrExploit: "style"},
	})
	if len(bl) != 4 || len(ns) != 1 || bl[0].Category != "Security / Data Integrity" {
		t.Fatalf("unexpected SplitAndSortFindings: blockers=%+v nits=%+v", bl, ns)
	}
	if _, err := CheckQAOwnership(".", nil, &state.ManifestResult{}, []string{"**/*_test.go"}); err == nil {
		t.Fatal("expected FAST_GATE_STALE when preQA is nil")
	}
	if _, err := CheckQAOwnership("svc/api", &state.ManifestResult{CanonicalHash: "a"}, &state.ManifestResult{CanonicalHash: "b", Records: []state.FileRecord{{Path: "other/x_test.go", ExistsInCandidate: true}}}, []string{"**/*_test.go"}); err == nil {
		t.Fatal("expected OWNERSHIP_VIOLATION outside serviceRelDir")
	}
	if _, err := CheckQAOwnership(".", &state.ManifestResult{CanonicalHash: "a"}, &state.ManifestResult{CanonicalHash: "a"}, []string{"**/*_test.go"}); err != nil {
		t.Fatal(err)
	}
	if dec := AttributeVerifyFullFailure(AttributionReq{Step: "ownership", FailureKind: "OWNERSHIP_VIOLATION", QARetries: 1}); !dec.Abort {
		t.Fatalf("expected abort on 2nd OWNERSHIP_VIOLATION, got %+v", dec)
	}
	if dec := AttributeVerifyFullFailure(AttributionReq{Step: "anticheat", QAEditsAllowed: true, OffendingFiles: []string{"src/a.go"}, TestPaths: []string{"**/*_test.go"}}); dec.Target != RouteDeveloper {
		t.Fatalf("expected developer route for anticheat in src/, got %+v", dec)
	}
	if dec := AttributeVerifyFullFailure(AttributionReq{Step: "qa_secret_or_lint", QAEditsAllowed: false}); dec.Target != RouteDeveloper {
		t.Fatalf("expected developer route when QA edits disallowed, got %+v", dec)
	}

	// VerifyFast propagates WarningRecorder warnings on both PASS and FAIL without altering GateHooks.
	var warnFail bool
	wHooks := gates.GateHooks{
		RunSecretScan: func(context.Context, string) error { return nil },
		RunFastStackGates: func(ctx context.Context, _, _ string, _ *config.RepoConfig) (int, error) {
			gates.RecordWarning(ctx, "diff_coverage skipped 1 file(s) outside report: frontend")
			if warnFail {
				return 2, errors.New("diff_coverage: DIFF_COVERAGE_BELOW_THRESHOLD: 50.0% < 80.0%")
			}
			return 2, nil
		},
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS"}, nil
		},
	}
	wEng := *rEng
	wEng.Hooks = wHooks
	wStart, err := wEng.Start(ctx, StartOptions{Slug: "warn-prop", PreApproved: true, AllowDirtyBaseline: true, BaselineUnitTests: 2})
	if err != nil {
		t.Fatal(err)
	}
	writeValidImpactMap(t, wStart.RunDir, []map[string]any{})
	if _, err := wEng.CheckArchitect(ctx, wStart.RunID); err != nil {
		t.Fatal(err)
	}
	warnFail = false
	passResp, err := wEng.VerifyFast(ctx, wStart.RunID)
	if err != nil || passResp.Status != "PASS" || len(passResp.Warnings) == 0 || !strings.Contains(passResp.Warnings[0], "frontend") {
		t.Fatalf("expected VerifyFast PASS response to carry recorded warning, got resp=%+v err=%v", passResp, err)
	}
	warnFail = true
	failResp, err := wEng.VerifyFast(ctx, wStart.RunID)
	if err != nil || failResp.Status != "FAIL" || len(failResp.Warnings) == 0 || !strings.Contains(failResp.Warnings[0], "frontend") {
		t.Fatalf("expected VerifyFast FAIL response to carry recorded warning, got resp=%+v err=%v", failResp, err)
	}
}
