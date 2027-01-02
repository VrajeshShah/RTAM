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

func TestCanAutoApproveLocalDepsAndSafeTier1AutoConfirm(t *testing.T) {
	if !CanAutoApproveLocalDeps(false, true, true, true) {
		t.Fatal("expected clean local patch/minor deps allowed")
	}
	if CanAutoApproveLocalDeps(true, true, true, true) {
		t.Fatal("expected CI mode to forbid deps auto-approval")
	}
	if CanAutoApproveLocalDeps(false, false, true, true) || CanAutoApproveLocalDeps(false, true, false, true) || CanAutoApproveLocalDeps(false, true, true, false) {
		t.Fatal("expected dirty OSV/license/major bump to forbid deps auto-approval")
	}

	safe := SafeTier1Req{
		DetectedTier: 1, EffectiveTier: 1, TargetTier: 1, TargetCount: 2,
		HasEcho: true, TargetFiles: []string{"internal/foo/bar.go", "internal/foo/bar_test.go"},
	}
	if !IsSafeTier1AutoConfirm(safe) {
		t.Fatal("expected safe auto-detected Tier 1 run to auto-confirm")
	}
	for name, mod := range map[string]func(*SafeTier1Req){
		"ci_mode":       func(r *SafeTier1Req) { r.CIMode = true },
		"explicit_req":  func(r *SafeTier1Req) { r.RequestedTier = 1 },
		"effective_t2":  func(r *SafeTier1Req) { r.EffectiveTier = 2 },
		"effective_t0":  func(r *SafeTier1Req) { r.EffectiveTier = 0 },
		"configured_t2": func(r *SafeTier1Req) { r.ConfiguredTier = 2 },
		"sticky_ai_t2":  func(r *SafeTier1Req) { r.AITier = 2 },
		"too_many":      func(r *SafeTier1Req) { r.TargetCount = 6 },
		"contract":      func(r *SafeTier1Req) { r.ContractsTouched = []string{"api/openapi.yaml"} },
		"no_echo":       func(r *SafeTier1Req) { r.HasEcho = false },
		"auth":          func(r *SafeTier1Req) { r.TargetFiles = []string{"internal/auth/jwt.go"} },
		"traversal":     func(r *SafeTier1Req) { r.TargetFiles = []string{"../outside.go"} },
		"win_backslash": func(r *SafeTier1Req) { r.TargetFiles = []string{`internal\payments\charge.go`} },
		"workflow":      func(r *SafeTier1Req) { r.TargetFiles = []string{".github/workflows/ci.yml"} },
		"cargo_lock":    func(r *SafeTier1Req) { r.TargetFiles = []string{"Cargo.lock"} },
		"env_file":      func(r *SafeTier1Req) { r.TargetFiles = []string{".env.local"} },
		"openapi_file":  func(r *SafeTier1Req) { r.TargetFiles = []string{"api/openapi.yaml"} },
	} {
		tc := safe
		mod(&tc)
		if IsSafeTier1AutoConfirm(tc) {
			t.Fatalf("%s: expected auto-confirm denied for %+v", name, tc)
		}
	}
}

func TestAutoSafeTier1EndToEndCheckArchitectAndVerifyFast(t *testing.T) {
	ctx := context.Background()
	_, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) { return 3, nil },
	})
	st, err := eng.Start(ctx, StartOptions{Slug: "minor-helper-fix", BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeImpactMapWithTarget(t, st.RunDir, "internal/foo/bar.go", 1, map[string]any{
		"goal":              "Tighten helper formatting.",
		"in_scope":          []string{"Update formatting in internal/foo/bar.go."},
		"out_of_scope":      []string{"No contract or auth changes."},
		"user_flows":        []string{"Formatter returns trimmed text."},
		"affected_surfaces": []string{"internal package"},
		"assumptions":       []string{"Pure helper change."},
	})
	archResp, err := eng.CheckArchitect(ctx, st.RunID)
	if err != nil || archResp.Status != "READY" {
		t.Fatalf("expected auto-confirmed Tier 1 READY, got resp=%+v err=%v", archResp, err)
	}
	icRaw, err := os.ReadFile(filepath.Join(st.RunDir, "intent-confirmation.json"))
	if err != nil {
		t.Fatalf("expected intent-confirmation.json written: %v", err)
	}
	var ic struct {
		ConfirmedBy   string `json:"confirmed_by"`
		ImpactMapHash string `json:"impact_map_hash"`
	}
	if err := json.Unmarshal(icRaw, &ic); err != nil || ic.ConfirmedBy != "auto_safe_tier1" || ic.ImpactMapHash == "" {
		t.Fatalf("expected valid hash-pinned auto confirmation, got %+v err=%v", ic, err)
	}
	fastResp, err := eng.VerifyFast(ctx, st.RunID)
	if err != nil || fastResp.Status != "PASS" {
		t.Fatalf("expected VerifyFast PASS after auto_safe_tier1, got resp=%+v err=%v", fastResp, err)
	}
}

func TestPatchMinorDiffScanCleanEvidenceAndRetroTuning(t *testing.T) {
	patchDiff := "diff --git a/go.mod b/go.mod\n--- a/go.mod\n+++ b/go.mod\n@@ -1 +1 @@\n-  golang.org/x/sync v0.8.0\n+  golang.org/x/sync v0.8.1\n"
	minorPkg := "diff --git a/package.json b/package.json\n--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n-  \"lodash\": \"^4.17.20\",\n+  \"lodash\": \"^4.18.0\",\n"
	majorDiff := "diff --git a/go.mod b/go.mod\n--- a/go.mod\n+++ b/go.mod\n@@ -1 +1 @@\n-  golang.org/x/sync v0.8.0\n+  golang.org/x/sync v1.0.0\n"
	v0MinorDiff := "-  golang.org/x/sync v0.8.0\n+  golang.org/x/sync v0.9.0\n"
	dupDiff := "-  \"lodash\": \"4.17.20\",\n-  \"lodash\": \"9.0.0\",\n+  \"lodash\": \"4.17.21\",\n"
	downgradeDiff := "-  golang.org/x/sync v0.8.1\n+  golang.org/x/sync v0.8.0\n"
	if !IsPatchOrMinorDiffOnly(patchDiff) || !IsPatchOrMinorDiffOnly(minorPkg) {
		t.Fatal("expected v0 patch and v4 minor bumps accepted")
	}
	if IsPatchOrMinorDiffOnly(majorDiff) || IsPatchOrMinorDiffOnly(v0MinorDiff) || IsPatchOrMinorDiffOnly(dupDiff) ||
		IsPatchOrMinorDiffOnly(downgradeDiff) || IsPatchOrMinorDiffOnly("") || IsPatchOrMinorDiffOnly("+ random text") {
		t.Fatal("expected major, v0 minor, duplicate, downgrade, empty, and unparseable diffs rejected")
	}
	if !IsDepScanSummaryClean("osv_ok=true license_ok=true", nil) {
		t.Fatal("expected real clean osv_ok=true license_ok=true summary accepted")
	}
	for _, bad := range []string{"", "osv: 0 issues", "osv_ok=true", "osv_ok=true license_ok=false", "osv_ok=true license_ok=true CVE-2026-1234", "osv_ok=true license_ok=true warning: db offline"} {
		if IsDepScanSummaryClean(bad, nil) {
			t.Fatalf("expected %q rejected by IsDepScanSummaryClean", bad)
		}
	}
	if IsDepScanSummaryClean("osv_ok=true license_ok=true", errors.New("scan failed")) {
		t.Fatal("expected errored scan rejected")
	}

	sugg := buildTuningSuggestions(map[string]int{"mutation": 3, "dast": 4})
	if len(sugg) != 2 {
		t.Fatalf("expected 2 tuning suggestions for 3+ AUTO_TUNING_BUMPED events, got %+v", sugg)
	}
	t.Setenv("RTAM_HOME", t.TempDir())
	evStore, err := state.OpenRunStore(t.TempDir(), "20270102-abcdef123456")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evStore.AppendEvent("RUN_STARTED", map[string]any{
		"schema_version": 1, "run_id": evStore.RunID, "repo_id": evStore.RepoID,
		"base_sha": "1111111", "service_rel_dir": ".", "slug": "bump-test",
		"tier": 1, "status": "RUNNING", "architect": "GREEN",
		"verify_fast": "GREEN", "verify_full": "PENDING", "audit": "PENDING",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := evStore.AppendEvent("AUTO_TUNING_BUMPED", map[string]any{"kind": "mutation", "setting": "mutation.campaign_timeout_seconds=600"}); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	accumulateTuningBumpEvents(filepath.Join(evStore.RunDir, "events.jsonl"), counts)
	if counts["mutation"] != 1 {
		t.Fatalf("expected mutation count 1 from real LedgerEvent events.jsonl, got %+v", counts)
	}

	md := RenderPREvidenceMarkdown(&EvidenceDoc{
		Authority: "LOCAL_INFORMATIVE", RunID: "r1", BaseSHA: "1111111", CommitSHA: "2222222", Tier: 1,
		AIAttestations:    []map[string]any{{"stage": "architect", "intent_confirmed_by": "auto_safe_tier1"}},
		ApprovedApprovals: []state.ApprovalRequest{{ApprovalID: "apr-1", Actor: "auto_local_deps", Reason: "patch clean"}},
		QualityMetrics:    map[string]any{"local_tuning": "dast.scanner_timeout_seconds=600"},
		GateResults:       map[string]string{"verify_fast": "PASS"},
	}, []byte(`{"intent_echo":{"goal":"Tidy helper"}}`))
	for _, want := range []string{"## Auto-Decisions", "auto_safe_tier1", "Tidy helper", "AUTO_APPROVED_LOCAL_DEPS", "local_tuning", "dast.scanner_timeout_seconds=600"} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected %q in pr-evidence.md:\n%s", want, md)
		}
	}
	// Empty/missing goal fallback renders cleanly.
	mdNoGoal := RenderPREvidenceMarkdown(&EvidenceDoc{
		Authority: "LOCAL_INFORMATIVE", RunID: "r2", BaseSHA: "1111111", CommitSHA: "2222222", Tier: 1,
		AIAttestations: []map[string]any{{"stage": "architect", "intent_confirmed_by": "auto_safe_tier1"}},
		GateResults:    map[string]string{"verify_fast": "PASS"},
	}, nil)
	if !strings.Contains(mdNoGoal, "`auto_safe_tier1`: intent auto-confirmed") {
		t.Fatalf("expected fallback auto_safe_tier1 line:\n%s", mdNoGoal)
	}
}

func TestAutoApproveLocalDepsAndTimeoutAutoBumpE2E(t *testing.T) {
	ctx := context.Background()
	repo, eng := setupTestEngine(t, gates.GateHooks{
		RunSecretScan:     func(context.Context, string) error { return nil },
		RunFastStackGates: func(context.Context, string, string, *config.RepoConfig) (int, error) { return 3, nil },
		RunDependencyScan: func(context.Context, []state.ChangedEntry) (string, error) { return "osv_ok=true license_ok=true", nil },
		RunFullStackGates: func(context.Context, string, string, int, *config.RepoConfig) (map[string]string, error) {
			return map[string]string{"integration": "PASS"}, nil
		},
	})
	eng.Loaded.Config.RiskTriggers.Lockfiles = []string{"go.mod"}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module ex\nrequire golang.org/x/sync v0.8.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "go.mod"}, {"commit", "-m", "add go.mod"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v %s", args, err, out)
		}
	}

	s, err := eng.Start(ctx, StartOptions{Slug: "dep-patch", PreApproved: true, BaselineUnitTests: 3})
	if err != nil {
		t.Fatal(err)
	}
	writeImpactMapWithTarget(t, s.RunDir, "go.mod", 1, nil)
	if _, err := eng.CheckArchitect(ctx, s.RunID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module ex\nrequire golang.org/x/sync v0.8.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fastResp, err := eng.VerifyFast(ctx, s.RunID)
	if err != nil || fastResp.Status != "PASS" {
		t.Fatalf("expected clean local patch dep bump auto-approved and VerifyFast PASS, got %+v err=%v", fastResp, err)
	}

	// Clean DAST/mutation timeouts auto-bump tuning.yaml once; non-timeouts are ignored.
	store, err := state.OpenExistingRunStore(repo, s.RunID)
	if err != nil {
		t.Fatal(err)
	}
	eng.maybeAutoBumpTimeout(ctx, store, errors.New("MUTATION_TIMEOUT: exceeded"))
	eng.maybeAutoBumpTimeout(ctx, store, errors.New("DAST_INFRA_ERROR (zap): exit=137 oom_killed=false timed_out=true"))
	eng.maybeAutoBumpTimeout(ctx, store, errors.New("ordinary error"))
	fullResp, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || !fullResp.OK || !strings.Contains(strings.Join(fullResp.Warnings, "\n"), "local tuning applied") {
		t.Fatalf("expected local tuning applied warning on VerifyFull, got %+v err=%v", fullResp, err)
	}
	reloaded, _, err := store.LoadOrRecover()
	if err != nil || reloaded.QualityMetrics["local_tuning"] == nil {
		t.Fatalf("expected local_tuning persisted in state.json, got %+v err=%v", reloaded, err)
	}
	// Untracked lockfile alongside tracked go.mod patch bump must fail closed.
	if diffCoversAllPaths("diff --git a/go.mod b/go.mod\n", []string{"go.mod", "package-lock.json"}) {
		t.Fatal("expected diffCoversAllPaths false when untracked lockfile missing from diff")
	}
	eng.CIMode = true
	ciResp, err := eng.VerifyFull(ctx, s.RunID, nil)
	if err != nil || !strings.Contains(strings.Join(ciResp.Warnings, "\n"), "ignored in --ci") {
		t.Fatalf("expected CI tuning reminder warning, got %+v err=%v", ciResp, err)
	}
}
